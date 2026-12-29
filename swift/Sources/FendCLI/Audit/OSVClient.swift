import Foundation

/// A single advisory found against a package version.
struct Advisory: Codable, Hashable {
    let id: String
    let summary: String
    let severity: String
    let source: String // "osv" for now; "github" / "socket" later
    let url: String?
    /// Every `fixed` version the advisory lists across all its `affected`
    /// ranges. OSV commonly lists multiple — e.g. a fix in a 2.x release
    /// AND a fix in the current 4.x line — so picking "the" fix requires
    /// knowing the caller's current version (see FixPlanner).
    /// Empty = no patched version published.
    let fixedVersions: [String]
}

/// Query result for one package@version.
struct AdvisoryResult: Codable {
    let package: String
    let version: String
    let advisories: [Advisory]
}

/// Any failure to get a complete answer from OSV. Never treated as "no
/// advisories": callers must not mistake an unchecked package for a clean one.
enum OSVError: LocalizedError {
    case badResponse(String)

    var errorDescription: String? {
        switch self {
        case .badResponse(let message): return "OSV.dev lookup failed: \(message)"
        }
    }
}

private struct BatchRequest: Encodable {
    struct Query: Encodable {
        struct Package: Encodable {
            let name: String
            let ecosystem: String
        }

        let package: Package
        let version: String
        let pageToken: String?

        enum CodingKeys: String, CodingKey {
            case package
            case version
            case pageToken = "page_token"
        }
    }

    let queries: [Query]
}

private struct BatchResponse: Decodable {
    struct Result: Decodable {
        struct Vulnerability: Decodable {
            let id: String
        }

        /// Absent when the package has no known vulnerabilities.
        let vulns: [Vulnerability]?
        let nextPageToken: String?

        enum CodingKeys: String, CodingKey {
            case vulns
            case nextPageToken = "next_page_token"
        }
    }

    let results: [Result]
}

/// Client for https://api.osv.dev/v1/querybatch. No auth required.
/// OSV aggregates GitHub Advisory DB, PyPI, RustSec, Go, OSS-Fuzz,
/// and (importantly) the OSSF malicious-packages database.
enum OSVClient {
    private static let batchEndpoint = URL(string: "https://api.osv.dev/v1/querybatch")!
    private static let vulnEndpoint = "https://api.osv.dev/v1/vulns/"
    private static let batchSize = 200
    private static let timeout: TimeInterval = 20
    private static let detailConcurrency = 8

    /// Query OSV for a batch of npm packages. Returns one AdvisoryResult per
    /// input package (empty advisories array means clean). Throws unless every
    /// package and every advisory could be looked up.
    ///
    /// Two-phase because OSV's `querybatch` endpoint returns only `{id, modified}`
    /// per vuln — the severity/summary we need live on the per-ID detail endpoint.
    /// The ID query is always fresh (cheap, few HTTP requests regardless of tree
    /// size); detail fetches are cached per-ID since advisory data is
    /// effectively immutable.
    static func query(packages: [LockedPackage], cache: AuditCache) async throws -> [AdvisoryResult] {
        let idsByPackage = try await fetchIds(for: packages)
        let details = try await fetchDetails(ids: Set(idsByPackage.joined()), cache: cache)

        return try zip(packages, idsByPackage).map { package, ids in
            let advisories = try ids.map { id -> Advisory in
                guard let advisory = details[id] else {
                    throw OSVError.badResponse("no details for \(id)")
                }
                return advisory
            }
            return AdvisoryResult(package: package.name, version: package.version, advisories: advisories)
        }
    }

    /// Advisory IDs for each package, in the order of `packages`.
    private static func fetchIds(for packages: [LockedPackage]) async throws -> [[String]] {
        var ids = [[String]](repeating: [], count: packages.count)
        var pending: [(index: Int, pageToken: String?)] = packages.indices.map { (index: $0, pageToken: nil) }

        while !pending.isEmpty {
            let batch = Array(pending.prefix(batchSize))
            pending.removeFirst(batch.count)

            let results = try await queryBatch(batch.map { item in
                BatchRequest.Query(
                    package: .init(name: packages[item.index].name, ecosystem: "npm"),
                    version: packages[item.index].version,
                    pageToken: item.pageToken
                )
            })
            for (item, result) in zip(batch, results) {
                ids[item.index] += (result.vulns ?? []).map(\.id)
                if let token = result.nextPageToken, !token.isEmpty {
                    pending.append((index: item.index, pageToken: token))
                }
            }
        }
        return ids
    }

    /// Returns exactly one result per query.
    private static func queryBatch(_ queries: [BatchRequest.Query]) async throws -> [BatchResponse.Result] {
        var request = URLRequest(url: batchEndpoint, timeoutInterval: timeout)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONEncoder().encode(BatchRequest(queries: queries))

        let data = try await send(request)
        let results: [BatchResponse.Result]
        do {
            results = try JSONDecoder().decode(BatchResponse.self, from: data).results
        } catch {
            throw OSVError.badResponse("unexpected batch response format")
        }
        guard results.count == queries.count else {
            throw OSVError.badResponse("got \(results.count) results for \(queries.count) packages")
        }
        return results
    }

    /// Fetch full vuln details for each ID. Checks the per-ID cache first;
    /// only IDs we haven't seen before (or whose cache has expired) hit the
    /// network. Concurrent fetches are capped so a huge findings set doesn't
    /// hammer OSV. Throws if any ID can't be fetched.
    private static func fetchDetails(ids: Set<String>, cache: AuditCache) async throws -> [String: Advisory] {
        var details: [String: Advisory] = [:]
        var missing: [String] = []
        for id in ids {
            if let cached = cache.loadAdvisory(id: id) {
                details[id] = cached
            } else {
                missing.append(id)
            }
        }

        try await withThrowingTaskGroup(of: Advisory.self) { group in
            var remaining = missing.makeIterator()
            for _ in 0..<detailConcurrency {
                guard let id = remaining.next() else { break }
                group.addTask { try await fetchDetail(id: id) }
            }
            while let advisory = try await group.next() {
                details[advisory.id] = advisory
                cache.storeAdvisory(advisory)
                if let id = remaining.next() {
                    group.addTask { try await fetchDetail(id: id) }
                }
            }
        }
        return details
    }

    private static func fetchDetail(id: String) async throws -> Advisory {
        guard let url = URL(string: vulnEndpoint + id) else {
            throw OSVError.badResponse("invalid advisory ID \(id)")
        }
        let data = try await send(URLRequest(url: url, timeoutInterval: timeout))
        guard let vuln = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              vuln["id"] is String else {
            throw OSVError.badResponse("unexpected format for advisory \(id)")
        }

        return Advisory(
            id: id,
            summary: (vuln["summary"] as? String) ?? id,
            severity: extractSeverity(vuln),
            source: "osv",
            url: "https://osv.dev/vulnerability/\(id)",
            fixedVersions: extractFixedVersions(vuln)
        )
    }

    /// Send a request and return the body of a successful response.
    private static func send(_ request: URLRequest) async throws -> Data {
        var request = request
        request.setValue("fend-cli", forHTTPHeaderField: "User-Agent")
        let (data, response) = try await URLSession.shared.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw OSVError.badResponse("not an HTTP response")
        }
        guard http.statusCode == 200 else {
            throw OSVError.badResponse("HTTP \(http.statusCode)")
        }
        return data
    }

    /// Collect every `fixed` version from the vuln's `affected` schema — across
    /// all affected entries and all ranges. The caller picks the right one based
    /// on the current version; we keep the full set so a package with a
    /// backported fix and a main-line fix doesn't look like a downgrade.
    private static func extractFixedVersions(_ vuln: [String: Any]) -> [String] {
        guard let affected = vuln["affected"] as? [[String: Any]] else { return [] }
        var result: [String] = []
        for entry in affected {
            guard let ranges = entry["ranges"] as? [[String: Any]] else { continue }
            for range in ranges {
                guard let events = range["events"] as? [[String: Any]] else { continue }
                for event in events {
                    if let fixed = event["fixed"] as? String, !fixed.isEmpty {
                        result.append(fixed)
                    }
                }
            }
        }
        return result
    }

    /// Map OSV's CVSS / database_specific severity to our buckets:
    /// "malware" | "critical" | "high" | "medium" | "low" | "unknown".
    /// Malicious-packages DB entries are the "malware" bucket; CVSS scores
    /// collapse to the standard critical/high/medium/low bands.
    private static func extractSeverity(_ vuln: [String: Any]) -> String {
        // GitHub's database_specific.severity is the most reliable bucket.
        if let dbSpecific = vuln["database_specific"] as? [String: Any] {
            if let sev = dbSpecific["severity"] as? String {
                let norm = sev.lowercased()
                if norm == "malware" || norm == "critical" || norm == "high"
                    || norm == "moderate" || norm == "medium" || norm == "low" {
                    return norm == "moderate" ? "medium" : norm
                }
            }
        }

        // OSSF malicious-packages DB IDs start with "MAL-".
        if let id = vuln["id"] as? String, id.hasPrefix("MAL-") {
            return "malware"
        }

        // Fall back to CVSS v3/v4 score → band. OSV's severity[].score can be
        // either a raw number ("7.5") or a vector ("CVSS:3.1/AV:N/AC:L/..."),
        // or both with a separate `baseScore`. Try each.
        if let severities = vuln["severity"] as? [[String: Any]] {
            for sev in severities {
                if let score = sev["score"] as? String,
                   let cvss = parseCVSSScore(score) {
                    return cvssBand(cvss)
                }
                if let score = sev["score"] as? Double {
                    return cvssBand(score)
                }
                if let base = sev["baseScore"] as? Double {
                    return cvssBand(base)
                }
            }
        }

        return "unknown"
    }

    /// Parse an OSV severity.score field. Accepts a raw float like "7.5" or
    /// a CVSS vector like "CVSS:3.1/AV:N/AC:L/…" — for vector strings we can't
    /// recover the numeric base score without a CVSS calculator, so we return
    /// nil and fall through to the next severity entry.
    private static func parseCVSSScore(_ s: String) -> Double? {
        if let d = Double(s) { return d }
        return nil
    }

    private static func cvssBand(_ score: Double) -> String {
        switch score {
        case 9.0...: return "critical"
        case 7.0..<9.0: return "high"
        case 4.0..<7.0: return "medium"
        case 0.1..<4.0: return "low"
        default: return "unknown"
        }
    }
}
