import Foundation

/// Values read from a config file, before defaults and the host policy apply.
/// Shared by `.fend.toml` and the host policy files.
struct ConfigValues {
    var node: String?
    var bun: String?
    var cpus: Int?
    var memoryMB: UInt64?
    var networkMode: NetworkMode?
    var watchMode: WatchMode?
    var watchPollIntervalMs: Int?
    var auditLevel: AuditLevel?
    var auditRebuild: Bool?
    var auditAutoApproveInCI: Bool?
    var auditBlock: [String]?
    var auditPrompt: [String]?
    var auditFixOnInstall: Bool?
    var auditIncludePrerelease: Bool?
    /// Line each `section.key` was last set on, for diagnostics.
    var lines: [String: Int] = [:]

    /// Everything an advisory can be rated, for `audit.block` and `audit.prompt`.
    private static let severities = ["malware", "critical", "high", "medium", "low", "unknown"]

    /// Parse `content`, accepting only `sections`. Throws on anything it doesn't
    /// understand: falling back to a default could silently weaken containment.
    static func parse(toml content: String, sections: Set<String>) throws -> ConfigValues {
        var values = ConfigValues()
        var section = ""

        for (idx, line) in content.components(separatedBy: .newlines).enumerated() {
            let lineNumber = idx + 1
            let trimmed = line.trimmingCharacters(in: .whitespaces)

            func invalid(_ message: String) -> FendError {
                FendError.invalidConfig("line \(lineNumber): \(message)")
            }

            if trimmed.isEmpty || trimmed.hasPrefix("#") { continue }

            // Section header
            if trimmed.hasPrefix("[") {
                let header = trimmed.prefix(while: { $0 != "#" }).trimmingCharacters(in: .whitespaces)
                guard header.hasSuffix("]") else {
                    throw invalid("malformed section header")
                }
                section = String(header.dropFirst().dropLast()).trimmingCharacters(in: .whitespaces)
                guard sections.contains(section) else {
                    throw invalid("unknown section [\(section)]")
                }
                continue
            }

            // Key = value
            guard let eqIdx = trimmed.firstIndex(of: "=") else {
                throw invalid("expected key = value")
            }
            let key = trimmed[trimmed.startIndex..<eqIdx].trimmingCharacters(in: .whitespaces)
            let value = unquoted(stripComment(String(trimmed[trimmed.index(after: eqIdx)...])))
            guard !section.isEmpty else {
                throw invalid("key \(key) is outside a section")
            }

            let name = "\(section).\(key)"
            values.lines[name] = lineNumber

            func bool() throws -> Bool {
                switch value.lowercased() {
                case "true": return true
                case "false": return false
                default: throw invalid("\(name) must be true or false, got '\(value)'")
                }
            }
            func positiveInt() throws -> Int {
                guard let parsed = Int(value), parsed > 0 else {
                    throw invalid("\(name) must be a positive integer, got '\(value)'")
                }
                return parsed
            }
            func severityList() throws -> [String] {
                guard let parsed = parseSeverities(value) else {
                    let allowed = severities.joined(separator: ", ")
                    throw invalid("\(name) must be a single-line array of quoted severities (\(allowed)), got '\(value)'")
                }
                return parsed
            }

            switch name {
            case "runtime.node": values.node = value
            case "runtime.bun": values.bun = value
            case "vm.cpus": values.cpus = try positiveInt()
            case "vm.memory":
                let range = VMConfig.memoryRangeMB
                guard let parsed = parseMemory(value), range.contains(parsed) else {
                    throw invalid(
                        "vm.memory must be from \(range.lowerBound)MB to \(range.upperBound)MB, got '\(value)'"
                    )
                }
                values.memoryMB = parsed
            case "network.mode":
                guard let parsed = NetworkMode.parse(value) else {
                    throw invalid("network.mode must be 'on' or 'off', got '\(value)'")
                }
                values.networkMode = parsed
            case "watch.mode":
                guard let parsed = WatchMode.parse(value) else {
                    throw invalid("watch.mode must be 'auto', 'native' or 'polling', got '\(value)'")
                }
                values.watchMode = parsed
            case "watch.poll_interval_ms": values.watchPollIntervalMs = try positiveInt()
            case "audit.level":
                guard let parsed = AuditLevel.parse(value) else {
                    throw invalid("audit.level must be 'strict', 'warn' or 'off', got '\(value)'")
                }
                values.auditLevel = parsed
            case "audit.rebuild": values.auditRebuild = try bool()
            case "audit.auto_approve_in_ci": values.auditAutoApproveInCI = try bool()
            case "audit.block": values.auditBlock = try severityList()
            case "audit.prompt": values.auditPrompt = try severityList()
            case "audit.fix_on_install": values.auditFixOnInstall = try bool()
            case "audit.include_prerelease": values.auditIncludePrerelease = try bool()
            default: throw invalid("unknown key \(name)")
            }
        }

        return values
    }

    /// Drop a trailing `# comment`, unless the `#` is inside quotes.
    private static func stripComment(_ value: String) -> String {
        var isQuoted = false
        let end = value.firstIndex { character in
            if character == "\"" { isQuoted.toggle() }
            return character == "#" && !isQuoted
        }
        return value[..<(end ?? value.endIndex)].trimmingCharacters(in: .whitespaces)
    }

    private static func isQuoted(_ value: String) -> Bool {
        value.count >= 2 && value.hasPrefix("\"") && value.hasSuffix("\"")
    }

    private static func unquoted(_ value: String) -> String {
        isQuoted(value) ? String(value.dropFirst().dropLast()) : value
    }

    /// Nil unless `value` is an array of known severities.
    private static func parseSeverities(_ value: String) -> [String]? {
        guard value.count >= 2, value.hasPrefix("["), value.hasSuffix("]") else { return nil }
        var items = value.dropFirst().dropLast()
            .split(separator: ",", omittingEmptySubsequences: false)
            .map { $0.trimmingCharacters(in: .whitespaces) }
        // Left by an empty array or a trailing comma.
        if items.last == "" { items.removeLast() }

        var parsed: [String] = []
        for item in items {
            let severity = unquoted(item).lowercased()
            guard isQuoted(item), severities.contains(severity) else { return nil }
            parsed.append(severity)
        }
        return parsed
    }

    private static func parseMemory(_ value: String) -> UInt64? {
        let upper = value.uppercased()
        if upper.hasSuffix("GB") {
            guard let gigabytes = UInt64(upper.dropLast(2).trimmingCharacters(in: .whitespaces)) else {
                return nil
            }
            let (megabytes, overflow) = gigabytes.multipliedReportingOverflow(by: 1024)
            return overflow ? nil : megabytes
        }
        if upper.hasSuffix("MB") {
            return UInt64(upper.dropLast(2).trimmingCharacters(in: .whitespaces))
        }
        return UInt64(value)
    }
}
