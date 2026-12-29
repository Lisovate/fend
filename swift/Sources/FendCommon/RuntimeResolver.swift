import Foundation

/// Serializes installs so VMs booting concurrently in one process never
/// replace a tool directory another one is about to mount.
private let runtimeInstallLock = NSLock()

/// Resolve the Node.js version to use and ensure it's downloaded.
/// Priority: .fend.toml runtime.node > .node-version/.nvmrc > package.json engines.node > host's node version
public func resolveNodeRuntime(config: FendConfig, projectDir: URL, paths: FendPaths) throws -> URL {
    try resolveNodeRuntime(config: config, projectDir: projectDir, paths: paths, platform: .current)
}

func resolveNodeRuntime(
    config: FendConfig,
    projectDir: URL,
    paths: FendPaths,
    platform: GuestRuntimePlatform
) throws -> URL {
    let version = try validatedSemver(
        resolveNodeVersion(config: config, projectDir: projectDir), runtime: "node"
    )
    let nodeDir = paths.nodeDir(version: version, platform: platform)
    let nodeBin = nodeDir.appendingPathComponent("bin/node")

    runtimeInstallLock.lock()
    defer { runtimeInstallLock.unlock() }
    if FileManager.default.fileExists(atPath: nodeBin.path) {
        return nodeDir
    }

    fputs("fend: downloading Node.js v\(version) for \(platform.nodeArchivePlatform)...\n", stderr)
    try downloadNode(version: version, dest: nodeDir, platform: platform)
    fputs("fend: Node.js v\(version) ready\n", stderr)
    return nodeDir
}

func resolveNodeVersion(config: FendConfig, projectDir: URL) throws -> String {
    // 1. From .fend.toml
    if let v = config.runtime.node {
        return try resolveConcreteNodeVersion(v)
    }

    // 2. From .node-version or .nvmrc
    for file in [".node-version", ".nvmrc"] {
        let path = projectDir.appendingPathComponent(file)
        if let content = try? String(contentsOf: path, encoding: .utf8) {
            let v = content.trimmingCharacters(in: .whitespacesAndNewlines)
            if !v.isEmpty {
                return try resolveConcreteNodeVersion(v)
            }
        }
    }

    // 3. From package.json engines.node
    if let requirement = nodeEngineRequirement(in: projectDir) {
        if let host = hostNodeVersion(),
           let hostSemver = SemVer(host),
           versionSatisfies(hostSemver, requirement: requirement) {
            return host
        }
        return try resolveLatestNodeVersion(matching: requirement, preferLTS: true)
    }

    // 4. From host's node
    if let host = hostNodeVersion() {
        return host
    }

    throw FendError.missingRuntime("No Node.js found. Install Node.js or set runtime.node in .fend.toml")
}

func hostNodeVersion() -> String? {
    let pipe = Pipe()
    let task = Process()
    task.executableURL = URL(fileURLWithPath: "/usr/bin/env")
    task.arguments = ["node", "--version"]
    task.standardOutput = pipe
    task.standardError = FileHandle.nullDevice
    do {
        try task.run()
    } catch {
        return nil
    }
    task.waitUntilExit()
    guard task.terminationStatus == 0 else { return nil }

    let data = pipe.fileHandleForReading.readDataToEndOfFile()
    guard let output = String(data: data, encoding: .utf8) else { return nil }
    let version = normalizeVersion(output)
    return isFullSemver(version) ? version : nil
}

/// Normalize a user-facing version token by trimming whitespace and a leading
/// "v". Partial Node.js versions are resolved later against nodejs.org's dist
/// index.
func normalizeVersion(_ v: String) -> String {
    var value = v.trimmingCharacters(in: .whitespacesAndNewlines)
    if value.hasPrefix("v") || value.hasPrefix("V") {
        value.removeFirst()
    }
    return value
}

func resolveConcreteNodeVersion(_ requested: String) throws -> String {
    let normalized = normalizeVersion(requested)
    if isFullSemver(normalized) {
        return normalized
    }
    // Reject anything that isn't a version range before touching the network.
    let rangeCharacters = CharacterSet(charactersIn: "0123456789.xX*^~<>=|vV+ ")
    guard normalized.unicodeScalars.allSatisfy({ rangeCharacters.contains($0) }) else {
        throw FendError.invalidVersion("node '\(requested)' is not a version or version range")
    }
    return try resolveLatestNodeVersion(matching: normalized)
}

func nodeEngineRequirement(in projectDir: URL) -> String? {
    let packageJSON = projectDir.appendingPathComponent("package.json")
    guard let data = try? Data(contentsOf: packageJSON),
          let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
          let engines = json["engines"] as? [String: Any],
          let node = engines["node"] as? String else {
        return nil
    }
    let trimmed = node.trimmingCharacters(in: .whitespacesAndNewlines)
    return trimmed.isEmpty ? nil : trimmed
}

func resolveLatestNodeVersion(matching requirement: String, preferLTS: Bool = false) throws -> String {
    let index = try fetchNodeIndex()
    if let version = selectLatestNodeVersion(matching: requirement, in: index, preferLTS: preferLTS) {
        return version
    }
    throw FendError.missingRuntime("No Node.js release matches requirement '\(requirement)'")
}

struct NodeDistVersion: Decodable {
    let version: String
    let lts: NodeLTS

    init(version: String, lts: NodeLTS = .none) {
        self.version = version
        self.lts = lts
    }
}

enum NodeLTS: Decodable, Equatable {
    case none
    case codename(String)

    init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if let value = try? container.decode(Bool.self), value == false {
            self = .none
        } else if let value = try? container.decode(String.self) {
            self = .codename(value)
        } else {
            self = .none
        }
    }

    var isLTS: Bool {
        if case .codename = self { return true }
        return false
    }
}

func fetchNodeIndex() throws -> [NodeDistVersion] {
    let file = FileManager.default.temporaryDirectory
        .appendingPathComponent("fend-node-index-\(UUID().uuidString).json")
    defer { try? FileManager.default.removeItem(at: file) }
    try downloadFile(from: URL(string: "https://nodejs.org/dist/index.json")!, to: file)
    return try JSONDecoder().decode([NodeDistVersion].self, from: Data(contentsOf: file))
}

func selectLatestNodeVersion(
    matching requirement: String,
    in index: [NodeDistVersion],
    preferLTS: Bool = false
) -> String? {
    let normalized = normalizeVersion(requirement)
    let matches = index
        .compactMap { entry -> (raw: String, version: SemVer, isLTS: Bool)? in
            guard !entry.version.contains("-"),
                  let version = SemVer(entry.version) else {
                return nil
            }
            return (normalizeVersion(entry.version), version, entry.lts.isLTS)
        }
        .filter { versionSatisfies($0.version, requirement: normalized) }

    let preferred = preferLTS ? matches.filter(\.isLTS) : []
    let candidates = preferred.isEmpty ? matches : preferred
    return candidates
        .max { $0.version < $1.version }?
        .raw
}

/// True only for `MAJOR.MINOR.PATCH` made of ASCII digits.
func isFullSemver(_ value: String) -> Bool {
    let digits = UInt8(ascii: "0")...UInt8(ascii: "9")
    let parts = value.split(separator: ".", omittingEmptySubsequences: false)
    return parts.count == 3 && parts.allSatisfy { part in
        !part.isEmpty && part.utf8.allSatisfy { digits.contains($0) }
    }
}

/// Gate every version before it becomes part of a download URL or a path under
/// `~/.fend/tools`: a project-controlled version must not be able to traverse
/// out of either.
func validatedSemver(_ version: String, runtime: String) throws -> String {
    guard isFullSemver(version) else {
        throw FendError.invalidVersion("\(runtime) '\(version)' is not of the form MAJOR.MINOR.PATCH")
    }
    return version
}

private struct SemVer: Comparable {
    let major: Int
    let minor: Int
    let patch: Int

    init(_ major: Int, _ minor: Int, _ patch: Int) {
        self.major = major
        self.minor = minor
        self.patch = patch
    }

    init?(_ raw: String) {
        let normalized = normalizeVersion(raw)
        guard !normalized.contains("-") else { return nil }
        let core = normalized.split(separator: "+", maxSplits: 1).first ?? Substring(normalized)
        let parts = core.split(separator: ".")
        guard (1...3).contains(parts.count),
              let major = Int(parts[0]) else {
            return nil
        }
        let minor = parts.count > 1 ? Int(parts[1]) : 0
        let patch = parts.count > 2 ? Int(parts[2]) : 0
        guard let minor, let patch else { return nil }
        self.major = major
        self.minor = minor
        self.patch = patch
    }

    static func < (lhs: SemVer, rhs: SemVer) -> Bool {
        if lhs.major != rhs.major { return lhs.major < rhs.major }
        if lhs.minor != rhs.minor { return lhs.minor < rhs.minor }
        return lhs.patch < rhs.patch
    }
}

private struct PartialSemVer {
    let major: Int
    let minor: Int?
    let patch: Int?

    var lowerBound: SemVer {
        SemVer(major, minor ?? 0, patch ?? 0)
    }
}

private func versionSatisfies(_ version: SemVer, requirement: String) -> Bool {
    let clauses = requirement.components(separatedBy: "||")
    return clauses.contains { clause in
        let tokens = comparatorTokens(in: clause)
        guard !tokens.isEmpty else { return false }
        return tokens.allSatisfy { comparator($0, accepts: version) }
    }
}

private func comparatorTokens(in clause: String) -> [String] {
    let raw = clause
        .split(whereSeparator: { $0.isWhitespace })
        .map(String.init)
    var tokens: [String] = []
    var i = 0
    while i < raw.count {
        if [">=", "<=", ">", "<", "="].contains(raw[i]), i + 1 < raw.count {
            tokens.append(raw[i] + raw[i + 1])
            i += 2
        } else {
            tokens.append(raw[i])
            i += 1
        }
    }
    return tokens
}

/// The first version above everything `^base` accepts. Nil on overflow.
private func caretUpperBound(_ base: PartialSemVer) -> SemVer? {
    if base.major > 0 {
        return incremented(base.major).map { SemVer($0, 0, 0) }
    }
    if let minor = base.minor, minor > 0 {
        return incremented(minor).map { SemVer(0, $0, 0) }
    }
    return incremented(base.patch ?? 0).map { SemVer(0, 0, $0) }
}

/// The first version above everything `~base` accepts. Nil on overflow.
private func tildeUpperBound(_ base: PartialSemVer) -> SemVer? {
    if let minor = base.minor {
        return incremented(minor).map { SemVer(base.major, $0, 0) }
    }
    return incremented(base.major).map { SemVer($0, 0, 0) }
}

/// `value + 1`, or nil if that overflows. Versions come from the project's
/// package.json, which must not be able to crash the daemon.
private func incremented(_ value: Int) -> Int? {
    let (result, overflow) = value.addingReportingOverflow(1)
    return overflow ? nil : result
}

private func comparator(_ rawToken: String, accepts version: SemVer) -> Bool {
    var token = rawToken.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !token.isEmpty, token != "*" else { return true }
    if token.hasPrefix("v") || token.hasPrefix("V") {
        token.removeFirst()
    }

    if token.hasPrefix("^") {
        guard let base = parsePartialSemVer(String(token.dropFirst())),
              let upper = caretUpperBound(base) else { return false }
        return version >= base.lowerBound && version < upper
    }

    if token.hasPrefix("~") {
        guard let base = parsePartialSemVer(String(token.dropFirst())),
              let upper = tildeUpperBound(base) else { return false }
        return version >= base.lowerBound && version < upper
    }

    for op in [">=", "<=", ">", "<", "="] {
        if token.hasPrefix(op) {
            guard let bound = parsePartialSemVer(String(token.dropFirst(op.count)))?.lowerBound else {
                return false
            }
            switch op {
            case ">=": return version >= bound
            case "<=": return version <= bound
            case ">": return version > bound
            case "<": return version < bound
            default: return version == bound
            }
        }
    }

    guard let expected = parsePartialSemVer(token) else { return false }
    if version.major != expected.major { return false }
    if let minor = expected.minor, version.minor != minor { return false }
    if let patch = expected.patch, version.patch != patch { return false }
    return true
}

private func parsePartialSemVer(_ raw: String) -> PartialSemVer? {
    let normalized = normalizeVersion(raw)
        .trimmingCharacters(in: .whitespacesAndNewlines)
    guard !normalized.isEmpty else { return nil }

    let core = normalized.split(separator: "+", maxSplits: 1).first ?? Substring(normalized)
    let parts = core.split(separator: ".", omittingEmptySubsequences: false)
    guard (1...3).contains(parts.count) else { return nil }

    func parsePart(_ part: Substring) -> Int?? {
        let lower = part.lowercased()
        if lower == "x" || lower == "*" { return .some(nil) }
        return Int(part).map { .some($0) } ?? nil
    }

    guard let majorValue = parsePart(parts[0]),
          let major = majorValue else {
        return nil
    }

    var minor: Int?
    var patch: Int?
    if parts.count > 1 {
        guard let minorValue = parsePart(parts[1]) else { return nil }
        minor = minorValue
    }
    if parts.count > 2 {
        guard let patchValue = parsePart(parts[2]) else { return nil }
        patch = patchValue
    }
    return PartialSemVer(major: major, minor: minor, patch: patch)
}

/// Resolve the Bun runtime if the project uses bun (bun.lockb or bunfig.toml present).
/// Returns the bun directory URL if bun is needed, nil otherwise.
public func resolveBunRuntime(config: FendConfig, projectDir: URL, paths: FendPaths) throws -> URL? {
    try resolveBunRuntime(config: config, projectDir: projectDir, paths: paths, platform: .current)
}

func resolveBunRuntime(
    config: FendConfig,
    projectDir: URL,
    paths: FendPaths,
    platform: GuestRuntimePlatform
) throws -> URL? {
    let hasBunLock = FileManager.default.fileExists(atPath: projectDir.appendingPathComponent("bun.lockb").path)
        || FileManager.default.fileExists(atPath: projectDir.appendingPathComponent("bun.lock").path)
    let hasBunfig = FileManager.default.fileExists(atPath: projectDir.appendingPathComponent("bunfig.toml").path)
    let configuredBun = config.runtime.bun != nil

    guard hasBunLock || hasBunfig || configuredBun else { return nil }

    let version = try validatedSemver(resolveBunVersion(config: config), runtime: "bun")
    let bunDir = paths.bunDir(version: version, platform: platform)
    let bunBin = bunDir.appendingPathComponent("bun")

    runtimeInstallLock.lock()
    defer { runtimeInstallLock.unlock() }
    if FileManager.default.fileExists(atPath: bunBin.path) {
        return bunDir
    }

    fputs("fend: downloading Bun v\(version) for \(platform.bunArchivePlatform)...\n", stderr)
    try downloadBun(version: version, dest: bunDir, platform: platform)
    fputs("fend: Bun v\(version) ready\n", stderr)
    return bunDir
}

private func resolveBunVersion(config: FendConfig) -> String {
    // 1. From .fend.toml
    if let v = config.runtime.bun {
        return normalizeVersion(v)
    }

    // 2. From host's bun
    let homeDir = FileManager.default.homeDirectoryForCurrentUser.path
    let candidates = [
        "/usr/bin/env",
        "\(homeDir)/.bun/bin/bun",
        "/usr/local/bin/bun",
    ]

    for candidate in candidates {
        let pipe = Pipe()
        let task = Process()
        if candidate == "/usr/bin/env" {
            task.executableURL = URL(fileURLWithPath: candidate)
            task.arguments = ["bun", "--version"]
        } else {
            guard FileManager.default.fileExists(atPath: candidate) else { continue }
            task.executableURL = URL(fileURLWithPath: candidate)
            task.arguments = ["--version"]
        }
        task.standardOutput = pipe
        task.standardError = FileHandle.nullDevice

        do {
            try task.run()
            task.waitUntilExit()
            guard task.terminationStatus == 0 else { continue }
        } catch {
            continue
        }

        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        if let output = String(data: data, encoding: .utf8) {
            let version = normalizeVersion(output)
            if isFullSemver(version) { return version }
        }
    }

    // 3. Pinned default
    let defaultVersion = "1.3.9"
    fputs("fend: no host bun found, using default v\(defaultVersion)\n", stderr)
    return defaultVersion
}

private func downloadBun(version: String, dest: URL, platform: GuestRuntimePlatform) throws {
    let archive = platform.bunArchiveName()
    try installArchive(
        fileName: "\(archive).zip",
        baseURL: URL(string: "https://github.com/oven-sh/bun/releases/download/bun-v\(version)")!,
        extractedName: archive,
        dest: dest
    ) { file, directory in
        ("/usr/bin/unzip", ["-q", file.path, "-d", directory.path])
    }
}

private func downloadNode(version: String, dest: URL, platform: GuestRuntimePlatform) throws {
    let archive = platform.nodeArchiveName(version: version)
    try installArchive(
        fileName: "\(archive).tar.xz",
        baseURL: URL(string: "https://nodejs.org/dist/v\(version)")!,
        extractedName: archive,
        dest: dest
    ) { file, directory in
        ("/usr/bin/tar", ["xf", file.path, "-C", directory.path])
    }
}

/// Download, verify and extract an archive, then move its `extractedName`
/// directory to `dest`. Nothing is extracted unless the checksum matches.
private func installArchive(
    fileName: String,
    baseURL: URL,
    extractedName: String,
    dest: URL,
    extractor: (_ file: URL, _ directory: URL) -> (tool: String, arguments: [String])
) throws {
    let fm = FileManager.default
    let tempDir = fm.temporaryDirectory.appendingPathComponent("fend-download-\(UUID().uuidString)")
    try fm.createDirectory(
        at: tempDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700]
    )
    defer { try? fm.removeItem(at: tempDir) }

    let file = try downloadVerified(fileName: fileName, baseURL: baseURL, into: tempDir)

    let command = extractor(file, tempDir)
    let task = Process()
    task.executableURL = URL(fileURLWithPath: command.tool)
    task.arguments = command.arguments
    task.standardOutput = FileHandle.nullDevice
    task.standardError = FileHandle.nullDevice
    try task.run()
    task.waitUntilExit()
    guard task.terminationStatus == 0 else {
        throw FendError.missingRuntime("Failed to extract \(fileName)")
    }

    if fm.fileExists(atPath: dest.path) {
        try fm.removeItem(at: dest)
    }
    try fm.moveItem(at: tempDir.appendingPathComponent(extractedName), to: dest)
}
