import ArgumentParser
import Darwin
import Foundation

/// Parse `--env KEY=VALUE` pairs and `--env-file <path>` files into a single
/// env map. Later sources override earlier ones; --env (direct) always wins
/// over --env-file since it's more explicit.
///
/// Error messages never quote the input, because it may be a secret.
func parseExtraEnv(pairs: [String], files: [String]) throws -> [String: String] {
    var env: [String: String] = [:]

    for file in files {
        let values = try parseEnvFile(try readEnvFile(file), name: file)
        env.merge(values) { _, new in new }
    }

    for (index, pair) in pairs.enumerated() {
        guard let eq = pair.firstIndex(of: "="), eq != pair.startIndex else {
            throw ValidationError("--env expects KEY=VALUE; occurrence \(index + 1) is malformed (content hidden)")
        }
        let key = String(pair[..<eq])
        guard isValidEnvKey(key) else {
            throw ValidationError("--env expects KEY=VALUE with a valid variable name; occurrence \(index + 1) is malformed (content hidden)")
        }
        env[key] = String(pair[pair.index(after: eq)...])
    }

    return env
}

/// Redact credential-looking values from CLI arguments before writing them to
/// the local audit log (for example `--//registry.npmjs.org/:_authToken=...`).
func redactAuditArgs(_ args: [String]) -> [String] {
    let sensitiveFragments = [
        "_authtoken",
        "authtoken",
        "auth-token",
        "auth_token",
        "token",
        "password",
        "passwd",
        "secret",
        "apikey",
        "api-key",
        "api_key",
    ]
    var redacted: [String] = []
    var redactNext = false
    for arg in args {
        if redactNext {
            redacted.append("<redacted>")
            redactNext = false
            continue
        }
        if let eq = arg.firstIndex(of: "=") {
            let lhs = arg[..<eq].lowercased()
            if sensitiveFragments.contains(where: { lhs.contains($0) }) {
                redacted.append("\(arg[..<eq])=<redacted>")
                continue
            }
        }
        let lower = arg.lowercased()
        if lower.hasPrefix("-"), sensitiveFragments.contains(where: { lower.contains($0) }) {
            redacted.append(arg)
            redactNext = true
            continue
        }
        redacted.append(arg)
    }
    return redacted
}

/// Parse the content of a .env-style file. Malformed lines are errors: skipping
/// them would run the command without a value it needs, and a fragment of a
/// secret mistaken for a key would end up in the activity log.
func parseEnvFile(_ content: String, name: String) throws -> [String: String] {
    var env: [String: String] = [:]
    let lines = content.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline)

    for (index, line) in lines.enumerated() {
        let trimmed = line.trimmingCharacters(in: .whitespaces)
        if trimmed.isEmpty || trimmed.hasPrefix("#") { continue }

        func malformed(_ problem: String) -> ValidationError {
            ValidationError("--env-file: \(name):\(index + 1): \(problem) (content hidden)")
        }

        let assignment = trimmed.hasPrefix("export ") ? String(trimmed.dropFirst(7)) : trimmed
        guard let eq = assignment.firstIndex(of: "=") else {
            throw malformed("expected KEY=VALUE")
        }
        let key = assignment[..<eq].trimmingCharacters(in: .whitespaces)
        guard isValidEnvKey(key) else {
            throw malformed("invalid variable name")
        }

        var value = String(assignment[assignment.index(after: eq)...])
        if let quote = value.first, quote == "\"" || quote == "'" {
            if value.count >= 2, value.last == quote {
                value = String(value.dropFirst().dropLast())
            } else if !value.dropFirst().contains(quote) {
                throw malformed("unterminated quote; multi-line values aren't supported")
            }
        }
        env[key] = value
    }
    return env
}

private func isValidEnvKey(_ key: String) -> Bool {
    guard let first = key.unicodeScalars.first else { return false }
    let firstValid = (first >= "A" && first <= "Z")
        || (first >= "a" && first <= "z")
        || first == "_"
    guard firstValid else { return false }
    return key.unicodeScalars.allSatisfy { scalar in
        (scalar >= "A" && scalar <= "Z")
            || (scalar >= "a" && scalar <= "z")
            || (scalar >= "0" && scalar <= "9")
            || scalar == "_"
    }
}

/// Top-level macOS system symlinks (`/tmp -> private/tmp`, `/var -> private/var`,
/// `/etc -> private/etc`) that legitimate absolute paths routinely traverse.
private let systemRootSymlinks: Set<String> = ["/tmp", "/var", "/etc"]

/// Read an env file, refusing symlinks on both the file itself and any ancestor
/// directory component: a project could ship a symlinked directory or file that
/// points at a secret elsewhere on the host.
private func readEnvFile(_ path: String) throws -> String {
    func unreadable() -> ValidationError {
        ValidationError("--env-file: cannot read \(path): \(String(cString: strerror(errno)))")
    }

    try rejectSymlinkComponents(in: path)

    // O_NOFOLLOW because the file could have been replaced since the check.
    let fd = open(path, O_RDONLY | O_NOFOLLOW)
    guard fd >= 0 else { throw unreadable() }
    let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    guard let data = try? handle.readToEnd() ?? Data(),
          let content = String(data: data, encoding: .utf8) else {
        throw ValidationError("--env-file: cannot read \(path) as UTF-8 text")
    }
    return content
}

private func rejectSymlinkComponents(in path: String) throws {
    let isAbsolute = path.hasPrefix("/")
    let parts = path.split(separator: "/", omittingEmptySubsequences: true)
    guard !parts.isEmpty else {
        throw ValidationError("--env-file: cannot read \(path): empty path")
    }

    var current = isAbsolute ? "" : "."
    for part in parts {
        current = isAbsolute ? "\(current)/\(part)" : (current == "." ? String(part) : "\(current)/\(part)")
        if isAbsolute && systemRootSymlinks.contains(current) {
            continue
        }
        var info = stat()
        guard lstat(current, &info) == 0 else {
            throw ValidationError("--env-file: cannot read \(path): \(String(cString: strerror(errno)))")
        }
        if info.st_mode & S_IFMT == S_IFLNK {
            throw ValidationError("--env-file: \(path) is a symlink; pass the file it points to instead")
        }
    }
}
