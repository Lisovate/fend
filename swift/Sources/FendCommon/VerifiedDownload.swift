import CryptoKit
import Foundation

/// Fetch `url` into `destination`. Redirects may not leave HTTPS.
func downloadFile(from url: URL, to destination: URL) throws {
    let curl = Process()
    curl.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
    curl.arguments = [
        "--proto", "=https",
        "--proto-redir", "=https",
        "-fsSL",
        "-o", destination.path,
        url.absoluteString,
    ]
    curl.standardOutput = FileHandle.nullDevice
    curl.standardError = FileHandle.nullDevice
    try curl.run()
    curl.waitUntilExit()
    guard curl.terminationStatus == 0 else {
        throw FendError.missingRuntime("Failed to download \(url.absoluteString)")
    }
}

/// Download `fileName` from `baseURL` into `directory`, checking it against the
/// `SHASUMS256.txt` published next to it. Returns the verified file.
func downloadVerified(fileName: String, baseURL: URL, into directory: URL) throws -> URL {
    let checksumsFile = directory.appendingPathComponent("SHASUMS256.txt")
    try downloadFile(from: baseURL.appendingPathComponent("SHASUMS256.txt"), to: checksumsFile)
    let checksums = try String(contentsOf: checksumsFile, encoding: .utf8)

    let file = directory.appendingPathComponent(fileName)
    try downloadFile(from: baseURL.appendingPathComponent(fileName), to: file)
    try verifyChecksum(of: file, named: fileName, checksums: checksums)
    return file
}

/// Throw unless `checksums` lists `fileName` with the SHA-256 of `file`.
func verifyChecksum(of file: URL, named fileName: String, checksums: String) throws {
    guard let expected = expectedChecksum(for: fileName, in: checksums) else {
        throw FendError.checksumMismatch("SHASUMS256.txt has no entry for \(fileName)")
    }
    let actual = try sha256Hex(of: file)
    guard actual == expected else {
        throw FendError.checksumMismatch("\(fileName): expected \(expected), got \(actual)")
    }
}

/// Look up the digest for an exact file name in `<64-hex>  <filename>` lines.
func expectedChecksum(for fileName: String, in checksums: String) -> String? {
    let hexDigits = Set("0123456789abcdef")
    for line in checksums.split(whereSeparator: \.isNewline) {
        let fields = line.split(whereSeparator: \.isWhitespace)
        guard fields.count == 2, fields[1] == fileName else { continue }
        let digest = fields[0].lowercased()
        let isSHA256 = digest.count == 64 && digest.allSatisfy { hexDigits.contains($0) }
        return isSHA256 ? digest : nil
    }
    return nil
}

func sha256Hex(of file: URL) throws -> String {
    let handle = try FileHandle(forReadingFrom: file)
    defer { try? handle.close() }
    var hasher = SHA256()
    while let chunk = try handle.read(upToCount: 1 << 20), !chunk.isEmpty {
        hasher.update(data: chunk)
    }
    return hasher.finalize().map { String(format: "%02x", $0) }.joined()
}
