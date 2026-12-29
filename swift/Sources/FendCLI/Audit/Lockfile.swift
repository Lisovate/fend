import Foundation

/// A single name@version entry resolved from a lockfile.
struct LockedPackage: Hashable {
    let name: String
    let version: String
}

/// Reasons the set of packages to audit can't be determined. Never treated as
/// an empty set, which would look like a clean audit.
enum LockfileError: LocalizedError {
    case notFound
    case installNotRecorded
    case outsideProject
    case unreadable(String)
    /// Advisories only cover packages from the npm registry.
    case notFromRegistry(String)

    var errorDescription: String? {
        switch self {
        case .notFound:
            return "no package-lock.json; run `npm install --package-lock-only` to create one"
        case .installNotRecorded:
            return "npm left no record of the installed packages in node_modules (requires npm 7 or later)"
        case .outsideProject:
            return "only installs into the current project can be audited, not --prefix or --global"
        case .unreadable(let message):
            return message
        case .notFromRegistry(let package):
            return "the lockfile doesn't install \(package) from the npm registry, so it can't be audited"
        }
    }
}

/// Minimal package-lock.json parser. Supports v1, v2, v3 schemas.
/// We only care about the flat set of {name, version} pairs to audit —
/// we don't care about the dep graph.
enum NPMLockfile {
    /// Packages pinned by the project's lockfile.
    static func load(from projectDir: URL) throws -> [LockedPackage] {
        sorted(try pinnedPackages(in: projectDir))
    }

    /// Packages that a finished `npm install` put on disk, plus those pinned by
    /// the lockfile.
    ///
    /// The lockfile alone isn't enough: `package-lock=false` in the project's
    /// `.npmrc` makes npm ignore it, so it could list harmless packages while
    /// others are installed. npm records the real tree in node_modules.
    static func loadInstalled(from projectDir: URL) throws -> [LockedPackage] {
        let nodeModules = projectDir.appendingPathComponent("node_modules")
        guard exists(nodeModules) else { return try load(from: projectDir) }

        let record = nodeModules.appendingPathComponent(".package-lock.json")
        guard exists(record) else { throw LockfileError.installNotRecorded }
        var packages = try parse(record)
        do {
            packages.formUnion(try pinnedPackages(in: projectDir))
        } catch LockfileError.notFound {
            // Installed without a lockfile; the record is complete by itself.
        }
        return sorted(packages)
    }

    private static func pinnedPackages(in projectDir: URL) throws -> Set<LockedPackage> {
        // npm prefers the shrinkwrap file when both exist.
        for name in ["npm-shrinkwrap.json", "package-lock.json"] {
            let url = projectDir.appendingPathComponent(name)
            if exists(url) { return try parse(url) }
        }
        throw LockfileError.notFound
    }

    private static func parse(_ url: URL) throws -> Set<LockedPackage> {
        let file = url.lastPathComponent
        guard let data = try? Data(contentsOf: url),
              let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
            throw LockfileError.unreadable("\(file) is not a readable JSON object")
        }

        var packages: Set<LockedPackage> = []
        let schema = (json["lockfileVersion"] as? Int) ?? 1
        switch schema {
        case 1:
            if let deps = json["dependencies"] as? [String: Any] {
                try collectV1(deps: deps, file: file, into: &packages)
            }
        case 2, 3:
            // Keyed by path. v2 also has v1-style "dependencies" for backwards
            // compatibility, but "packages" is authoritative.
            guard let entries = json["packages"] as? [String: Any] else {
                throw LockfileError.unreadable("\(file) has no package list")
            }
            for (path, value) in entries {
                // Other paths are the project itself and its workspaces, which
                // don't come from the registry.
                guard let marker = path.range(of: "node_modules/", options: .backwards) else { continue }
                guard let entry = value as? [String: Any] else {
                    throw LockfileError.unreadable("\(file) has an invalid entry for \(path)")
                }
                // A symlink to a directory of the project, such as a workspace.
                if entry["link"] as? Bool == true { continue }
                guard let version = entry["version"] as? String else {
                    throw LockfileError.unreadable("\(file) has no version for \(path)")
                }
                // An explicit name means the package is installed under an alias.
                let name = (entry["name"] as? String) ?? String(path[marker.upperBound...])
                let package = LockedPackage(name: name, version: version)
                try requireRegistryRelease(package, resolved: entry["resolved"] as? String)
                packages.insert(package)
            }
        default:
            throw LockfileError.unreadable("\(file) has unsupported lockfileVersion \(schema)")
        }
        return packages
    }

    private static func collectV1(
        deps: [String: Any],
        file: String,
        into out: inout Set<LockedPackage>
    ) throws {
        for (name, value) in deps {
            guard let entry = value as? [String: Any], let version = entry["version"] as? String else {
                throw LockfileError.unreadable("\(file) has no version for \(name)")
            }
            if !isLocalDirectory(version) {
                let package = try packageV1(name: name, version: version)
                try requireRegistryRelease(package, resolved: entry["resolved"] as? String)
                out.insert(package)
            }
            if let nested = entry["dependencies"] as? [String: Any] {
                try collectV1(deps: nested, file: file, into: &out)
            }
        }
    }

    /// In v1, the version of anything but a plain registry package is a spec:
    /// `npm:<name>@<version>` for an alias, otherwise a URL.
    private static func packageV1(name: String, version: String) throws -> LockedPackage {
        if version.hasPrefix("npm:"), let separator = version.lastIndex(of: "@") {
            let target = version[..<separator].dropFirst("npm:".count)
            if !target.isEmpty {
                return LockedPackage(
                    name: String(target), version: String(version[version.index(after: separator)...])
                )
            }
        }
        guard !version.contains(":") else { throw LockfileError.notFromRegistry(name) }
        return LockedPackage(name: name, version: version)
    }

    /// v1 doesn't mark links. npm links `file:` dependencies, unless they have
    /// one of these extensions, in which case it unpacks them.
    private static func isLocalDirectory(_ version: String) -> Bool {
        let lowercased = version.lowercased()
        return lowercased.hasPrefix("file:")
            && ![".tgz", ".tar.gz", ".tar"].contains { lowercased.hasSuffix($0) }
    }

    /// Throw unless npm downloads `package` from the registry under that very
    /// name and version. Otherwise the advisories for them say nothing about the
    /// code that gets installed.
    ///
    /// `resolved` is missing for packages bundled inside another one, and for
    /// those npm still has to look up in the registry.
    private static func requireRegistryRelease(_ package: LockedPackage, resolved: String?) throws {
        guard let resolved else { return }
        let unscopedName = package.name.split(separator: "/").last.map(String.init) ?? package.name
        let tarball = "/\(package.name)/-/\(unscopedName)-\(package.version).tgz"
        // Compared as a whole rather than parsed, because npm could parse an
        // unusual URL differently. Scopes may be written as `@scope%2fname`, and
        // the fragment may hold a checksum.
        let url = resolved.prefix { $0 != "#" }
            .replacingOccurrences(of: "%2f", with: "/", options: .caseInsensitive)
        guard registries.contains(where: { url == $0 + tarball }) else {
            throw LockfileError.notFromRegistry("\(package.name)@\(package.version)")
        }
    }

    private static let registries = [
        "https://registry.npmjs.org", "http://registry.npmjs.org",
        "https://registry.yarnpkg.com", "http://registry.yarnpkg.com",
    ]

    private static func exists(_ url: URL) -> Bool {
        FileManager.default.fileExists(atPath: url.path)
    }

    private static func sorted(_ packages: Set<LockedPackage>) -> [LockedPackage] {
        packages.sorted { ($0.name, $0.version) < ($1.name, $1.version) }
    }
}
