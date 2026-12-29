// Development placeholder. Release builds overwrite this file using
// scripts/write-runtime-manifest.sh, which must declare the same members.

/// The guest runtime this binary was built for.
public enum RuntimeManifest {
    public static let runtimeVersion: String = "dev"
    public static let bundleName: String = ""
    public static let bundleSHA256: String = ""
    public static let bundleURL: String = ""
    /// Increased whenever older runtimes stop working with this fend.
    /// 2: fendd authenticates its connections.
    public static let schemaVersion: Int = 2

    /// True if no published runtime matches this binary, so it has to be built
    /// from source.
    public static var isDevBuild: Bool {
        return runtimeVersion == "dev" || bundleSHA256.isEmpty
    }
}
