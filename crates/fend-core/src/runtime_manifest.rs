//! The macOS guest runtime this binary was built for.
//!
//! Development placeholder. Release builds overwrite this file using
//! scripts/write-runtime-manifest.sh, which must declare the same items.

pub const RUNTIME_VERSION: &str = "dev";
pub const BUNDLE_NAME: &str = "";
pub const BUNDLE_SHA256: &str = "";
pub const BUNDLE_URL: &str = "";
/// Increased whenever older runtimes stop working with this fend.
/// 2: fendd authenticates its connections.
pub const SCHEMA_VERSION: u32 = 2;

/// True if no published runtime matches this binary.
pub fn is_dev_build() -> bool {
    RUNTIME_VERSION == "dev" || BUNDLE_SHA256.is_empty()
}
