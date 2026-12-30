//! The guest runtime that belongs to this fend for macOS on Apple silicon.
//!
//! Development placeholder. Release builds overwrite this file using
//! scripts/write-runtime-manifest.sh, which must declare the same items.

pub const TARGET: super::RuntimeTarget = super::RuntimeTarget::DarwinArm64;
pub const RUNTIME_VERSION: &str = "dev";
pub const BUNDLE_NAME: &str = "";
pub const BUNDLE_SHA256: &str = "";
pub const BUNDLE_URL: &str = "";
pub const MANIFEST_SHA256: &str = "";
