#!/usr/bin/env bash
# Smoke test for scripts/write-runtime-manifest.sh: for every target the
# generated Rust has the items the host code uses, and unsafe input is rejected.

set -euo pipefail

cd "$(dirname "$0")/.."
unset FEND_RELEASE_OWNER_REPO

VERSION="0.1.0-alpha.3"
SHA256="$(printf 'a%.0s' {1..64})"
MANIFEST_SHA256="$(printf 'b%.0s' {1..64})"
RUNTIME_BUNDLE="crates/fend-core/src/runtime_bundle"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
OUT="$TMP/pinned.rs"

die() {
    echo "fend: $*" >&2
    exit 1
}

# Arguments: target, version, bundle, SHA256, SHA256 of the manifest.
generate() {
    bash scripts/write-runtime-manifest.sh --target "$1" --version "$2" \
        --bundle "$3" --sha256 "$4" --manifest-sha256 "$5" --output "$OUT"
}

# The whole line has to match.
expect_line() {
    grep -qxF -- "$1" "$OUT" || die "generated manifest is missing: $1"
}

expect_rejected() {
    local label="$1"
    shift
    rm -f "$OUT"
    if "$@" >/dev/null 2>&1; then
        die "accepted $label"
    fi
    [ ! -e "$OUT" ] || die "wrote a manifest despite $label"
}

# The declared items, without their values.
items() {
    sed -n 's/^\(pub [^=]*\) =.*/\1/p' "$1"
}

test_target() {
    local target="$1" variant="$2" module="$3"
    local bundle="fend-runtime-${target}-v${VERSION}.tar.xz"

    generate "$target" "$VERSION" "$bundle" "$SHA256" "$MANIFEST_SHA256"
    expect_line "pub const TARGET: super::RuntimeTarget = super::RuntimeTarget::$variant;"
    expect_line "pub const RUNTIME_VERSION: &str = \"$VERSION\";"
    expect_line "pub const BUNDLE_NAME: &str = \"$bundle\";"
    expect_line "pub const BUNDLE_SHA256: &str = \"$SHA256\";"
    expect_line "pub const BUNDLE_URL: &str = \"https://github.com/Lisovate/fend/releases/download/v$VERSION/$bundle\";"
    expect_line "pub const MANIFEST_SHA256: &str = \"$MANIFEST_SHA256\";"
    [ "$(items "$OUT")" = "$(items "$RUNTIME_BUNDLE/$module.rs")" ] \
        || die "generated manifest and $module.rs declare different items"

    if command -v rustc >/dev/null 2>&1; then
        # The module needs what its parent, runtime_bundle.rs, declares.
        printf '%s\n' 'pub enum RuntimeTarget { DarwinArm64, LinuxX86_64 }' \
            'pub mod pinned;' > "$TMP/lib.rs"
        rustc --edition 2021 --crate-type lib --emit metadata -D warnings \
            --out-dir "$TMP" "$TMP/lib.rs" || die "generated manifest does not compile"
    else
        echo "fend: rustc not found, skipping the compile check"
    fi
}

test_target darwin-arm64 DarwinArm64 darwin_arm64
test_target linux-x86_64 LinuxX86_64 linux_x86_64

# fend rejects a bundle whose schema is not the one it was built for.
SCHEMA="$(sed -n 's/^pub const SCHEMA_VERSION: u32 = \([0-9]*\);$/\1/p' "$RUNTIME_BUNDLE.rs")"
[ -n "$SCHEMA" ] || die "cannot find SCHEMA_VERSION in $RUNTIME_BUNDLE.rs"
grep -q "^        schema_version: $SCHEMA,\$" scripts/build-runtime-bundle.sh \
    || die "schema_version in build-runtime-bundle.sh is not SCHEMA_VERSION, $SCHEMA"

NEWLINE=$'\n'
TARGET="linux-x86_64"
BUNDLE="fend-runtime-${TARGET}-v${VERSION}.tar.xz"
expect_rejected "an unknown target" \
    generate "linux-arm64" "$VERSION" "fend-runtime-linux-arm64-v${VERSION}.tar.xz" "$SHA256" "$MANIFEST_SHA256"
expect_rejected "the bundle of another target" \
    generate "$TARGET" "$VERSION" "fend-runtime-darwin-arm64-v${VERSION}.tar.xz" "$SHA256" "$MANIFEST_SHA256"
expect_rejected "a quote in the version" \
    generate "$TARGET" '0.1.0"; const X: &str = "' "$BUNDLE" "$SHA256" "$MANIFEST_SHA256"
expect_rejected "a newline in the version" \
    generate "$TARGET" "0.1.0${NEWLINE}" "fend-runtime-${TARGET}-v0.1.0${NEWLINE}.tar.xz" "$SHA256" "$MANIFEST_SHA256"
expect_rejected "a leading v in the version" \
    generate "$TARGET" "v$VERSION" "fend-runtime-${TARGET}-vv${VERSION}.tar.xz" "$SHA256" "$MANIFEST_SHA256"
expect_rejected "an escape in the bundle" \
    generate "$TARGET" "$VERSION" "\\u{22}-v${VERSION}.tar.xz" "$SHA256" "$MANIFEST_SHA256"
expect_rejected "a path in the bundle" \
    generate "$TARGET" "$VERSION" "../$BUNDLE" "$SHA256" "$MANIFEST_SHA256"
expect_rejected "a bundle for another version" \
    generate "$TARGET" "0.1.0-alpha.4" "$BUNDLE" "$SHA256" "$MANIFEST_SHA256"
expect_rejected "an uppercase SHA256" \
    generate "$TARGET" "$VERSION" "$BUNDLE" "$(printf 'A%.0s' {1..64})" "$MANIFEST_SHA256"
expect_rejected "a missing manifest SHA256" \
    generate "$TARGET" "$VERSION" "$BUNDLE" "$SHA256" ""
expect_rejected "a short manifest SHA256" \
    generate "$TARGET" "$VERSION" "$BUNDLE" "$SHA256" "abc"
for owner_repo in 'Lisovate' 'a/b/c' 'a/b"' "a/b${NEWLINE}" 'a/..'; do
    export FEND_RELEASE_OWNER_REPO="$owner_repo"
    expect_rejected "owner/repo $(printf '%q' "$owner_repo")" \
        generate "$TARGET" "$VERSION" "$BUNDLE" "$SHA256" "$MANIFEST_SHA256"
done

echo "fend: write-runtime-manifest.sh smoke test passed"
