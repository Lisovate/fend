#!/usr/bin/env bash
# Smoke test for scripts/write-runtime-manifest.sh: the generated Rust has
# every item the host code uses, and unsafe input is rejected.

set -euo pipefail

cd "$(dirname "$0")/.."
unset FEND_RELEASE_OWNER_REPO

VERSION="0.1.0-alpha.3"
BUNDLE="fend-runtime-darwin-arm64-v${VERSION}.tar.xz"
SHA256="$(printf 'a%.0s' {1..64})"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
OUT="$TMP/runtime_manifest.rs"

die() {
    echo "fend: $*" >&2
    exit 1
}

generate() {
    bash scripts/write-runtime-manifest.sh \
        --version "$1" --bundle "$2" --sha256 "$3" --output "$OUT"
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

generate "$VERSION" "$BUNDLE" "$SHA256"
expect_line "pub const RUNTIME_VERSION: &str = \"$VERSION\";"
expect_line "pub const BUNDLE_NAME: &str = \"$BUNDLE\";"
expect_line "pub const BUNDLE_SHA256: &str = \"$SHA256\";"
expect_line "pub const BUNDLE_URL: &str = \"https://github.com/Lisovate/fend/releases/download/v$VERSION/$BUNDLE\";"
expect_line 'pub const SCHEMA_VERSION: u32 = 2;'
expect_line 'pub fn is_dev_build() -> bool {'
expect_line '    RUNTIME_VERSION == "dev" || BUNDLE_SHA256.is_empty()'

if command -v rustc >/dev/null 2>&1; then
    rustc --edition 2021 --crate-type lib --emit metadata -D warnings \
        --out-dir "$TMP" "$OUT" || die "generated manifest does not compile"
else
    echo "fend: rustc not found, skipping the compile check"
fi

# fend rejects a bundle whose schema is newer than the one baked into it.
grep -q '^        schema_version: 2,$' scripts/build-runtime-bundle.sh \
    || die "schema_version in build-runtime-bundle.sh does not match SCHEMA_VERSION"

NEWLINE=$'\n'
expect_rejected "a quote in the version" \
    generate '0.1.0"; const X: &str = "' "$BUNDLE" "$SHA256"
expect_rejected "a newline in the version" \
    generate "0.1.0${NEWLINE}" "fend-v0.1.0${NEWLINE}.tar.xz" "$SHA256"
expect_rejected "a leading v in the version" \
    generate "v$VERSION" "$BUNDLE" "$SHA256"
expect_rejected "an escape in the bundle" \
    generate "$VERSION" "\\u{22}-v${VERSION}.tar.xz" "$SHA256"
expect_rejected "a path in the bundle" \
    generate "$VERSION" "../$BUNDLE" "$SHA256"
expect_rejected "a bundle for another version" \
    generate "0.1.0-alpha.4" "$BUNDLE" "$SHA256"
expect_rejected "an uppercase SHA256" \
    generate "$VERSION" "$BUNDLE" "$(printf 'A%.0s' {1..64})"
for owner_repo in 'Lisovate' 'a/b/c' 'a/b"' "a/b${NEWLINE}" 'a/..'; do
    export FEND_RELEASE_OWNER_REPO="$owner_repo"
    expect_rejected "owner/repo $(printf '%q' "$owner_repo")" \
        generate "$VERSION" "$BUNDLE" "$SHA256"
done

echo "fend: write-runtime-manifest.sh smoke test passed"
