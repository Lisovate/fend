#!/usr/bin/env bash
# Build the guest runtime for one target as a single distributable bundle.
#
# Produces, with NAME=fend-runtime-<target>-v<VERSION>:
#   <output-dir>/NAME.tar.xz
#   <output-dir>/NAME.tar.xz.sha256
#   <output-dir>/NAME.manifest.json   (per-file SHAs, fendd version, kernel source)
#
# Targets are named after the host. The guest has the same architecture:
#   darwin-arm64   aarch64 guest
#   linux-x86_64   x86_64 guest
#
# Bundle contents (untarred):
#   vmlinuz, initrd, rootfs.img, manifest.json
#
# fendd and the kernel modules are part of the initrd (build-initrd.sh), so
# rootfs.img is a plain Ubuntu (rootfs.Dockerfile, oci-to-rootfs.sh).
#
# Every download is verified before use, and any mismatch aborts the build:
#   kernel          SHA256SUMS, signed by the Ubuntu cloud image key
#   kernel modules  InRelease (signed by the Ubuntu archive key)
#                   -> Packages.gz SHA256 -> .deb SHA256
#   busybox, musl   apk verify, against the keys in the Alpine image
#   rootfs packages apt inside the ubuntu:24.04 image
#
# Claude Code is not part of the bundle. The guest reads it from the host's
# tools directory, mounted at /opt/tools.
#
# Designed for CI on an Ubuntu runner with the architecture of the guest:
# ubuntu-24.04-arm for darwin-arm64, ubuntu-24.04 for linux-x86_64.
#
# Requirements on the runner:
#   - curl, cpio, gzip, tar, zstd, xz, sha256sum, file, jq, strings, dpkg-deb
#   - gpgv and the ubuntu-keyring package
#   - docker (used for the Alpine packages and rootfs.img)
#   - a fendd built from this repo's fendd/ for <arch>-unknown-linux-musl
#
# Usage:
#   (cd fendd && cargo build --release --locked --target x86_64-unknown-linux-musl --bin fendd)
#   ./scripts/build-runtime-bundle.sh \
#       --target linux-x86_64 \
#       --version 0.1.0-alpha.3 \
#       --output-dir /tmp/fend-runtime-out

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

die() {
    echo "fend: $*" >&2
    exit 1
}

# ─── arg parsing ─────────────────────────────────────────────────────

TARGET=""
VERSION=""
FENDD_BIN="${FENDD_BIN:-}"
OUTPUT_DIR=""

usage() {
    cat <<'EOF'
usage: ./scripts/build-runtime-bundle.sh [options]

options:
  --target TARGET           darwin-arm64 or linux-x86_64. Default: the one whose
                            guests have the architecture of this machine.
  --version VERSION         Fend version this bundle is for (no leading v).
  --fendd-bin PATH          Static musl fendd binary to embed in the initrd.
                            Default: $FENDD_BIN, then the release build in
                            fendd/target/.
  --output-dir PATH         Where to write bundle + manifest + sha256 sidecar.
  -h, --help                Show this help.
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        -h|--help) usage; exit 0 ;;
        --target|--version|--fendd-bin|--output-dir)
            [ $# -ge 2 ] || die "$1 needs a value"
            case "$1" in
                --target) TARGET="$2" ;;
                --version) VERSION="$2" ;;
                --fendd-bin) FENDD_BIN="$2" ;;
                --output-dir) OUTPUT_DIR="$2" ;;
            esac
            shift 2
            ;;
        *) echo "fend: unknown option: $1" >&2; usage >&2; exit 1 ;;
    esac
done

[ -n "$VERSION" ] || die "--version is required"
VERSION_RE='^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'
[[ "$VERSION" =~ $VERSION_RE ]] \
    || die "--version must be semver without a leading v, got: $(printf '%q' "$VERSION")"

# ─── target ──────────────────────────────────────────────────────────

if [ -z "$TARGET" ]; then
    case "$(uname -s):$(uname -m)" in
        Linux:x86_64) TARGET="linux-x86_64" ;;
        Darwin:arm64|Linux:aarch64) TARGET="darwin-arm64" ;;
        *) die "no default target for $(uname -s) $(uname -m), use --target" ;;
    esac
fi

# KERNEL_FORMAT and FENDD_FORMAT are part of what `file` prints.
case "$TARGET" in
    darwin-arm64)
        ARCH="aarch64"
        DEB_ARCH="arm64"
        KERNEL_FORMAT="ARM64"
        FENDD_FORMAT="aarch64"
        UBUNTU_ARCHIVE="https://ports.ubuntu.com/ubuntu-ports"
        ;;
    linux-x86_64)
        ARCH="x86_64"
        DEB_ARCH="amd64"
        KERNEL_FORMAT="bzImage"
        FENDD_FORMAT="x86-64"
        # Plain HTTP, as in Ubuntu's own sources: everything from there is
        # checked against the archive key.
        UBUNTU_ARCHIVE="http://archive.ubuntu.com/ubuntu"
        ;;
    *) die "--target must be darwin-arm64 or linux-x86_64, got: $(printf '%q' "$TARGET")" ;;
esac
DOCKER_PLATFORM="linux/${DEB_ARCH}"
FENDD_TARGET="${ARCH}-unknown-linux-musl"
FENDD_BIN="${FENDD_BIN:-${PROJECT_ROOT}/fendd/target/${FENDD_TARGET}/release/fendd}"

# ─── tool prereqs ────────────────────────────────────────────────────

for tool in curl cpio gzip tar zstd xz sha256sum file jq strings dpkg-deb gpgv docker; do
    command -v "$tool" >/dev/null 2>&1 || die "missing required tool: $tool"
done

ARCHIVE_KEYRING="/usr/share/keyrings/ubuntu-archive-keyring.gpg"
CLOUDIMAGE_KEYRING="/usr/share/keyrings/ubuntu-cloudimage-keyring.gpg"
for keyring in "$ARCHIVE_KEYRING" "$CLOUDIMAGE_KEYRING"; do
    [ -f "$keyring" ] || die "missing $keyring (install the ubuntu-keyring package)"
done

docker info >/dev/null 2>&1 || die "docker daemon not running on the runner"

if [ ! -x "$FENDD_BIN" ]; then
    echo "fend: fendd binary not found or not executable at $FENDD_BIN" >&2
    echo "      build it first: cd fendd && cargo build --release --locked --target ${FENDD_TARGET} --bin fendd" >&2
    exit 1
fi

# Root filesystems don't have to contain the libraries of a dynamic one.
FENDD_TYPE="$(file -bL "$FENDD_BIN")"
[[ "$FENDD_TYPE" == *"ELF 64-bit"*"$FENDD_FORMAT"*static* ]] \
    || die "fendd is not a static ${ARCH} ELF binary: $FENDD_TYPE"

# ─── workspace ───────────────────────────────────────────────────────

if [ -z "$OUTPUT_DIR" ]; then
    OUTPUT_DIR="$(mktemp -d -t fend-runtime-bundle-XXXXXX)"
    echo "fend: no --output-dir given, using $OUTPUT_DIR"
fi
mkdir -p "$OUTPUT_DIR"
# Later steps run from other directories, so a relative path would break.
OUTPUT_DIR="$(cd "$OUTPUT_DIR" && pwd)"

WORK_DIR="$(mktemp -d -t fend-runtime-work-XXXXXX)"
STAGE_DIR="$(mktemp -d -t fend-runtime-stage-XXXXXX)"
trap 'rm -rf "$WORK_DIR" "$STAGE_DIR"' EXIT

KERNEL_PATH="$STAGE_DIR/vmlinuz"
INITRD_PATH="$STAGE_DIR/initrd"
ROOTFS_PATH="$STAGE_DIR/rootfs.img"

UBUNTU_BASE="https://cloud-images.ubuntu.com/releases/noble/release/unpacked"
KERNEL_FILE="ubuntu-24.04-server-cloudimg-${DEB_ARCH}-vmlinuz-generic"
ALPINE_VERSION="3.21"
ALPINE_REPO="https://dl-cdn.alpinelinux.org/alpine/v${ALPINE_VERSION}/main"

echo "fend: building ${TARGET} runtime bundle for v${VERSION}"
echo "  fendd:  $FENDD_BIN"
echo "  stage:  $STAGE_DIR"
echo "  work:   $WORK_DIR"
echo "  output: $OUTPUT_DIR"

# ─── download + verification helpers ─────────────────────────────────

fetch() {
    local url="$1" dest="$2" protocol="=https"
    # Everything else has to be HTTPS, see UBUNTU_ARCHIVE.
    [[ "$url" != http://archive.ubuntu.com/* ]] || protocol="=http,https"
    curl --proto "$protocol" --proto-redir "$protocol" --tlsv1.2 \
        --fail --silent --show-error --location \
        --retry 5 --retry-all-errors --retry-delay 2 \
        --output "$dest" "$url" \
        || die "download failed: $url"
}

verify_sha256() {
    local path="$1" expected="$2" label="$3" actual
    [[ "$expected" =~ ^[a-f0-9]{64}$ ]] || die "no SHA256 on record for $label"
    actual="$(sha256sum "$path" | cut -d' ' -f1)"
    [ "$actual" = "$expected" ] \
        || die "SHA256 mismatch for $label: expected $expected, got $actual"
}

# SHA256 of a file listed in a sha256sum-style SHA256SUMS.
sums_sha256() {
    local sums="$1" name="$2"
    awk -v name="$name" '
        { file = $2; sub(/^\*/, "", file) }
        file == name && !seen { print $1; seen = 1 }
    ' "$sums"
}

# SHA256 of an index file listed in an apt Release file.
release_sha256() {
    local release="$1" name="$2"
    awk -v name="$name" '
        /^[^ ]/ { in_sha256 = ($1 == "SHA256:"); next }
        in_sha256 && $3 == name && !seen { print $1; seen = 1 }
    ' "$release"
}

# "<Filename> <SHA256>" of a package in an apt Packages file, or nothing.
packages_entry() {
    local packages="$1" name="$2"
    awk -v name="$name" '
        /^$/ { package = "" }
        $1 == "Package:" { package = $2 }
        package == name && $1 == "Filename:" && !filename { filename = $2 }
        package == name && $1 == "SHA256:" && !sha256 { sha256 = $2 }
        END { if (filename && sha256) print filename, sha256 }
    ' "$packages"
}

# Download a .deb from the Ubuntu archive, checked back to the archive key.
fetch_ubuntu_deb() {
    local package="$1" dest="$2"
    local suite dir entry index="main/binary-${DEB_ARCH}/Packages.gz"

    for suite in noble-updates noble-security noble; do
        dir="${WORK_DIR}/apt/${suite}"
        mkdir -p "$dir"

        fetch "${UBUNTU_ARCHIVE}/dists/${suite}/InRelease" "${dir}/InRelease"
        # Read hashes only from gpgv's output, which is the signed text.
        gpgv --quiet --keyring "$ARCHIVE_KEYRING" \
            --output "${dir}/Release" "${dir}/InRelease" \
            || die "bad signature on the ${suite} InRelease file"

        fetch "${UBUNTU_ARCHIVE}/dists/${suite}/${index}" "${dir}/Packages.gz"
        verify_sha256 "${dir}/Packages.gz" \
            "$(release_sha256 "${dir}/Release" "$index")" "${suite} ${index}"
        gunzip -f "${dir}/Packages.gz"

        entry="$(packages_entry "${dir}/Packages" "$package")"
        if [ -n "$entry" ]; then
            fetch "${UBUNTU_ARCHIVE}/${entry% *}" "$dest"
            verify_sha256 "$dest" "${entry#* }" "$package"
            echo "  verified: $package (${suite})"
            return
        fi
    done

    die "$package is not in the Ubuntu noble ${DEB_ARCH} package indexes"
}

# ─── step 1: kernel ──────────────────────────────────────────────────

echo "fend: downloading Ubuntu 24.04 ${DEB_ARCH} cloud kernel..."
fetch "${UBUNTU_BASE}/SHA256SUMS" "${WORK_DIR}/SHA256SUMS"
fetch "${UBUNTU_BASE}/SHA256SUMS.gpg" "${WORK_DIR}/SHA256SUMS.gpg"
gpgv --quiet --keyring "$CLOUDIMAGE_KEYRING" \
    "${WORK_DIR}/SHA256SUMS.gpg" "${WORK_DIR}/SHA256SUMS" \
    || die "bad signature on the Ubuntu cloud image SHA256SUMS"

fetch "${UBUNTU_BASE}/${KERNEL_FILE}" "${WORK_DIR}/vmlinuz.gz"
verify_sha256 "${WORK_DIR}/vmlinuz.gz" \
    "$(sums_sha256 "${WORK_DIR}/SHA256SUMS" "$KERNEL_FILE")" "$KERNEL_FILE"

if [[ "$(file -b "${WORK_DIR}/vmlinuz.gz")" == *gzip* ]]; then
    gunzip -c "${WORK_DIR}/vmlinuz.gz" > "$KERNEL_PATH"
else
    mv "${WORK_DIR}/vmlinuz.gz" "$KERNEL_PATH"
fi

KERNEL_TYPE="$(file -b "$KERNEL_PATH")"
[[ "$KERNEL_TYPE" == *"$KERNEL_FORMAT"* ]] \
    || die "kernel is not in ${KERNEL_FORMAT} format: $KERNEL_TYPE"
echo "  kernel: $(du -h "$KERNEL_PATH" | cut -f1) (${KERNEL_TYPE})"

# ─── step 2: busybox + musl from Alpine ──────────────────────────────

echo "fend: downloading Alpine busybox + musl..."
APK_DIR="${WORK_DIR}/apk"
mkdir -p "$APK_DIR"
# apk checks the repository index signature on fetch. `apk verify` then checks
# each package's checksums and signature, and fails on any untrusted package.
# $1 is expanded by the shell in the container.
# shellcheck disable=SC2016
docker run --rm --platform "$DOCKER_PLATFORM" \
    -v "${APK_DIR}:/out" \
    "alpine:${ALPINE_VERSION}" /bin/sh -euc '
        echo "$1" > /etc/apk/repositories
        apk fetch --no-cache --output /out busybox musl
        apk verify /out/*.apk
    ' sh "$ALPINE_REPO"

extract_apk_file() {
    local package="$1" member="$2"
    local -a apks
    apks=("$APK_DIR/$package"-[0-9]*.apk)
    if [ "${#apks[@]}" -ne 1 ] || [ ! -f "${apks[0]}" ]; then
        die "expected exactly one $package apk in $APK_DIR"
    fi
    tar -xzf "${apks[0]}" -C "$APK_DIR" "$member" \
        || die "failed to extract $member from ${apks[0]##*/}"
    [ -f "$APK_DIR/$member" ] || die "$member in ${apks[0]##*/} is not a regular file"
    echo "  ${apks[0]##*/}: $member"
}
extract_apk_file busybox bin/busybox
extract_apk_file musl "lib/ld-musl-${ARCH}.so.1"
BUSYBOX_PATH="$APK_DIR/bin/busybox"
MUSL_PATH="$APK_DIR/lib/ld-musl-${ARCH}.so.1"

# ─── step 3: Ubuntu kernel modules deb ───────────────────────────────

echo "fend: downloading kernel modules..."
KVER="$(strings "$KERNEL_PATH" \
    | awk '!seen && match($0, /[0-9]+\.[0-9]+\.[0-9]+-[0-9]+-generic/) {
               print substr($0, RSTART, RLENGTH); seen = 1 }')"
# Modules only load into the exact kernel they were built for, so don't guess.
[ -n "$KVER" ] || die "could not detect the kernel version"

fetch_ubuntu_deb "linux-modules-${KVER}" "${WORK_DIR}/modules.deb"
dpkg-deb -x "${WORK_DIR}/modules.deb" "${WORK_DIR}/modules_extract"

# ─── step 4: initramfs ───────────────────────────────────────────────

echo "fend: building initramfs..."
bash "${SCRIPT_DIR}/build-initrd.sh" --fendd "$FENDD_BIN" \
    --busybox "$BUSYBOX_PATH" --musl "$MUSL_PATH" \
    --modules "${WORK_DIR}/modules_extract" --output "$INITRD_PATH"

# ─── step 5: rootfs.img via Docker ───────────────────────────────────

echo "fend: building rootfs.img via docker..."
ROOTFS_IMAGE="fend-rootfs-builder"
docker build --platform "$DOCKER_PLATFORM" -t "$ROOTFS_IMAGE" - \
    < "${SCRIPT_DIR}/rootfs.Dockerfile" >/dev/null
bash "${SCRIPT_DIR}/oci-to-rootfs.sh" --engine docker --platform "$DOCKER_PLATFORM" \
    "$ROOTFS_IMAGE" "$ROOTFS_PATH"
docker rmi "$ROOTFS_IMAGE" >/dev/null 2>&1 || true

# ─── step 6: manifest ────────────────────────────────────────────────

echo "fend: writing manifest..."
KERNEL_SHA="$(sha256sum "$KERNEL_PATH" | cut -d' ' -f1)"
INITRD_SHA="$(sha256sum "$INITRD_PATH" | cut -d' ' -f1)"
ROOTFS_SHA="$(sha256sum "$ROOTFS_PATH" | cut -d' ' -f1)"
FENDD_SHA="$(sha256sum "$FENDD_BIN" | cut -d' ' -f1)"

# Keep schema_version in step with SCHEMA_VERSION in
# crates/fend-core/src/runtime_bundle.rs: fend rejects bundles with another one.
MANIFEST_PATH="$STAGE_DIR/manifest.json"
jq -n \
    --arg version "$VERSION" \
    --arg target "$TARGET" \
    --arg kver "$KVER" \
    --arg kernel_source "${UBUNTU_BASE}/${KERNEL_FILE}" \
    --arg fendd_sha "$FENDD_SHA" \
    --arg kernel_sha "$KERNEL_SHA" \
    --arg initrd_sha "$INITRD_SHA" \
    --arg rootfs_sha "$ROOTFS_SHA" \
    '{
        schema_version: 3,
        runtime_version: $version,
        target: $target,
        kernel_version: $kver,
        kernel_source: $kernel_source,
        fendd_sha256: $fendd_sha,
        files: {
            "vmlinuz":    { sha256: $kernel_sha },
            "initrd":     { sha256: $initrd_sha },
            "rootfs.img": { sha256: $rootfs_sha }
        }
    }' > "$MANIFEST_PATH"

# ─── step 7: tar + xz bundle (native liblzma in macOS /usr/bin/tar) ──

BASE_NAME="fend-runtime-${TARGET}-v${VERSION}"
BUNDLE_NAME="${BASE_NAME}.tar.xz"
BUNDLE_PATH="$OUTPUT_DIR/$BUNDLE_NAME"

echo "fend: compressing bundle..."
tar -C "$STAGE_DIR" --owner=0 --group=0 --mtime='@0' \
    -cf - vmlinuz initrd rootfs.img manifest.json \
    | xz -6 -T0 -c > "$BUNDLE_PATH"

BUNDLE_SHA="$(sha256sum "$BUNDLE_PATH" | cut -d' ' -f1)"
echo "$BUNDLE_SHA  $BUNDLE_NAME" > "${BUNDLE_PATH}.sha256"

# Also copy the manifest to the output dir as a sidecar so consumers
# can read versions without untarring. write-runtime-manifest.sh needs its SHA.
cp "$MANIFEST_PATH" "$OUTPUT_DIR/${BASE_NAME}.manifest.json"

echo ""
echo "fend: runtime bundle ready"
echo "  bundle:  $BUNDLE_PATH"
echo "  sha256:  $BUNDLE_SHA"
echo "  size:    $(du -h "$BUNDLE_PATH" | cut -f1)"
echo ""
