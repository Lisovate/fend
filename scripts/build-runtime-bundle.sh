#!/usr/bin/env bash
# Build the macOS arm64 guest runtime as a single distributable bundle.
#
# Produces:
#   <output-dir>/fend-runtime-darwin-arm64-v<VERSION>.tar.xz
#   <output-dir>/fend-runtime-darwin-arm64-v<VERSION>.tar.xz.sha256
#   <output-dir>/manifest.json   (per-file SHAs, fendd version, kernel source)
#
# Bundle contents (untarred):
#   vmlinuz, initrd, rootfs.img, manifest.json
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
# Designed for CI on an Ubuntu arm64 runner (ubuntu-24.04-arm).
#
# Requirements on the runner:
#   - curl, cpio, gzip, tar, zstd, xz, sha256sum, file, jq, strings, dpkg-deb
#   - gpgv and the ubuntu-keyring package
#   - docker (used for the Alpine packages and the rootfs.img mke2fs step)
#   - an aarch64-unknown-linux-musl fendd built from this repo's fendd/
#
# Usage:
#   (cd fendd && cargo build --release --locked --target aarch64-unknown-linux-musl --bin fendd)
#   ./scripts/build-runtime-bundle.sh \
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

VERSION=""
FENDD_BIN="${FENDD_BIN:-${PROJECT_ROOT}/fendd/target/aarch64-unknown-linux-musl/release/fendd}"
OUTPUT_DIR=""

usage() {
    cat <<'EOF'
usage: ./scripts/build-runtime-bundle.sh [options]

options:
  --version VERSION         Fend version this bundle is for (no leading v).
  --fendd-bin PATH          aarch64-musl fendd binary to embed in the rootfs.
                            Default: $FENDD_BIN, then the release build in
                            fendd/target/.
  --output-dir PATH         Where to write bundle + manifest + sha256 sidecar.
  -h, --help                Show this help.
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        -h|--help) usage; exit 0 ;;
        --version|--fendd-bin|--output-dir)
            [ $# -ge 2 ] || die "$1 needs a value"
            case "$1" in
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
    echo "      build it first: cd fendd && cargo build --release --locked --target aarch64-unknown-linux-musl --bin fendd" >&2
    exit 1
fi

FENDD_TYPE="$(file -b "$FENDD_BIN")"
[[ "$FENDD_TYPE" == *"ELF 64-bit"*aarch64* ]] \
    || die "fendd is not an aarch64 ELF binary: $FENDD_TYPE"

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
UBUNTU_PORTS="https://ports.ubuntu.com/ubuntu-ports"
KERNEL_FILE="ubuntu-24.04-server-cloudimg-arm64-vmlinuz-generic"
ALPINE_VERSION="3.21"
ALPINE_REPO="https://dl-cdn.alpinelinux.org/alpine/v${ALPINE_VERSION}/main"

echo "fend: building runtime bundle for v${VERSION}"
echo "  fendd:  $FENDD_BIN"
echo "  stage:  $STAGE_DIR"
echo "  work:   $WORK_DIR"
echo "  output: $OUTPUT_DIR"

# ─── download + verification helpers ─────────────────────────────────

fetch() {
    local url="$1" dest="$2"
    curl --proto '=https' --proto-redir '=https' --tlsv1.2 \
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

# Download a .deb from the Ubuntu ports archive, checked back to the archive key.
fetch_ubuntu_deb() {
    local package="$1" dest="$2"
    local suite dir entry index="main/binary-arm64/Packages.gz"

    for suite in noble-updates noble-security noble; do
        dir="${WORK_DIR}/apt/${suite}"
        mkdir -p "$dir"

        fetch "${UBUNTU_PORTS}/dists/${suite}/InRelease" "${dir}/InRelease"
        # Read hashes only from gpgv's output, which is the signed text.
        gpgv --quiet --keyring "$ARCHIVE_KEYRING" \
            --output "${dir}/Release" "${dir}/InRelease" \
            || die "bad signature on the ${suite} InRelease file"

        fetch "${UBUNTU_PORTS}/dists/${suite}/${index}" "${dir}/Packages.gz"
        verify_sha256 "${dir}/Packages.gz" \
            "$(release_sha256 "${dir}/Release" "$index")" "${suite} ${index}"
        gunzip -f "${dir}/Packages.gz"

        entry="$(packages_entry "${dir}/Packages" "$package")"
        if [ -n "$entry" ]; then
            fetch "${UBUNTU_PORTS}/${entry% *}" "$dest"
            verify_sha256 "$dest" "${entry#* }" "$package"
            echo "  verified: $package (${suite})"
            return
        fi
    done

    die "$package is not in the Ubuntu noble arm64 package indexes"
}

# ─── step 1: kernel ──────────────────────────────────────────────────

echo "fend: downloading Ubuntu 24.04 arm64 cloud kernel..."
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
[[ "$KERNEL_TYPE" == *ARM64* ]] \
    || die "kernel is not ARM64 boot Image format: $KERNEL_TYPE"
echo "  kernel: $(du -h "$KERNEL_PATH" | cut -f1) (${KERNEL_TYPE})"

# ─── step 2: busybox + musl from Alpine ──────────────────────────────

echo "fend: downloading Alpine busybox + musl..."
APK_DIR="${WORK_DIR}/apk"
mkdir -p "$APK_DIR"
# apk checks the repository index signature on fetch. `apk verify` then checks
# each package's checksums and signature, and fails on any untrusted package.
# $1 is expanded by the shell in the container.
# shellcheck disable=SC2016
docker run --rm --platform linux/arm64 \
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
extract_apk_file musl lib/ld-musl-aarch64.so.1
BUSYBOX_PATH="$APK_DIR/bin/busybox"
MUSL_PATH="$APK_DIR/lib/ld-musl-aarch64.so.1"

# ─── step 3: Ubuntu kernel modules deb ───────────────────────────────

echo "fend: downloading kernel modules..."
KVER="$(strings "$KERNEL_PATH" \
    | awk '!seen && match($0, /^[0-9]+\.[0-9]+\.[0-9]+-[0-9]+-generic/) {
               print substr($0, RSTART, RLENGTH); seen = 1 }')"
# Modules only load into the exact kernel they were built for, so don't guess.
[ -n "$KVER" ] || die "could not detect the kernel version"

fetch_ubuntu_deb "linux-modules-${KVER}" "${WORK_DIR}/modules.deb"
dpkg-deb -x "${WORK_DIR}/modules.deb" "${WORK_DIR}/modules_extract"

BUILTIN_LIST="$(find "${WORK_DIR}/modules_extract" -name modules.builtin -type f -print -quit)"
[ -n "$BUILTIN_LIST" ] || die "modules.builtin missing from linux-modules-${KVER}"

# In load order: insmod does not resolve dependencies.
MODULES=(virtio virtio_ring virtio_pci failover net_failover virtio_net
         fuse virtiofs
         vsock vmw_vsock_virtio_transport_common vmw_vsock_virtio_transport)

MODULES_DIR="${WORK_DIR}/modules"
mkdir -p "$MODULES_DIR"
for mod in "${MODULES[@]}"; do
    mod_file="$(find "${WORK_DIR}/modules_extract" -name "${mod}.ko*" -type f -print -quit)"
    case "$mod_file" in
        *.ko)     cp "$mod_file" "$MODULES_DIR/${mod}.ko" ;;
        *.ko.zst) zstd -d -q "$mod_file" -o "$MODULES_DIR/${mod}.ko" ;;
        *.ko.xz)  xz -dc "$mod_file" > "$MODULES_DIR/${mod}.ko" ;;
        *.ko.gz)  gunzip -c "$mod_file" > "$MODULES_DIR/${mod}.ko" ;;
        *)
            grep -q "/${mod}\.ko\$" "$BUILTIN_LIST" \
                || die "kernel $KVER has no ${mod} module, loadable or built in"
            ;;
    esac
done
MOD_COUNT="$(find "$MODULES_DIR" -name '*.ko' | wc -l | tr -d ' ')"
echo "  modules:  $MOD_COUNT loadable, $(( ${#MODULES[@]} - MOD_COUNT )) built in (kver $KVER)"

# ─── step 4: initramfs ───────────────────────────────────────────────

echo "fend: building initramfs..."
INITRD_ROOT="${WORK_DIR}/initrd_root"
mkdir -p "$INITRD_ROOT"/{bin,dev,proc,lib/modules,mnt/root}

install -m 0755 "$MUSL_PATH" "$INITRD_ROOT/lib/ld-musl-aarch64.so.1"
install -m 0755 "$BUSYBOX_PATH" "$INITRD_ROOT/bin/busybox"
for cmd in sh mount insmod switch_root; do
    ln -sf busybox "$INITRD_ROOT/bin/$cmd"
done

find "$MODULES_DIR" -name '*.ko' -exec cp -t "$INITRD_ROOT/lib/modules/" {} +

cat > "$INITRD_ROOT/init" <<INIT_EOF
#!/bin/sh
/bin/mount -t devtmpfs devtmpfs /dev
/bin/mount -t proc proc /proc
for m in ${MODULES[*]}; do
    [ -f "/lib/modules/\$m.ko" ] && /bin/insmod "/lib/modules/\$m.ko"
done
/bin/mount -t ext4 /dev/vda /mnt/root
exec /bin/switch_root /mnt/root /usr/local/bin/fendd
INIT_EOF
chmod +x "$INITRD_ROOT/init"

( cd "$INITRD_ROOT" && find . | cpio -o -H newc --quiet | gzip > "$INITRD_PATH" )
echo "  initrd:   $(du -h "$INITRD_PATH" | cut -f1)"

# ─── step 5: rootfs.img via Docker ───────────────────────────────────

echo "fend: building rootfs.img via docker..."
ROOTFS_BUILD="${WORK_DIR}/rootfs_build"
mkdir -p "$ROOTFS_BUILD"
cp "$FENDD_BIN" "$ROOTFS_BUILD/fendd"
cp -r "$MODULES_DIR" "$ROOTFS_BUILD/modules"

cat > "$ROOTFS_BUILD/Dockerfile" <<'DOCKER_EOF'
FROM ubuntu:24.04 AS rootfs
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    git curl ca-certificates openssh-client kmod \
    isc-dhcp-client iproute2 iputils-ping e2fsprogs \
    && rm -rf /var/lib/apt/lists/*
RUN if id -u 1000 >/dev/null 2>&1; then \
      existing=$(getent passwd 1000 | cut -d: -f1); \
      usermod -l user -d /home/user -m -s /bin/bash "$existing"; \
      groupmod -n user "$existing" 2>/dev/null || true; \
    else \
      useradd -m -u 1000 -s /bin/bash user; \
    fi
COPY fendd /usr/local/bin/fendd
RUN chmod +x /usr/local/bin/fendd
COPY modules/ /lib/modules/
RUN mkdir -p /workspace /opt/tools /home/user/.npm /home/user/.local/bin \
    && chown -R 1000:1000 /home/user
RUN echo "nameserver 192.168.64.1" > /etc/resolv.conf.fend
RUN printf '127.0.0.1 localhost fend\n::1 localhost ip6-localhost ip6-loopback\n' > /etc/hosts.fend
RUN printf '#!/bin/sh\ncase "$1" in\n  bound|renew)\n    ip addr add "$ip/$mask" dev "$interface" 2>/dev/null\n    [ -n "$router" ] && ip route add default via "$router" dev "$interface" 2>/dev/null\n    [ -n "$dns" ] && echo "nameserver $dns" > /etc/resolv.conf\n    ;;\nesac\n' > /bin/simple_dhcp.sh \
    && chmod +x /bin/simple_dhcp.sh
RUN [ -f /usr/bin/env ] || ln -sf /bin/env /usr/bin/env
DOCKER_EOF

docker build --platform linux/arm64 -t fend-rootfs-builder "$ROOTFS_BUILD" >/dev/null

CONTAINER_ID="$(docker create --platform linux/arm64 fend-rootfs-builder /bin/true)"
ROOTFS_TAR="${WORK_DIR}/rootfs.tar"
docker export "$CONTAINER_ID" -o "$ROOTFS_TAR"
docker rm "$CONTAINER_ID" >/dev/null

TAR_SIZE_MB="$(du -m "$ROOTFS_TAR" | cut -f1)"
IMG_SIZE_MB=$(( TAR_SIZE_MB + TAR_SIZE_MB / 5 ))
if [ "$IMG_SIZE_MB" -lt 512 ]; then
    IMG_SIZE_MB=512
fi

cat > "$ROOTFS_BUILD/Dockerfile.mkfs" <<'MKFS_EOF'
FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends e2fsprogs \
    && rm -rf /var/lib/apt/lists/*
MKFS_EOF
docker build --platform linux/arm64 -t fend-mkfs -f "$ROOTFS_BUILD/Dockerfile.mkfs" "$ROOTFS_BUILD" >/dev/null

# $1 is expanded by the shell in the container.
# shellcheck disable=SC2016
docker run --rm --platform linux/arm64 \
    -v "${ROOTFS_TAR}:/rootfs.tar:ro" \
    -v "${STAGE_DIR}:/output" \
    fend-mkfs /bin/bash -euc '
        mkdir -p /rootfs_dir
        tar -xf /rootfs.tar -C /rootfs_dir
        rm -rf /rootfs_dir/.dockerenv /rootfs_dir/proc/* /rootfs_dir/sys/* /rootfs_dir/dev/*
        mkdir -p /rootfs_dir/proc /rootfs_dir/sys /rootfs_dir/dev /rootfs_dir/dev/pts /rootfs_dir/tmp
        chmod 1777 /rootfs_dir/tmp
        # /etc/hosts is read-only during docker build, so it is staged there.
        mv /rootfs_dir/etc/hosts.fend /rootfs_dir/etc/hosts
        mke2fs -t ext4 -d /rootfs_dir -L fend-rootfs -m 1 -N 100000 \
            /output/rootfs.img "${1}M"
        chmod 0644 /output/rootfs.img
    ' bash "$IMG_SIZE_MB" >/dev/null

docker rmi fend-rootfs-builder fend-mkfs >/dev/null 2>&1 || true

[ -f "$ROOTFS_PATH" ] || die "rootfs.img was not created"
echo "  rootfs:   $(du -h "$ROOTFS_PATH" | cut -f1) (mke2fs ${IMG_SIZE_MB}MB)"

# ─── step 6: manifest ────────────────────────────────────────────────

echo "fend: writing manifest..."
KERNEL_SHA="$(sha256sum "$KERNEL_PATH" | cut -d' ' -f1)"
INITRD_SHA="$(sha256sum "$INITRD_PATH" | cut -d' ' -f1)"
ROOTFS_SHA="$(sha256sum "$ROOTFS_PATH" | cut -d' ' -f1)"
FENDD_SHA="$(sha256sum "$FENDD_BIN" | cut -d' ' -f1)"

# Keep schema_version in step with SCHEMA_VERSION in write-runtime-manifest.sh:
# fend rejects bundles with a newer schema than its own.
MANIFEST_PATH="$STAGE_DIR/manifest.json"
jq -n \
    --arg version "$VERSION" \
    --arg target "darwin-arm64" \
    --arg kver "$KVER" \
    --arg kernel_source "${UBUNTU_BASE}/${KERNEL_FILE}" \
    --arg fendd_sha "$FENDD_SHA" \
    --arg kernel_sha "$KERNEL_SHA" \
    --arg initrd_sha "$INITRD_SHA" \
    --arg rootfs_sha "$ROOTFS_SHA" \
    '{
        schema_version: 2,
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

BUNDLE_NAME="fend-runtime-darwin-arm64-v${VERSION}.tar.xz"
BUNDLE_PATH="$OUTPUT_DIR/$BUNDLE_NAME"

echo "fend: compressing bundle..."
tar -C "$STAGE_DIR" --owner=0 --group=0 --mtime='@0' \
    -cf - vmlinuz initrd rootfs.img manifest.json \
    | xz -6 -T0 -c > "$BUNDLE_PATH"

BUNDLE_SHA="$(sha256sum "$BUNDLE_PATH" | cut -d' ' -f1)"
echo "$BUNDLE_SHA  $BUNDLE_NAME" > "${BUNDLE_PATH}.sha256"

# Also copy the manifest to the output dir as a sidecar so consumers
# can read versions without untarring.
cp "$MANIFEST_PATH" "$OUTPUT_DIR/manifest.json"

echo ""
echo "fend: runtime bundle ready"
echo "  bundle:  $BUNDLE_PATH"
echo "  sha256:  $BUNDLE_SHA"
echo "  size:    $(du -h "$BUNDLE_PATH" | cut -f1)"
echo ""
