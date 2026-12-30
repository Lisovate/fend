#!/bin/bash
# Downloads a Linux kernel and builds runtime artifacts for fend VMs on macOS.
# For development: released versions of fend download a finished runtime.
#
# Run it with FEND_RUNTIME_DIR set to an absolute path, and fend with the same
# variable. It builds what is missing there, and the initrd every time.
#
# Produces:
#   vmlinuz    — Ubuntu ARM64 kernel (~10MB)
#   initrd     — Tiny initramfs: busybox + modules + fendd + /init script
#   rootfs.img — Ubuntu 24.04 ext4 disk image with git (~1GB, APFS-sparse)
#
# Requirements: curl, cpio, gzip, zstd, Docker (for rootfs.img), and an
# aarch64-unknown-linux-musl fendd built from this repo's fendd/
# Works on macOS (Apple Silicon)

set -euo pipefail

if [[ "${FEND_RUNTIME_DIR:-}" != /* ]]; then
    echo "fend: set FEND_RUNTIME_DIR to the absolute path to build the runtime in" >&2
    exit 1
fi

# Resolve paths early (before any cd commands change cwd)
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

FEND_HOME="${HOME}/.fend"
RUNTIME_DIR="${FEND_RUNTIME_DIR}"
mkdir -p "${FEND_HOME}/tmp" "${RUNTIME_DIR}"
WORK_DIR="$(mktemp -d "${FEND_HOME}/tmp/build-runtime.XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT

# Ubuntu 24.04 Noble - kernel known to work with Virtualization.framework
UBUNTU_BASE="https://cloud-images.ubuntu.com/releases/noble/release/unpacked"
KERNEL_FILE="ubuntu-24.04-server-cloudimg-arm64-vmlinuz-generic"

# Alpine Linux for static busybox + musl
ALPINE_VERSION="3.21"
ALPINE_MIRROR="https://dl-cdn.alpinelinux.org/alpine/v${ALPINE_VERSION}/main/aarch64"

echo "fend: preparing runtime files..."
echo "  target: ${RUNTIME_DIR}"

# ─── Step 1: Download Ubuntu kernel ───────────────────────────────────

KERNEL_PATH="${RUNTIME_DIR}/vmlinuz"

if [ -f "${KERNEL_PATH}" ]; then
    KERNEL_TYPE=$(file "${KERNEL_PATH}" 2>/dev/null || echo "")
    if echo "${KERNEL_TYPE}" | grep -q "PE32+"; then
        echo "  kernel: existing kernel is PE32+ EFI (incompatible), re-downloading..."
        rm -f "${KERNEL_PATH}"
    else
        echo "  kernel: already exists, skipping download"
    fi
fi

if [ ! -f "${KERNEL_PATH}" ]; then
    echo "  kernel: downloading Ubuntu 24.04 cloud kernel..."

    curl -fSL "${UBUNTU_BASE}/${KERNEL_FILE}" -o "${WORK_DIR}/vmlinuz.gz"

    FILE_TYPE=$(file "${WORK_DIR}/vmlinuz.gz" 2>/dev/null || echo "")
    if echo "${FILE_TYPE}" | grep -q "gzip"; then
        echo "  kernel: decompressing..."
        gunzip -f "${WORK_DIR}/vmlinuz.gz"
        mv "${WORK_DIR}/vmlinuz" "${KERNEL_PATH}"
    else
        mv "${WORK_DIR}/vmlinuz.gz" "${KERNEL_PATH}"
    fi

    KERNEL_TYPE=$(file "${KERNEL_PATH}" 2>/dev/null || echo "")
    if echo "${KERNEL_TYPE}" | grep -q "ARM64"; then
        echo "  kernel: format OK (ARM64 boot executable Image)"
    elif echo "${KERNEL_TYPE}" | grep -q "PE32+"; then
        echo "  ERROR: kernel is PE32+ EFI format (incompatible with VZLinuxBootLoader)"
        rm -f "${KERNEL_PATH}"
        exit 1
    else
        echo "  kernel: format: ${KERNEL_TYPE}"
        echo "  warning: unexpected format, boot may fail"
    fi

    echo "  kernel: installed ($(du -h "${KERNEL_PATH}" | cut -f1))"
fi

# ─── Step 2: Download static busybox + musl ──────────────────────────

BUSYBOX_PATH="${WORK_DIR}/busybox"
MUSL_PATH="${WORK_DIR}/ld-musl-aarch64.so.1"

if [ ! -f "${BUSYBOX_PATH}" ] || [ ! -f "${MUSL_PATH}" ]; then
    echo "  busybox: downloading Alpine packages..."

    curl -fsSL "${ALPINE_MIRROR}/APKINDEX.tar.gz" -o "${WORK_DIR}/apkindex.tar.gz"
    tar -xzf "${WORK_DIR}/apkindex.tar.gz" -C "${WORK_DIR}" APKINDEX 2>/dev/null || true

    BB_VER=$(grep -A1 "^P:busybox$" "${WORK_DIR}/APKINDEX" 2>/dev/null | grep "^V:" | head -1 | cut -d: -f2)
    if [ -n "${BB_VER}" ]; then
        echo "  busybox: downloading busybox-${BB_VER}..."
        curl -fsSL "${ALPINE_MIRROR}/busybox-${BB_VER}.apk" -o "${WORK_DIR}/busybox.apk"
        mkdir -p "${WORK_DIR}/bb_extract"
        cd "${WORK_DIR}/bb_extract"
        tar -xf "${WORK_DIR}/busybox.apk" 2>/dev/null || true
        BB=$(find "${WORK_DIR}/bb_extract" -name "busybox" -type f 2>/dev/null | head -1)
        if [ -n "${BB}" ]; then
            cp "${BB}" "${BUSYBOX_PATH}"
            chmod +x "${BUSYBOX_PATH}"
        fi
        cd "${WORK_DIR}"
        rm -rf "${WORK_DIR}/bb_extract"
    fi

    MUSL_VER=$(grep -A1 "^P:musl$" "${WORK_DIR}/APKINDEX" 2>/dev/null | grep "^V:" | head -1 | cut -d: -f2)
    if [ -n "${MUSL_VER}" ]; then
        echo "  musl: downloading musl-${MUSL_VER}..."
        curl -fsSL "${ALPINE_MIRROR}/musl-${MUSL_VER}.apk" -o "${WORK_DIR}/musl.apk"
        mkdir -p "${WORK_DIR}/musl_extract"
        cd "${WORK_DIR}/musl_extract"
        tar -xf "${WORK_DIR}/musl.apk" 2>/dev/null || true
        MUSL=$(find "${WORK_DIR}/musl_extract" -name "ld-musl-aarch64.so.1" -type f 2>/dev/null | head -1)
        if [ -z "${MUSL}" ]; then
            MUSL=$(find "${WORK_DIR}/musl_extract" -name "libc.musl*" -type f 2>/dev/null | head -1)
        fi
        if [ -n "${MUSL}" ]; then
            cp "${MUSL}" "${MUSL_PATH}"
            chmod +x "${MUSL_PATH}"
        fi
        cd "${WORK_DIR}"
        rm -rf "${WORK_DIR}/musl_extract"
    fi

    if [ ! -f "${BUSYBOX_PATH}" ]; then
        echo "  ERROR: could not download busybox"
        exit 1
    fi
    if [ ! -f "${MUSL_PATH}" ]; then
        echo "  ERROR: could not download musl libc"
        exit 1
    fi

    echo "  busybox: installed ($(du -h "${BUSYBOX_PATH}" | cut -f1))"
    echo "  musl: installed ($(du -h "${MUSL_PATH}" | cut -f1))"
fi

# ─── Step 3: Download kernel modules ─────────────────────────────────

MODULES_EXTRACT="${WORK_DIR}/modules_extract"

if [ ! -d "${MODULES_EXTRACT}" ]; then
    echo "  modules: downloading Ubuntu kernel modules..."

    KVER=$(strings "${KERNEL_PATH}" 2>/dev/null | grep -oE '^[0-9]+\.[0-9]+\.[0-9]+-[0-9]+-generic' | head -1)
    if [ -z "${KVER}" ]; then
        KVER="6.8.0-100-generic"
        echo "  modules: could not detect kernel version, assuming ${KVER}"
    else
        echo "  modules: detected kernel version ${KVER}"
    fi

    KPKG_VER=$(echo "${KVER}" | sed 's/-generic//' | sed 's/\(.*\)-\(.*\)/\1-\2.\2/')
    MODULES_DEB="linux-modules-${KVER}_${KPKG_VER}_arm64.deb"
    MODULES_URL="https://ports.ubuntu.com/ubuntu-ports/pool/main/l/linux/${MODULES_DEB}"

    echo "  modules: trying ${MODULES_URL}..."
    if curl -fsSL "${MODULES_URL}" -o "${WORK_DIR}/modules.deb" 2>/dev/null; then
        echo "  modules: downloaded, extracting needed modules..."
    else
        echo "  modules: ports.ubuntu.com failed, trying alternate..."
        MODULES_URL="https://ports.ubuntu.com/ubuntu-ports/pool/main/l/linux-hwe-6.8/${MODULES_DEB}"
        if ! curl -fsSL "${MODULES_URL}" -o "${WORK_DIR}/modules.deb" 2>/dev/null; then
            echo "  ERROR: could not download kernel modules for ${KVER}" >&2
            exit 1
        fi
    fi

    mkdir -p "${MODULES_EXTRACT}"
    cd "${MODULES_EXTRACT}"
    ar x "${WORK_DIR}/modules.deb"
    if [ -f data.tar.zst ]; then
        zstd -d -q data.tar.zst -o data.tar
    elif [ -f data.tar.xz ]; then
        xz -d data.tar.xz
    elif [ -f data.tar.gz ]; then
        gunzip data.tar.gz
    fi
    tar -xf data.tar
    cd "${WORK_DIR}"
    rm -f "${MODULES_EXTRACT}/data.tar" "${MODULES_EXTRACT}/data.tar.zst" "${WORK_DIR}/modules.deb"
fi

# ─── Step 4: Download Claude Code binary ──────────────────────────────

CLAUDE_DIR="${FEND_HOME}/tools/claude"

if [ ! -f "${CLAUDE_DIR}/claude" ]; then
    echo "  claude: downloading Claude Code Linux arm64 binary..."

    CLAUDE_DIST="https://storage.googleapis.com/claude-code-dist-86c565f3-f756-42ad-8dfa-d59b1c096819/claude-code-releases"

    CLAUDE_VERSION=$(curl -fsSL "${CLAUDE_DIST}/latest" 2>/dev/null | tr -d '[:space:]')
    if [ -z "${CLAUDE_VERSION}" ]; then
        echo "  claude: WARNING - could not fetch latest version, skipping"
    else
        echo "  claude: latest version: ${CLAUDE_VERSION}"
        mkdir -p "${CLAUDE_DIR}"

        if curl -fSL "${CLAUDE_DIST}/${CLAUDE_VERSION}/linux-arm64/claude" -o "${CLAUDE_DIR}/claude" 2>/dev/null; then
            chmod +x "${CLAUDE_DIR}/claude"
            echo "  claude: installed ($(du -h "${CLAUDE_DIR}/claude" | cut -f1))"
        else
            echo "  claude: WARNING - download failed, skipping"
            rm -f "${CLAUDE_DIR}/claude"
        fi
    fi
else
    echo "  claude: already exists ($(du -h "${CLAUDE_DIR}/claude" | cut -f1)), skipping"
fi

# ─── Step 5: Locate fendd binary ─────────────────────────────────────

FENDD_BIN="${PROJECT_ROOT}/fendd/target/aarch64-unknown-linux-musl/release/fendd"

if [ ! -f "${FENDD_BIN}" ]; then
    echo "  fendd: not found at ${FENDD_BIN}"
    echo "  fendd: build it first: (cd ${PROJECT_ROOT}/fendd && cargo build --release --locked --target aarch64-unknown-linux-musl)"
    exit 1
fi

FENDD_TYPE=$(file "${FENDD_BIN}" 2>/dev/null || echo "")
if ! echo "${FENDD_TYPE}" | grep -q "ELF 64-bit.*aarch64"; then
    echo "  ERROR: fendd is not an aarch64 ELF binary"
    echo "  got: ${FENDD_TYPE}"
    exit 1
fi

echo "  fendd: found ($(du -h "${FENDD_BIN}" | cut -f1))"

# ─── Step 6: Build tiny initramfs ─────────────────────────────────────

echo "  initrd: building tiny initramfs (busybox + modules + fendd)..."
bash "${SCRIPT_DIR}/build-initrd.sh" --fendd "${FENDD_BIN}" \
    --busybox "${BUSYBOX_PATH}" --musl "${MUSL_PATH}" \
    --modules "${MODULES_EXTRACT}" --output "${RUNTIME_DIR}/initrd"

# ─── Step 7: Build rootfs.img via Docker ──────────────────────────────

ROOTFS_PATH="${RUNTIME_DIR}/rootfs.img"

if [ -f "${ROOTFS_PATH}" ]; then
    echo "  rootfs: already exists ($(du -h "${ROOTFS_PATH}" | cut -f1)), skipping"
    echo "  rootfs: delete ${ROOTFS_PATH} to rebuild"
else
    echo "  rootfs: building Ubuntu 24.04 ext4 disk image via Docker..."

    if ! command -v docker &>/dev/null; then
        echo "  ERROR: Docker is required to build rootfs.img"
        echo "  Install Docker Desktop for Mac: https://www.docker.com/products/docker-desktop/"
        exit 1
    fi

    if ! docker info &>/dev/null; then
        echo "  ERROR: Docker daemon is not running"
        echo "  Start Docker Desktop and try again."
        exit 1
    fi

    echo "  rootfs: building Docker image..."
    docker build --platform linux/arm64 -t fend-rootfs-builder - \
        < "${SCRIPT_DIR}/rootfs.Dockerfile" 2>&1 | while IFS= read -r line; do
        echo "  rootfs: ${line}"
    done

    bash "${SCRIPT_DIR}/oci-to-rootfs.sh" --engine docker --platform linux/arm64 \
        fend-rootfs-builder "${ROOTFS_PATH}"
    docker rmi fend-rootfs-builder >/dev/null 2>&1 || true
fi

# ─── Cleanup ──────────────────────────────────────────────────────────

rm -rf "${WORK_DIR}"

echo "fend: runtime built"
