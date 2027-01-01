#!/usr/bin/env bash
# Build a Linux x86_64 guest runtime for development and CI. Released versions of
# fend download one instead, which scripts/build-runtime-bundle.sh builds.
#
# Produces, in the directory given with --output-dir or FEND_RUNTIME_DIR:
#   vmlinuz      Ubuntu 24.04 cloud kernel
#   initrd       busybox, kernel modules and fendd
#   rootfs.img   Ubuntu 24.04, or any other image made by oci-to-rootfs.sh
#
# Needs Docker, which running VMs doesn't, and an x86_64-unknown-linux-musl fendd
# built from this repo's fendd/.
#
# Usage:
#   (cd fendd && cargo build --release --locked --target x86_64-unknown-linux-musl --bin fendd)
#   export FEND_RUNTIME_DIR="$HOME/.fend/runtime/dev"
#   ./scripts/prepare-linux-runtime.sh
#   cargo run -p fend-cli -- node -v

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

die() {
    echo "fend: $*" >&2
    exit 1
}

usage() {
    cat <<'EOF'
usage: ./scripts/prepare-linux-runtime.sh [options]

options:
  --output-dir PATH   Where to write the runtime. Default: $FEND_RUNTIME_DIR.
  --fendd-bin PATH    x86_64-musl fendd binary. Default: $FENDD_BIN, then the
                      release build in fendd/target/.
  -h, --help          Show this help.
EOF
}

OUTPUT_DIR="${FEND_RUNTIME_DIR:-}"
FENDD_BIN="${FENDD_BIN:-${PROJECT_ROOT}/fendd/target/x86_64-unknown-linux-musl/release/fendd}"

while [ $# -gt 0 ]; do
    case "$1" in
        -h|--help) usage; exit 0 ;;
        --output-dir|--fendd-bin)
            [ $# -ge 2 ] || die "$1 needs a value"
            case "$1" in
                --output-dir) OUTPUT_DIR="$2" ;;
                --fendd-bin) FENDD_BIN="$2" ;;
            esac
            shift 2
            ;;
        *) echo "fend: unknown option: $1" >&2; usage >&2; exit 1 ;;
    esac
done

[ -n "$OUTPUT_DIR" ] || die "set FEND_RUNTIME_DIR or use --output-dir"
for tool in docker file; do
    command -v "$tool" >/dev/null 2>&1 || die "missing required tool: $tool"
done
docker info >/dev/null 2>&1 || die "the docker daemon is not running"

[ -f "$FENDD_BIN" ] || die "fendd not found at $FENDD_BIN, build it first:
      (cd fendd && cargo build --release --locked --target x86_64-unknown-linux-musl --bin fendd)"
FENDD_TYPE="$(file -bL "$FENDD_BIN")"
[[ "$FENDD_TYPE" == *"ELF 64-bit"*x86-64*static* ]] \
    || die "fendd is not a static x86_64 binary: $FENDD_TYPE"
FENDD_BIN="$(cd "$(dirname "$FENDD_BIN")" && pwd)/$(basename "$FENDD_BIN")"

mkdir -p "$OUTPUT_DIR"
OUTPUT_DIR="$(cd "$OUTPUT_DIR" && pwd)"
WORK_DIR="$(mktemp -d "${OUTPUT_DIR}/.build.XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT
mkdir "$WORK_DIR/context" "$WORK_DIR/output"

BUILDER_IMAGE="fend-linux-runtime-builder"
ROOTFS_IMAGE="fend-linux-runtime-rootfs"

# ─── kernel and initrd ───────────────────────────────────────────────

echo "fend: building the kernel and initrd..."
cat > "$WORK_DIR/context/Dockerfile" <<'DOCKER_EOF'
FROM alpine:3.21 AS alpine
FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends \
    binutils ca-certificates cpio curl gpgv ubuntu-keyring xz-utils zstd
COPY --from=alpine /bin/busybox /lib/ld-musl-x86_64.so.1 /alpine/
DOCKER_EOF
docker build --platform linux/amd64 -t "$BUILDER_IMAGE" "$WORK_DIR/context" >/dev/null

# The kernel is checked against Ubuntu's signature, and apt does the same for
# its modules.
# shellcheck disable=SC2016
docker run --rm --platform linux/amd64 --security-opt label=disable \
    -v "${SCRIPT_DIR}/build-initrd.sh:/build-initrd.sh:ro" \
    -v "${FENDD_BIN}:/fendd:ro" \
    -v "${WORK_DIR}/output:/output" \
    "$BUILDER_IMAGE" /bin/bash -euo pipefail -c '
        base=https://cloud-images.ubuntu.com/releases/noble/release/unpacked
        kernel=ubuntu-24.04-server-cloudimg-amd64-vmlinuz-generic
        mkdir /build
        cd /build
        for name in SHA256SUMS SHA256SUMS.gpg "$kernel"; do
            curl --proto "=https" --proto-redir "=https" --tlsv1.2 \
                --fail --silent --show-error --location \
                --retry 5 --retry-all-errors --retry-delay 2 \
                --remote-name "$base/$name"
        done
        gpgv --quiet --keyring /usr/share/keyrings/ubuntu-cloudimage-keyring.gpg \
            SHA256SUMS.gpg SHA256SUMS
        # Fails if the kernel is not listed.
        sha256sum --check --quiet --ignore-missing SHA256SUMS
        cp "$kernel" /output/vmlinuz

        # Modules only load into the exact kernel they were built for.
        version="$(strings "$kernel" \
            | awk '\''!seen && match($0, /[0-9]+\.[0-9]+\.[0-9]+-[0-9]+-generic/) {
                       print substr($0, RSTART, RLENGTH); seen = 1 }'\'')"
        [ -n "$version" ] || { echo "fend: cannot detect the kernel version" >&2; exit 1; }
        echo "  kernel:   $version"

        # The lists in the image may be from an older build.
        apt-get update -qq
        apt-get download -qq "linux-modules-$version"
        dpkg-deb -x linux-modules-*.deb modules

        bash /build-initrd.sh --fendd /fendd \
            --busybox /alpine/busybox --musl /alpine/ld-musl-x86_64.so.1 \
            --modules modules --output /output/initrd
        chmod 0644 /output/*
        # With a rootful Docker they would belong to root.
        chown --reference=/output /output/*
    '

# ─── root filesystem ─────────────────────────────────────────────────

echo "fend: building the root filesystem..."
docker build --platform linux/amd64 -t "$ROOTFS_IMAGE" - \
    < "${SCRIPT_DIR}/rootfs.Dockerfile" >/dev/null
bash "${SCRIPT_DIR}/oci-to-rootfs.sh" --engine docker --platform linux/amd64 \
    "$ROOTFS_IMAGE" "$WORK_DIR/output/rootfs.img"

for name in vmlinuz initrd rootfs.img; do
    mv -f "$WORK_DIR/output/$name" "$OUTPUT_DIR/$name"
done

echo "fend: runtime ready, use it with FEND_RUNTIME_DIR=$OUTPUT_DIR"
