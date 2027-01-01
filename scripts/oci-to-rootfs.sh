#!/usr/bin/env bash
# Turn a container image, or a tar archive of a root filesystem, into an ext4
# disk image for `fend --rootfs <path>`.
#
# The image needs nothing from fend: the initrd of the runtime brings the guest
# agent and the drivers. Nothing in the image is executed here.
#
# Some features use programs of the image: /bin/ip and a DHCP client for
# network "direct", and mkfs.ext4 for new data disks.
#
# Needs docker or podman. Also runs on macOS, so keep it compatible with
# bash 3.2 and BSD tools.

set -euo pipefail

die() {
    echo "fend: $*" >&2
    exit 1
}

usage() {
    cat <<'EOF'
usage: ./scripts/oci-to-rootfs.sh [options] <image | rootfs.tar[.gz]> <output.img>

options:
  --platform PLATFORM   Platform of the image. Default: that of this machine,
                        which is the one its VMs can run.
  --size MIB            Size of the disk. Default: the content plus free space,
                        and at least 1024.
  --engine NAME         docker or podman. Default: the first one that works.
  --force               Replace an existing output file.
  -h, --help            Show this help.

examples:
  ./scripts/oci-to-rootfs.sh python:3.13-slim python.img
  docker export my-container > my.tar && ./scripts/oci-to-rootfs.sh my.tar my.img
  fend --rootfs python.img python3 --version
EOF
}

PLATFORM=""
SIZE_MIB=""
ENGINE=""
FORCE=0
ARGS=()

while [ $# -gt 0 ]; do
    case "$1" in
        -h|--help) usage; exit 0 ;;
        --platform|--size|--engine)
            [ $# -ge 2 ] || die "$1 needs a value"
            case "$1" in
                --platform) PLATFORM="$2" ;;
                --size) SIZE_MIB="$2" ;;
                --engine) ENGINE="$2" ;;
            esac
            shift 2
            ;;
        --force) FORCE=1; shift ;;
        -*) echo "fend: unknown option: $1" >&2; usage >&2; exit 1 ;;
        *) ARGS+=("$1"); shift ;;
    esac
done

[ "${#ARGS[@]}" -eq 2 ] || { usage >&2; exit 1; }
SOURCE="${ARGS[0]}"
OUTPUT="${ARGS[1]}"
[ -n "$SOURCE" ] || die "the image must not be empty"

[[ "$SIZE_MIB" =~ ^([1-9][0-9]*)?$ ]] || die "--size must be a number of MiB, got: $SIZE_MIB"

if [ -z "$PLATFORM" ]; then
    case "$(uname -m)" in
        x86_64) PLATFORM="linux/amd64" ;;
        arm64|aarch64) PLATFORM="linux/arm64" ;;
        *) die "unsupported machine $(uname -m), use --platform" ;;
    esac
fi

if [ -z "$ENGINE" ]; then
    for candidate in docker podman; do
        if command -v "$candidate" >/dev/null 2>&1 && "$candidate" info >/dev/null 2>&1; then
            ENGINE="$candidate"
            break
        fi
    done
    [ -n "$ENGINE" ] || die "this needs docker or podman, and neither works"
fi
case "$ENGINE" in
    docker|podman) ;;
    *) die "--engine must be docker or podman, got: $ENGINE" ;;
esac

[ ! -d "$OUTPUT" ] || die "$OUTPUT is a directory"
if [ -e "$OUTPUT" ] && [ "$FORCE" -ne 1 ]; then
    die "$OUTPUT already exists, use --force to replace it"
fi
OUTPUT_DIR="$(cd "$(dirname "$OUTPUT")" && pwd)"

# Next to the output, so that the finished image can be moved into place.
WORK_DIR=""
CONTAINER_ID=""
cleanup() {
    [ -z "$CONTAINER_ID" ] || "$ENGINE" rm "$CONTAINER_ID" >/dev/null || true
    [ -z "$WORK_DIR" ] || rm -rf "$WORK_DIR"
}
trap cleanup EXIT
WORK_DIR="$(mktemp -d "${OUTPUT_DIR}/.fend-rootfs.XXXXXX")"
mkdir "$WORK_DIR/output"

case "$SOURCE" in
    *.tar|*.tar.gz|*.tgz)
        [ -f "$SOURCE" ] || die "$SOURCE does not exist"
        ROOTFS_TAR="$(cd "$(dirname "$SOURCE")" && pwd)/$(basename "$SOURCE")"
        ;;
    *)
        echo "fend: exporting $SOURCE ($PLATFORM)..."
        ROOTFS_TAR="$WORK_DIR/rootfs.tar"
        # The command is never run. Some images have no default one, which
        # would be an error.
        CONTAINER_ID="$("$ENGINE" create --platform "$PLATFORM" "$SOURCE" /bin/true)"
        "$ENGINE" export -o "$ROOTFS_TAR" "$CONTAINER_ID"
        ;;
esac
for path in "$ROOTFS_TAR" "$WORK_DIR"; do
    [[ "$path" != *:* ]] || die "$ENGINE cannot mount a path with a colon: $path"
done

echo "fend: creating the disk image..."
# In a container, where files can have the owners they have in the image.
# $1 is expanded by the shell in there.
# shellcheck disable=SC2016
"$ENGINE" run --rm --platform "$PLATFORM" --security-opt label=disable \
    -v "${ROOTFS_TAR}:/rootfs.tar:ro" \
    -v "${WORK_DIR}/output:/output" \
    ubuntu:24.04 /bin/bash -euo pipefail -c '
        if ! command -v mke2fs >/dev/null; then
            apt-get update -qq
            apt-get install -y -qq --no-install-recommends e2fsprogs >/dev/null
        fi

        mkdir /rootfs
        cd /rootfs
        # The guest has its own /dev, and creating devices may not be allowed.
        tar -x --numeric-owner --xattrs --xattrs-include=security.capability \
            --anchored --exclude="dev/*" --exclude="./dev/*" -f /rootfs.tar
        if [ ! -d usr ] && [ ! -e bin ]; then
            echo "fend: this is not a root filesystem. Use docker export, not docker save." >&2
            exit 1
        fi

        rm -f .dockerenv
        for dir in dev proc sys; do
            rm -rf "$dir"
            mkdir "$dir"
        done
        # The initrd puts fendd below /run, which it refuses to do through a link.
        for dir in run tmp; do
            [ ! -L "$dir" ] || rm "$dir"
            mkdir -p "$dir"
        done
        rm -rf run/.containerenv run/fend
        chmod 1777 tmp

        size="$1"
        if [ -z "$size" ]; then
            used="$(du -sm . | cut -f1)"
            size=$((used + used / 5 + 512))
            [ "$size" -ge 1024 ] || size=1024
        fi
        inodes=$(($(find . | wc -l) + 100000))
        mke2fs -q -t ext4 -d . -L fend-rootfs -m 1 -N "$inodes" /output/rootfs.img "${size}M"

        # With a rootful engine it would belong to root.
        chown --reference=/output /output/rootfs.img
        chmod 0644 /output/rootfs.img
    ' bash "$SIZE_MIB"

[ -f "$WORK_DIR/output/rootfs.img" ] || die "the disk image was not created"
mv -f "$WORK_DIR/output/rootfs.img" "$OUTPUT"
echo "  rootfs:   $(du -h "$OUTPUT" | cut -f1) $OUTPUT"
