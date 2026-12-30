#!/usr/bin/env bash
# Build the guest's initrd, for every target and for releases and development
# alike. It loads the drivers, mounts the root disk and starts the fendd that it
# contains, so the root filesystem can be any Linux image.
#
# Needs cpio, gzip and strings, and what the modules are compressed with.
# Also runs on macOS, so keep it compatible with bash 3.2 and BSD tools.

set -euo pipefail

die() {
    echo "fend: $*" >&2
    exit 1
}

usage() {
    cat <<'EOF'
usage: ./scripts/build-initrd.sh [options]

options, all required:
  --fendd PATH      Static fendd binary for the guest.
  --busybox PATH    busybox from Alpine.
  --musl PATH       Its dynamic linker, named ld-musl-<arch>.so.1.
  --modules DIR     Extracted linux-modules package of the guest's kernel.
  --output PATH     The initrd to write.
EOF
}

FENDD=""
BUSYBOX=""
MUSL=""
MODULES_SOURCE=""
OUTPUT=""

while [ $# -gt 0 ]; do
    case "$1" in
        -h|--help) usage; exit 0 ;;
        --fendd|--busybox|--musl|--modules|--output)
            [ $# -ge 2 ] || die "$1 needs a value"
            case "$1" in
                --fendd) FENDD="$2" ;;
                --busybox) BUSYBOX="$2" ;;
                --musl) MUSL="$2" ;;
                --modules) MODULES_SOURCE="$2" ;;
                --output) OUTPUT="$2" ;;
            esac
            shift 2
            ;;
        *) echo "fend: unknown option: $1" >&2; usage >&2; exit 1 ;;
    esac
done

for file in "$FENDD" "$BUSYBOX" "$MUSL"; do
    [ -f "$file" ] || die "not a file: '$file' (see --help)"
done
[ -d "$MODULES_SOURCE" ] || die "not a directory: '$MODULES_SOURCE' (see --help)"
[ -n "$OUTPUT" ] || die "--output is required"

# /init copies fendd to a tmpfs of this size.
[ "$(wc -c < "$FENDD")" -lt $((16 * 1024 * 1024)) ] || die "fendd is larger than 16 MiB"

ROOT="$(mktemp -d "${TMPDIR:-/tmp}/fend-initrd.XXXXXX")"
trap 'rm -rf "$ROOT"' EXIT
mkdir -p "$ROOT"/{bin,dev,lib/modules,mnt/root,proc,sbin,sys}

install -m 0755 "$MUSL" "$ROOT/lib/$(basename "$MUSL")"
install -m 0755 "$FENDD" "$ROOT/sbin/fendd"
install -m 0755 "$BUSYBOX" "$ROOT/bin/busybox"
for applet in chmod cp insmod mkdir mount poweroff sh sleep switch_root; do
    ln -s busybox "$ROOT/bin/$applet"
done

# ─── kernel modules ──────────────────────────────────────────────────

# What the guest needs. Modules these depend on are added automatically, and
# those that are built into the kernel are skipped.
MODULES=(virtio virtio_ring virtio_pci virtio_blk ext4
         virtio_net
         fuse virtiofs
         vsock vmw_vsock_virtio_transport_common vmw_vsock_virtio_transport
         overlay)

MODULES_DIR="$ROOT/lib/modules"
# insmod does not resolve dependencies, so /init follows this list.
LOAD_ORDER="$MODULES_DIR/load-order"
: > "$LOAD_ORDER"

find_file() {
    find "$MODULES_SOURCE" -name "$1" -type f | sed -n 1p
}

BUILTIN_LIST="$(find_file modules.builtin)"
[ -n "$BUILTIN_LIST" ] || die "modules.builtin is missing in $MODULES_SOURCE"

add_module() {
    local name="$1" module="$MODULES_DIR/$1.ko"
    local pattern source dependencies dependency
    [ ! -f "$module" ] || return 0

    # File names may have a "-" where the module's name has a "_".
    pattern="${name//_/[-_]}"
    source="$(find_file "${pattern}.ko*")"
    case "$source" in
        *.ko)     cp "$source" "$module" ;;
        *.ko.zst) zstd -d -q "$source" -o "$module" ;;
        *.ko.xz)  xz -dc "$source" > "$module" ;;
        *.ko.gz)  gunzip -c "$source" > "$module" ;;
        *)
            grep -q "/${pattern}\.ko\$" "$BUILTIN_LIST" \
                || die "the kernel has no $name module, loadable or built in"
            return 0
            ;;
    esac

    dependencies="$(strings -a "$module" | sed -n 's/^depends=//p')"
    for dependency in ${dependencies//,/ }; do
        add_module "$dependency"
    done
    echo "$name" >> "$LOAD_ORDER"
}

for name in "${MODULES[@]}"; do
    add_module "$name"
done

# ─── /init ───────────────────────────────────────────────────────────

cat > "$ROOT/init" <<'INIT_EOF'
#!/bin/sh
PATH=/bin

# Power off, as the VM would hang if this script just ended.
fatal() {
    echo "fend: cannot boot: $*"
    poweroff -f
    while :; do sleep 60; done
}

# Set $root to the disk with the serial "fend-root", or to /dev/vda if the
# kernel knows no serials at all.
find_root() {
    has_serials=
    for file in /sys/block/vd*/serial; do
        [ -e "$file" ] || continue
        has_serials=1
        serial=
        # Fails without a line break at the end, but sets the variable.
        read -r serial < "$file"
        [ "$serial" = fend-root ] || continue
        disk=${file%/serial}
        root=/dev/${disk##*/}
        [ -b "$root" ] && return 0
    done
    root=/dev/vda
    [ -z "$has_serials" ] && [ -b "$root" ]
}

mount -t devtmpfs devtmpfs /dev
mount -t proc proc /proc
mount -t sysfs sysfs /sys

while read -r module; do
    insmod "/lib/modules/$module.ko" || echo "fend: cannot load $module"
done < /lib/modules/load-order

# Disks can appear a little after their driver was loaded.
attempts=0
until find_root; do
    attempts=$((attempts + 1))
    if [ "$attempts" -ge 100 ]; then
        [ -b "$root" ] || fatal "there is no root disk"
        echo "fend: no disk has the serial fend-root, using $root"
        break
    fi
    sleep 0.05
done
mount -t ext4 "$root" /mnt/root || fatal "cannot mount the root disk $root"

# An absolute link would lead out of the root filesystem.
for dir in /mnt/root/run /mnt/root/run/fend; do
    if [ -L "$dir" ]; then
        fatal "${dir#/mnt/root} is a symbolic link in the root filesystem"
    fi
done
mkdir -p /mnt/root/run/fend \
    && mount -t tmpfs -o size=16m,mode=0700,nosuid,nodev tmpfs /mnt/root/run/fend \
    && cp /sbin/fendd /mnt/root/run/fend/fendd \
    && chmod 0700 /mnt/root/run/fend/fendd \
    || fatal "cannot copy fendd to /run/fend"

exec /bin/switch_root /mnt/root /run/fend/fendd
INIT_EOF
chmod 0755 "$ROOT/init"

# ─── archive ─────────────────────────────────────────────────────────

# As root's files, whoever builds this.
( cd "$ROOT" && find . | LC_ALL=C sort | cpio -o -H newc -R 0:0 --quiet | gzip -n ) > "$OUTPUT"

echo "  initrd:   $(du -h "$OUTPUT" | cut -f1) ($(wc -l < "$LOAD_ORDER" | tr -d ' ') modules)"
