#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
KDIR=${KDIR:-/lib/modules/$(uname -r)/build}
if [ ! -f "$KDIR/Makefile" ]; then
    echo "Linux kernel build tree not found: $KDIR (set KDIR explicitly)" >&2
    exit 1
fi
for tool in make readelf nm install; do
    command -v "$tool" >/dev/null 2>&1 || {
        echo "Required build tool not found: $tool" >&2
        exit 1
    }
done

make -C "$KDIR" M="$ROOT" modules
KREL=$(make -s -C "$KDIR" kernelrelease)
sh "$ROOT/scripts/audit-linux.sh" "$ROOT/gm7.ko"
ARCH=$(uname -m)
DEST="$ROOT/dist/linux-$ARCH/lib/modules/$KREL/extra"
mkdir -p "$DEST"
install -m 0644 "$ROOT/gm7.ko" "$DEST/gm7.ko"
sh "$ROOT/scripts/audit-linux.sh" "$DEST/gm7.ko"
printf '%s\n' "GM7 public-ABI kernel module: $DEST/gm7.ko"
