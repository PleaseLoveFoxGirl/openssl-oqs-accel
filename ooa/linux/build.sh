#!/bin/sh
# Build only. This script never installs, loads, or signs the module.
set -eu
OOA_DIR=$(CDPATH= cd -P -- "$(dirname -- "$0")/.." && pwd -P)
KDIR=${KDIR:-/lib/modules/$(uname -r)/build}
OBJCOPY=${OBJCOPY:-objcopy}
NM=${NM:-nm}
MAKE=${MAKE:-make}

test -f "$KDIR/Makefile" || { echo "OOA: kernel build tree not found: $KDIR" >&2; exit 1; }
"$MAKE" -C "$KDIR" M="$OOA_DIR" CONFIG_OOA=m KCFLAGS=-fvisibility=hidden modules
# Strip implementation details while retaining the explicit public module ABI.
LOCALIZE=$(mktemp "${TMPDIR:-/tmp}/ooa-localize.XXXXXX")
EXPECTED=$(mktemp "${TMPDIR:-/tmp}/ooa-expected.XXXXXX")
ACTUAL=$(mktemp "${TMPDIR:-/tmp}/ooa-actual.XXXXXX")
trap 'rm -f "$LOCALIZE" "$EXPECTED" "$ACTUAL"' EXIT HUP INT TERM
"$NM" --defined-only "$OOA_DIR/ooa.ko" |
    awk '$3 ~ /^__pfx_/ { print $3 }' > "$LOCALIZE"
"$OBJCOPY" --localize-hidden --localize-symbols="$LOCALIZE" --strip-debug "$OOA_DIR/ooa.ko"
printf '%s\n' \
    ooa_public_key_size ooa_secret_key_size ooa_ciphertext_size \
    ooa_shared_secret_size ooa_keypair ooa_keypair_derand \
    ooa_encapsulate ooa_encapsulate_derand ooa_decapsulate \
    ooa_selftest ooa_kernel_platform | LC_ALL=C sort > "$EXPECTED"
"$NM" -g --defined-only "$OOA_DIR/ooa.ko" | awk '{ print $3 }' |
    grep -E '^(ooa_|OOA_|MLK_|mlk_)' | LC_ALL=C sort > "$ACTUAL" || true
if ! diff -u "$EXPECTED" "$ACTUAL"; then
    echo "OOA: public kernel ABI mismatch or internal symbol leaked" >&2
    exit 1
fi
awk '{ print $2 }' "$OOA_DIR/Module.symvers" | grep '^ooa_' |
    LC_ALL=C sort > "$ACTUAL"
if ! diff -u "$EXPECTED" "$ACTUAL"; then
    echo "OOA: kernel export table mismatch" >&2
    exit 1
fi
if "$NM" -g --defined-only "$OOA_DIR/ooa.ko" | grep '__pfx_'; then
    echo "OOA: return-thunk metadata symbol leaked" >&2
    exit 1
fi
printf '%s\n' "OOA: built $OOA_DIR/ooa.ko (11 public exports; internal symbols hidden)"
