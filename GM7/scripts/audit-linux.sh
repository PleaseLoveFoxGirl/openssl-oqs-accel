#!/bin/sh
set -eu

if [ "$#" -eq 0 ]; then
    echo "usage: $0 ELF_FILE..." >&2
    exit 2
fi
for tool in readelf nm; do
    command -v "$tool" >/dev/null 2>&1 || {
        echo "Required audit tool not found: $tool" >&2
        exit 1
    }
done
for file do
    [ -f "$file" ] || { echo "Missing ELF file: $file" >&2; exit 1; }
    case $file in
        *.ko)
            # The kernel API is explicit and complete; private helpers stay local.
            root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
            tmp=${TMPDIR:-/tmp}/gm7-audit.$$
            mkdir -m 0700 "$tmp" || exit 1
            trap 'rm -rf "$tmp"' EXIT HUP INT TERM
            awk -F'[()]' '/^EXPORT_SYMBOL_GPL\(/ {
                    name = $2
                    if (name == "ghash_update") name = "gm7_ghash_update"
                    print name
                }' "$root/kernel/gm7_exports.c" | LC_ALL=C sort > "$tmp/expected"
            nm --defined-only "$file" | awk '$NF ~ /^__ksymtab_/ {
                sub(/^__ksymtab_/, "", $NF); print $NF
            }' | LC_ALL=C sort > "$tmp/actual"
            [ -s "$tmp/expected" ] || { echo "Empty kernel export manifest" >&2; exit 1; }
            if ! diff -u "$tmp/expected" "$tmp/actual"; then
                echo "Kernel export mismatch: $file" >&2
                exit 1
            fi
            if nm --defined-only "$file" | awk '$NF ~ /^__ksymtab_/ {
                name = $NF; sub(/^__ksymtab_/, "", name)
                if (name != "gm7_ghash_update" && name !~ /^(sm2_|sm3_|sm4_|sm9_|zuc_|zuc256_|gf128_|ghash|gmssl_)/) bad = 1
            } END { exit bad ? 1 : 0 }'; then :; else
                echo "Private kernel export found: $file" >&2
                exit 1
            fi
            if readelf --wide --dyn-syms "$file" 2>/dev/null | awk '
                $1 ~ /^[0-9]+:$/ && NF >= 8 && $7 != "UND" { failed = 1 }
                END { exit failed ? 1 : 0 }
            '; then :; else echo "Kernel dynamic export found: $file" >&2; exit 1; fi
            rm -rf "$tmp"
            trap - EXIT HUP INT TERM
            printf '%s\n' "PASS explicit public-only kernel exports: $file"
            ;;
        *)
            # Userland exports only the public GM7/PQSeal API prefixes.
            if readelf --wide --dyn-syms "$file" | awk '
                $1 ~ /^[0-9]+:$/ && NF >= 8 && $7 != "UND" {
                    if ($8 !~ /^(sm2_|sm3_|sm4_|sm9_|tls_|x509_|zuc_|zuc256_|gf128_|ghash|gmssl_|pqseal_)/) {
                        print "internal dynamic symbol: " $0 > "/dev/stderr"
                        failed = 1
                    }
                }
                END { exit failed ? 1 : 0 }
            '; then :; else echo "Userland export audit failed: $file" >&2; exit 1; fi
            printf '%s\n' "PASS public-only userland exports: $file"
            ;;
    esac
done
