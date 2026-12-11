#!/usr/bin/env bash
# Fetch and verify the exact vendor commits in the shared manifest.
# Existing checkouts are never reset, cleaned or deleted. Set OOA_VENDOR_FETCH=1
# to refresh remotes; missing pinned objects are always fetched explicitly.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
manifest="$root/scripts/vendors.tsv"
test -r "$manifest" || { echo "OOA: cannot read $manifest" >&2; exit 1; }
command -v git >/dev/null || { echo "OOA: git is required" >&2; exit 1; }

while IFS=$'\t' read -r path url sha branch extra || test -n "${path:-}${url:-}${sha:-}${branch:-}${extra:-}"; do
    case "$path" in ''|'#'*) continue ;; esac
    test -z "${extra:-}" && test -n "$path" && test -n "$url" || {
        echo "OOA: malformed vendor entry: $path" >&2; exit 1;
    }
    case "$path" in /*|*..*|*\\*) echo "OOA: unsafe vendor path: $path" >&2; exit 1 ;; esac
    printf '%s' "$sha" | grep -Eq '^[0-9a-f]{40}$' || {
        echo "OOA: invalid commit for $path: $sha" >&2; exit 1;
    }
    target="$root/$path"
    echo "==> $path"
    if test -e "$target"; then
        test -d "$target" || { echo "OOA: not a directory: $path" >&2; exit 1; }
        actual_root=$(git -C "$target" rev-parse --show-toplevel) || {
            echo "OOA: existing directory is not a git checkout: $path" >&2; exit 1;
        }
        # Git for Windows returns Z:/... while the shell returns /z/....
        actual_root=$(CDPATH= cd -- "$actual_root" && pwd -P)
        target_root=$(CDPATH= cd -- "$target" && pwd -P)
        test "$actual_root" = "$target_root" || {
            echo "OOA: nested/non-independent checkout: $path" >&2; exit 1;
        }
        actual_url=$(git -C "$target" config --get remote.origin.url) || {
            echo "OOA: missing origin: $path" >&2; exit 1;
        }
        test "$actual_url" = "$url" || {
            echo "OOA: origin mismatch: $path ($actual_url != $url)" >&2; exit 1;
        }
        test -z "$(git -C "$target" status --porcelain --untracked-files=all)" || {
            echo "OOA: local changes preserved; refusing checkout: $path" >&2; exit 1;
        }
        if test "${OOA_VENDOR_FETCH:-0}" = 1; then
            git -C "$target" fetch --no-tags --prune origin
        fi
    else
        mkdir -p "$(dirname "$target")"
        args=(clone --no-checkout --no-tags)
        test -z "$branch" || args+=(--branch "$branch")
        git "${args[@]}" -- "$url" "$target"
    fi
    if ! git -C "$target" cat-file -e "$sha^{commit}" 2>/dev/null; then
        git -C "$target" fetch --no-tags origin "$sha"
        git -C "$target" cat-file -e "$sha^{commit}"
    fi
    git -C "$target" checkout --detach "$sha"
    actual_sha=$(git -C "$target" rev-parse HEAD)
    test "$actual_sha" = "$sha" || {
        echo "OOA: commit verification failed: $path ($actual_sha != $sha)" >&2; exit 1;
    }
    echo "  verified $actual_sha"
done < "$manifest"
echo "All vendor checkouts match the locked commits."
