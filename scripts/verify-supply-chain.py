#!/usr/bin/env python3
"""Validate pinned actions, vendor locks and checkout identities without mutation."""
from pathlib import Path, PurePosixPath
import argparse
import configparser
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
HEX40 = re.compile(r"[0-9a-f]{40}\Z")
USE = re.compile(r"(?m)^\s*(?:-\s*)?uses:\s*(?P<action>[^\s#]+)@(?P<ref>[^\s#]+)")


def git(*args):
    return subprocess.run(["git", "-C", str(ROOT), *args], check=True,
                          capture_output=True, text=True, encoding="utf-8").stdout.strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-checkouts", action="store_true",
                        help="also require every present vendor HEAD to equal its lock")
    options = parser.parse_args()
    errors = []
    rows = []
    for number, line in enumerate((ROOT / "scripts/vendors.tsv").read_text(encoding="utf-8").splitlines(), 1):
        if not line or line.startswith("#"):
            continue
        fields = line.split("\t")
        if len(fields) not in (3, 4):
            errors.append(f"vendors.tsv:{number}: expected three or four tab-separated fields")
            continue
        path, url, sha = fields[:3]
        if not path or PurePosixPath(path).is_absolute() or ".." in PurePosixPath(path).parts or "\\" in path:
            errors.append(f"vendors.tsv:{number}: unsafe path {path!r}")
        if not url.startswith("https://") or not HEX40.fullmatch(sha):
            errors.append(f"vendors.tsv:{number}: invalid URL or commit")
        rows.append((path, url, sha))
    paths = [row[0] for row in rows]
    if len(paths) != len(set(paths)):
        errors.append("vendors.tsv: duplicate paths")

    submodules = configparser.ConfigParser()
    submodules.read(ROOT / ".gitmodules", encoding="utf-8")
    for section in submodules.sections():
        path = submodules[section]["path"]
        url = submodules[section]["url"]
        match = next((row for row in rows if row[0] == path), None)
        if match is None or match[1] != url:
            errors.append(f".gitmodules: URL/path mismatch for {path}")
    indexed = {}
    for line in git("ls-tree", "HEAD", *paths).splitlines():
        fields = line.split(None, 3)
        if len(fields) == 4:
            indexed[fields[3]] = fields[:3]
    for path, url, sha in rows:
        entry = indexed.get(path, [])
        if len(entry) != 3 or entry[0] != "160000" or entry[1] != "commit" or entry[2] != sha:
            errors.append(f"vendor lock differs from git index: {path}: {entry}")
        target = ROOT / path
        # An empty placeholder is not a checkout. Never let git -C walk up to
        # the parent repository and mistake its HEAD for the vendor's HEAD.
        if not options.check_checkouts or not target.exists():
            continue
        if not target.is_dir():
            errors.append(f"checkout is not a directory: {path}")
        elif (target / ".git").exists():
            try:
                toplevel = Path(git("-C", str(target), "rev-parse", "--show-toplevel")).resolve()
                if toplevel != target.resolve():
                    errors.append(f"checkout resolves to another repository: {path}: {toplevel}")
                    continue
                actual = git("-C", str(target), "rev-parse", "HEAD")
                origin = git("-C", str(target), "config", "--get", "remote.origin.url")
                if actual != sha or origin != url:
                    errors.append(f"checkout mismatch: {path}: {actual} {origin}")
            except subprocess.CalledProcessError as error:
                errors.append(f"cannot verify {path}: {error.stderr.strip()}")
        elif any(target.iterdir()):
            errors.append(f"nonempty directory is not a git checkout: {path}")

    workflow_dirs = [ROOT / ".github/workflows", ROOT / "oqs-provider/.github/workflows",
                     ROOT / "liboqs/.github/workflows"]
    count = 0
    for directory in workflow_dirs:
        for file in directory.iterdir():
            if file.suffix not in (".yml", ".yaml"):
                continue
            count += 1
            for match in USE.finditer(file.read_text(encoding="utf-8")):
                if match["action"].startswith("./"):
                    continue
                if not HEX40.fullmatch(match["ref"]):
                    line = file.read_text(encoding="utf-8")[:match.start()].count("\n") + 1
                    errors.append(f"unpinned action: {file.relative_to(ROOT)}:{line}: {match[0].strip()}")
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print(f"Verified {len(rows)} vendor locks and {count} workflows (external actions pinned to full commits).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
