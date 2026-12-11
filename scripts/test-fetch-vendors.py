from pathlib import Path
import os
import shutil
import subprocess
import tempfile

REPO = Path(__file__).resolve().parents[1]
fixture = Path(tempfile.mkdtemp(prefix=".fetch-fixture-", dir=REPO))


def run(args, *, env=None, cwd=REPO, ok=True):
    result = subprocess.run(args, cwd=cwd, env=env, capture_output=True,
                            text=True, encoding="utf-8", errors="replace")
    if ok and result.returncode:
        raise RuntimeError(f"{args}: {result.stdout}\n{result.stderr}")
    return result


try:
    sha = run(["git", "-C", str(REPO), "rev-parse", "HEAD"]).stdout.strip()
    remote = fixture / "remote.git"
    scripts = fixture / "root" / "scripts"
    scripts.mkdir(parents=True)
    for name in ("fetch-vendors.sh", "fetch-vendors.ps1"):
        shutil.copy2(REPO / "scripts" / name, scripts / name)
    run(["git", "init", "--bare", str(remote)])
    run(["git", "-C", str(remote), "fetch", "--no-tags", str(REPO), "HEAD"])
    run(["git", "-C", str(remote), "update-ref", "refs/heads/main", "FETCH_HEAD"])
    run(["git", "-C", str(remote), "symbolic-ref", "HEAD", "refs/heads/main"])
    url = "https://fixture.invalid/vendor.git"
    manifest = scripts / "vendors.tsv"
    manifest.write_text(f"vendor\t{url}\t{sha}\n", encoding="utf-8", newline="\n")
    env = os.environ.copy()
    env.update(GIT_CONFIG_COUNT="1",
               GIT_CONFIG_KEY_0=f"url.{remote.as_uri()}.insteadOf",
               GIT_CONFIG_VALUE_0=url)
    powershell = (shutil.which("powershell.exe") or shutil.which("powershell")
                  or shutil.which("pwsh"))
    if not powershell or not shutil.which("bash"):
        raise RuntimeError("Both Bash and PowerShell are required for this test")
    commands = (("bash", ["bash", str(scripts / "fetch-vendors.sh")]),
                ("powershell", [powershell, "-NoProfile", "-ExecutionPolicy",
                                "Bypass", "-File", str(scripts / "fetch-vendors.ps1")]))
    for name, command in commands:
        result = run(command, env=env)
        if "All vendor checkouts match the locked commits." not in result.stdout:
            raise RuntimeError(f"{name}: success marker missing: {result.stdout}")
        target = fixture / "root" / "vendor"
        if run(["git", "-C", str(target), "rev-parse", "HEAD"]).stdout.strip() != sha:
            raise RuntimeError(f"{name}: wrong checked out commit")
        # An existing clean checkout must be accepted without resetting it.
        run(command, env=env)
        marker = target / "do-not-delete.txt"
        marker.write_text("preserve me", encoding="utf-8", newline="\n")
        rejected = run(command, env=env, ok=False)
        if rejected.returncode == 0 or marker.read_text(encoding="utf-8") != "preserve me":
            raise RuntimeError(f"{name}: dirty checkout was not preserved/rejected")
        marker.unlink()
    manifest.write_text(f"other\t{url}\t{'0' * 40}\tmain\n", encoding="utf-8", newline="\n")
    for name, command in commands:
        if run(command, env=env, ok=False).returncode == 0:
            raise RuntimeError(f"{name}: invalid lock was accepted")
    print("PASS: Bash/PowerShell clone, pinned checkout, idempotence, dirty-tree refusal, invalid-SHA refusal")
finally:
    shutil.rmtree(fixture, ignore_errors=True)
