"""Run four opt-in browser fixtures against a disposable loopback test database."""
import argparse
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from urllib.parse import parse_qsl, urlsplit

ROOT = Path(__file__).resolve().parents[2]
CASES = (
    ("Idle", "IDLE", "idle_browser"),
    ("OIDC", "OIDC", "oidc_browser"),
    ("AccountRecovery", "ACCOUNT_RECOVERY", "account_recovery_browser"),
    ("SnapshotRecovery", "RECOVERY", "snapshot_recovery_browser"),
)


def database_allowed(value):
    try:
        url = urlsplit(value)
        query = parse_qsl(url.query, keep_blank_values=True, strict_parsing=True) if url.query else []
        return (url.scheme in ("postgres", "postgresql") and url.hostname in ("127.0.0.1", "::1")
                and url.path == "/shapebox_test" and not url.fragment and url.port != 0
                and all(k in ("sslmode", "application_name") for k, _ in query))
    except ValueError:
        return False


def unique(pairs):
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError("duplicate receipt field")
    return data


def verified(work, name, output):
    result = work / "fixture-result.json"
    passes = [line for line in output.splitlines() if line.startswith("--- PASS: ")]
    if (len(passes) != 1 or not re.fullmatch(rf"--- PASS: {re.escape(name)} \(\d+(?:\.\d+)?s\)", passes[0])
            or "--- SKIP:" in output or "--- FAIL:" in output
            or list(work.iterdir()) != [result] or result.is_symlink()):
        return False
    try:
        data = json.loads(result.read_bytes(), object_pairs_hook=unique)
    except (ValueError, RecursionError):
        return False
    if not isinstance(data, dict) or not all(data.get(k) is True for k in (
            "completed", "schema_cleanup_completed", "credential_cleanup_completed")):
        return False
    if name == "TestIdleBrowserFixture":
        return (all(data.get(k) is True for k in ("sessions_revoked", "policy_verified", "refused_terminals_absent"))
                and type(data.get("leases_released")) is int and data["leases_released"] > 0)
    if name == "TestOIDCBrowserFixture":
        return data.get("session_audit_verified") is True
    if name == "TestAccountRecoveryBrowserFixture":
        return (data.get("memberships_preserved") is True and data.get("other_user_preserved") is True
                and all(type(data.get(k)) is int and data[k] == 1 for k in ("audit_self_service", "audit_local_administrator")))
    return (name == "TestSnapshotRecoveryBrowserFixture" and data.get("seeded_control_plane_only") is True
            and data.get("runtime_exercised") is False and data.get("off_host_durable") is False)


def exercise(directory, case, module, database, binaries=None):
    cli = (binaries or directory) / "shapebox"
    fixture = binaries / "httpapi.test" if binaries else directory / "http.test"
    short, prefix, driver = case
    name = f"Test{short}BrowserFixture"
    work = directory / short
    work.mkdir(mode=0o700)
    handoff = work / "handoff.json"
    drivers = ROOT / "scripts" / ("ci" if short == "SnapshotRecovery" else "lab")
    args = ["node", str(drivers / (driver + ".mjs")), "--handoff", str(handoff)]
    if short == "AccountRecovery":
        args.extend(["--cli", str(cli)])
    if short == "SnapshotRecovery":
        screenshots = directory / "screenshots"
        screenshots.mkdir(mode=0o700)
        args.extend(["--vmctl", str(cli), "--output", str(screenshots)])
    if module:
        args.extend(["--playwright", module])
    env = dict(os.environ, SHAPEBOX_TEST_DATABASE_URL=database, SHAPEBOX_BROWSER_RUNNER="1")
    env[f"SHAPEBOX_{prefix}_BROWSER_DIR"] = str(work)
    # Keep private diagnostics out of the parent terminal and CI logs.
    with tempfile.TemporaryFile(dir=directory) as log:
        proc = subprocess.Popen([str(fixture), "-test.v", "-test.count=1",
                                 "-test.timeout=5m", "-test.run=^" + name + "$"],
                                env=env, cwd=ROOT / "internal/httpapi", stdout=log, stderr=log)
        try:
            deadline = time.monotonic() + 90
            while not handoff.is_file():
                if proc.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("fixture did not provide a handoff")
                time.sleep(0.1)
            run = subprocess.run(args, cwd=ROOT, timeout=150, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if run.returncode:
                raise RuntimeError("driver failed")
            status = proc.wait(timeout=30)
            log.seek(0)
            if status or not verified(work, name, log.read().decode(errors="replace")):
                raise RuntimeError("fixture or cleanup failed")
        finally:
            if proc.poll() is None:
                # The dedicated fixture handles TERM and uses a separate
                # cleanup context (up to 15s) even after a driver timeout.
                proc.terminate()
                try:
                    proc.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    raise
    print(name, "passed with schema and credential cleanup", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--playwright", help="absolute path to an installed Playwright module")
    parser.add_argument("--binaries", type=Path, help="directory with the trusted shapebox and httpapi.test builds")
    args = parser.parse_args()
    if args.playwright and not Path(args.playwright).is_absolute():
        parser.error("--playwright must be absolute")
    database = os.environ.pop("SHAPEBOX_TEST_DATABASE_URL", "")
    if not database_allowed(database):
        parser.error("set SHAPEBOX_TEST_DATABASE_URL to an isolated loopback shapebox_test URL")
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp).resolve()
        if args.binaries:
            for name in ("shapebox", "httpapi.test"):
                binary = args.binaries / name
                if not binary.is_absolute() or binary.is_symlink() or not binary.is_file() or not os.access(binary, os.X_OK):
                    parser.error("missing executable in absolute build directory")
        else:
            subprocess.run(["go", "build", "-o", directory / "shapebox", "./cmd/shapebox"],
                           cwd=ROOT, check=True, timeout=300)
            subprocess.run(["go", "test", "-c", "-race", "-tags", "integration", "-o",
                            directory / "http.test", "./internal/httpapi"], cwd=ROOT, check=True, timeout=300)
        for case in CASES:
            print("Running", case[0], flush=True)
            exercise(directory, case, args.playwright, database, args.binaries)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        sys.exit("Dashboard fixture failed. Check the disposable database for incomplete cleanup.")
