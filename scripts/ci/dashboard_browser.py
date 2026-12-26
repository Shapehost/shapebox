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


def verified(work, name, output):
    result = work / "fixture-result.json"
    passes = [line for line in output.splitlines() if line.startswith("--- PASS: ")]
    if (len(passes) != 1 or not re.fullmatch(rf"--- PASS: {re.escape(name)} \(\d+(?:\.\d+)?s\)", passes[0])
            or "--- SKIP:" in output or "--- FAIL:" in output
            or list(work.iterdir()) != [result] or result.is_symlink()):
        return False
    data = json.loads(result.read_bytes())
    return isinstance(data, dict) and all(data.get(k) is True for k in (
        "completed", "schema_cleanup_completed", "credential_cleanup_completed"))


def exercise(directory, case, module, database):
    short, prefix, driver = case
    name = f"Test{short}BrowserFixture"
    work = directory / short
    work.mkdir(mode=0o700)
    handoff = work / "handoff.json"
    drivers = ROOT / "scripts" / ("ci" if short == "SnapshotRecovery" else "lab")
    args = ["node", str(drivers / (driver + ".mjs")), "--handoff", str(handoff)]
    if short == "AccountRecovery":
        args.extend(["--cli", str(directory / "shapebox")])
    if short == "SnapshotRecovery":
        screenshots = directory / "screenshots"
        screenshots.mkdir(mode=0o700)
        args.extend(["--vmctl", str(directory / "shapebox"), "--output", str(screenshots)])
    if module:
        args.extend(["--playwright", module])
    env = dict(os.environ, SHAPEBOX_TEST_DATABASE_URL=database, SHAPEBOX_BROWSER_RUNNER="1")
    env[f"SHAPEBOX_{prefix}_BROWSER_DIR"] = str(work)
    # Keep private diagnostics out of the parent terminal and CI logs.
    with tempfile.TemporaryFile(dir=directory) as log:
        proc = subprocess.Popen([str(directory / "http.test"), "-test.v", "-test.count=1",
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
    args = parser.parse_args()
    if args.playwright and not Path(args.playwright).is_absolute():
        parser.error("--playwright must be absolute")
    database = os.environ.pop("SHAPEBOX_TEST_DATABASE_URL", "")
    if not database_allowed(database):
        parser.error("set SHAPEBOX_TEST_DATABASE_URL to an isolated loopback shapebox_test URL")
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp).resolve()
        subprocess.run(["go", "build", "-o", directory / "shapebox", "./cmd/shapebox"],
                       cwd=ROOT, check=True, timeout=300)
        subprocess.run(["go", "test", "-c", "-race", "-tags", "integration", "-o",
                        directory / "http.test", "./internal/httpapi"], cwd=ROOT, check=True, timeout=300)
        for case in CASES:
            print("Running", case[0], flush=True)
            exercise(directory, case, args.playwright, database)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        sys.exit("Dashboard fixture failed. Check the disposable database for incomplete cleanup.")
