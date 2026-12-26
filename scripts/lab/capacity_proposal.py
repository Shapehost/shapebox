#!/usr/bin/env python3
"""Generate the D-06 capacity and SLO proposal table from LW7 load-ladder receipts.

Input is one LW7 run root copied to the Mac, laid out as in
docs/runbooks/lab-load-test.md: ``L<s>/t<k>/out/`` holds the ``run.json``
and ``report.json`` that ``soak-harness run`` and ``soak-harness report``
wrote for step ``s`` and tenant ``k``. Nothing else is read; ``events.jsonl``
and configs stay private.

Output is Markdown: a ladder summary and the "Capacity proposal" table of
the runbook, with every value tied to its step and report file. The owner
answers each row (D-06); until then nothing here is a supported limit.

Exit codes: 0 a proposal was produced; 1 no step passed, so no capacity
point exists (the table is still printed, with no proposed values);
2 the receipts are missing, malformed or inconsistent.

Standard library only. Usage:
    capacity_proposal.py --run-root DIR [--output FILE]
"""

import argparse
import json
import math
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

STEP_RE = re.compile(r"^L(\d+)$")
TENANT_RE = re.compile(r"^t(\d+)$")
CAPACITY_REFUSAL = "api_no_capacity"
HTTP_FAMILY = "shapebox_http_request_duration_seconds"
# internal/soak/report.go maps +Inf to the last finite HTTP bucket in
# internal/metrics/http.go. The summary alone cannot disambiguate those ranks.
HTTP_BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30)
HTTP_LAST_BUCKET = HTTP_BUCKETS[-1]
HTTP_ROUTES = frozenset({"admin", "auth", "health", "node", "other", "project", "static"})
RSS_METRIC = "shapebox_process_resident_memory_bytes"
MACHINES_MARGIN = 0.75
LATENCY_MARGIN = 2.0
RSS_ALERT_MARGIN = 1.5
SOAK_WORKERS = 2
START_SKEW_SECONDS = 5.0
# Report checks on shared targets (internal/soak/report.go Evaluate). With
# several harness processes they are valid only for the harness that finished
# last; for the others they are informational (docs/runbooks/lab-load-test.md,
# "Several tenants in one process"; `soak-harness combine` judges them
# together). kernel_objects compares whole-node inventories, so it is shared
# too; state_loss covers the tenant's own machines and counts for every
# tenant, like every other check.
SHARED_CHECKS = frozenset({
    "leak_checks", "active_operations", "active_sessions",
    "open_streams", "open_fds", "goroutines", "series_refused",
    "resident_growth_ratio", "gc_pause_p99", "helper_processes",
    "kernel_objects",
})
SHARED_PREFIXES = ("reserved_", "holds_", "disk_free_")
HARDWARE_NOTE = (
    "Every value comes from a single nested-VM host (lab02) with a test signing key. "
    "It is not reference hardware (OPS-02, LW18)."
)


class ReceiptError(Exception):
    """The receipts cannot support a proposal."""


def _unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate receipt field")
    return fields


def _load(path):
    try:
        with open(path, encoding="utf-8") as f:
            value = json.load(f, object_pairs_hook=_unique_fields)
    except FileNotFoundError:
        raise ReceiptError(f"missing {path}") from None
    except (OSError, ValueError) as e:
        raise ReceiptError(f"unreadable {path}: {e}") from None
    if not isinstance(value, dict):
        raise ReceiptError(f"{path}: not a JSON object")
    return value


def _timestamp_ns(value, where, what="start"):
    """Read Go RFC3339 timestamps without rounding distinct finishes into ties."""
    if not isinstance(value, str) or not value:
        raise ReceiptError(f"{where}: missing {what} time")
    match = re.fullmatch(r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})"
                         r"(?:\.([0-9]{1,9}))?(Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])", value)
    if not match:
        raise ReceiptError(f"{where}: bad {what} time {value!r}")
    seconds, fraction, zone = match.groups()
    try:
        parsed = datetime.fromisoformat(seconds + zone.replace("Z", "+00:00"))
    except ValueError:
        raise ReceiptError(f"{where}: bad {what} time {value!r}") from None
    # encoding/json's omitempty never omits a time.Time, so an unset
    # RunInfo.Finished is written as Go's zero time, year 1.
    if parsed.year == 1:
        raise ReceiptError(f"{where}: missing {what} time (Go zero time {value!r})")
    delta = parsed - datetime(1970, 1, 1, tzinfo=timezone.utc)
    return (delta.days * 86400 + delta.seconds) * 10**9 + int((fraction or "").ljust(9, "0"))


def _duration_ns(value, where):
    """Parse the positive time.Duration strings emitted by RunInfo."""
    if not isinstance(value, str) or len(value) > 32:
        raise ReceiptError(f"{where}: missing or invalid duration")
    match = re.fullmatch(r"(?:([0-9]+)h)?(?:([0-9]+)m)?([0-9]+)(?:\.([0-9]+))?(s|ms|µs|ns)", value)
    if not match:
        raise ReceiptError(f"{where}: invalid duration")
    hours, minutes, whole, fraction, unit = match.groups()
    places = {"s": 9, "ms": 6, "µs": 3, "ns": 0}[unit]
    if len(fraction or "") > places or (unit != "s" and (hours or minutes)):
        raise ReceiptError(f"{where}: invalid duration precision or units")
    total = (int(hours or 0) * 3600 + int(minutes or 0) * 60) * 10**9
    total += int(whole) * 10**places + int((fraction or "0").ljust(places, "0"))
    if not 0 < total < 2**63:
        raise ReceiptError(f"{where}: duration out of range")
    return total


class Tenant:
    def __init__(self, step, number, rel, run, report):
        self.step = step
        self.number = number
        self.rel = rel
        self.run = run
        self.report = report

    @property
    def source(self):
        return f"{self.rel}/report.json"

    def action(self, name):
        matches = [a for a in self.report.get("actions") or [] if a.get("action") == name]
        if len(matches) > 1:
            raise ReceiptError(f"{self.source}: repeated {name} action")
        return matches[0] if matches else None

    def refusals(self):
        n = 0
        for a in self.report.get("actions") or []:
            n += int((a.get("errors") or {}).get(CAPACITY_REFUSAL, 0))
        return n

    def failed_checks(self):
        return [c.get("name", "") for c in self.report.get("checks") or [] if c.get("status") == "fail"]


def shared_check(name):
    return name in SHARED_CHECKS or name.startswith(SHARED_PREFIXES)


class Step:
    def __init__(self, number, tenants):
        self.number = number
        self.tenants = tenants

    @property
    def name(self):
        return f"L{self.number}"

    def last(self):
        """Tenants whose run finished last; their shared-target checks count."""
        ends = {t.number: _timestamp_ns(t.run.get("finished"), t.rel + "/run.json", "finish") for t in self.tenants}
        latest = max(ends.values())
        return {n for n, e in ends.items() if e == latest}

    def failures(self):
        """(authoritative, informational) lists of (tenant, check) failures."""
        last = self.last()
        auth, info = [], []
        for t in self.tenants:
            names = t.failed_checks()
            if not names and t.report.get("pass") is not True:
                names = ["pass"]  # a failed report without a failed check is not explained
            for name in names:
                if shared_check(name) and t.number not in last:
                    info.append((t, name))
                else:
                    auth.append((t, name))
        return auth, info

    def passed(self):
        return not self.failures()[0]

    def refusals(self):
        return sum(t.refusals() for t in self.tenants)

    def ok(self):
        return self.passed() and self.refusals() == 0

    def start_skew(self):
        starts = [_timestamp_ns(t.run.get("started"), t.rel + "/run.json") for t in self.tenants]
        return (max(starts) - min(starts)) / 10**9

    def shared_steady_ns(self):
        # Historical summaries may omit phase timestamps. Once any tenant
        # has a manifest, require a common steady window across the whole step.
        if len(self.tenants) < 2 or not any("record_version" in t.run for t in self.tenants):
            return None
        windows = [_steady_window(t.rel, t.run) for t in self.tenants]
        shared = min(end for _, end in windows) - max(start for start, _ in windows)
        if shared <= 0:
            raise ReceiptError(f"{self.name}: no shared steady time across tenants")
        return shared


def _positive_count(value):
    return type(value) is int and 0 < value < 2**63


def _check_action_ranks(rel, row, successes):
    # actionStats uses nearest ranks over successes only. Equal ranks must
    # refer to the same observation, including p99 and max below 100 samples.
    previous_rank, previous = 0, 0
    for key, q in (("p50_seconds", .5), ("p90_seconds", .9), ("p99_seconds", .99), ("max_seconds", 1)):
        rank = math.ceil(q * successes)
        value = row.get(key)
        if (type(value) not in (int, float) or not previous <= value <= sys.float_info.max
                or (rank == previous_rank and value != previous)):
            raise ReceiptError(f"{rel}: inconsistent {row['action']} {key} for {successes} successes")
        previous_rank, previous = rank, value


def _check_totals(rel, records, report):
    phases = report.get("samples_by_phase")
    if (not isinstance(phases, dict) or "steady" not in phases
            or not all(_positive_count(n) for n in phases.values())
            or sum(phases.values()) != records["samples.jsonl"]["rows"]):
        raise ReceiptError(f"{rel}: inconsistent samples.jsonl phase counts")

    for field, key, counter, filename in (("actions", "action", "count", "events.jsonl"),
                                          ("streams", "kind", "sessions", "streams.jsonl")):
        rows = report.get(field, [])
        if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
            raise ReceiptError(f"{rel}: invalid {field} summary")
        names = set()
        total = 0
        for row in rows:
            name, count, failures = row.get(key), row.get(counter), row.get("failures")
            errors = row.get("errors", {})
            if (not isinstance(name, str) or not name or name in names
                    or not _positive_count(count) or type(failures) is not int or not 0 <= failures <= count
                    or not isinstance(errors, dict) or not all(k and _positive_count(n) for k, n in errors.items())
                    or sum(errors.values()) != failures):
                raise ReceiptError(f"{rel}: inconsistent {field} breakdown")
            names.add(name)
            total += count
            if field == "actions":
                _check_action_ranks(rel, row, count - failures)
        if total != records[filename]["rows"]:
            raise ReceiptError(f"{rel}: {field} total differs from {filename} row count")
        if field == "actions" and not any(not name.startswith("drain_") for name in names):
            raise ReceiptError(f"{rel}: no workload actions")


def _check_stream_integrity(rel, sessions, checks):
    if len(checks) != 1 or checks[0].get("target"):
        raise ReceiptError(f"{rel}: missing or inconsistent stream_integrity check")
    failures = 0
    intact = True
    for row in sessions:
        count = row.get("integrity_failures")
        overflow = row.get("integrity_overflow", False)
        if (type(count) is not int or not 0 <= count < 2**63 or type(overflow) is not bool
                or (overflow and count != 2**63 - 1)):
            raise ReceiptError(f"{rel}: invalid stream_integrity counts")
        failures += count
        if count or "integrity" in row.get("errors", {}):
            intact = False

    # Go sums individual counts into float64, while per-kind integer sums
    # saturate on overflow. Beyond exact integer precision require the
    # failure verdict and a total at least as large as the precision limit.
    final = checks[0].get("final", 0)
    if (checks[0]["status"] != ("pass" if intact else "fail")
            or type(final) not in (int, float) or not 0 <= final <= sys.float_info.max
            or (failures <= 2**53 and (type(final) is not int or final != failures))
            or (failures > 2**53 and final < 2**53)):
        raise ReceiptError(f"{rel}: inconsistent stream_integrity verdict")


def _check_stream_actions(rel, run, report, enabled):
    # Runner.stream records a session and one action, even on failure.
    # A session can open multiple streams. Only the harness sees the
    # individual worker, machine and timestamp pairs.
    actions = {a["action"]: a for a in report["actions"]
               if a["action"] == "stream" or a["action"].startswith("stream_")}
    sessions = report.get("streams", [])
    checks = [c for c in report["checks"] if c["name"] == "stream_sessions"]
    pairs = [c for c in report["checks"] if c["name"] == "stream_actions"]
    integrity = [c for c in report["checks"] if c["name"] == "stream_integrity"]
    if not enabled:
        if actions or sessions or checks or pairs or integrity:
            raise ReceiptError(f"{rel}: stream evidence without mix.stream")
        return

    supported = ("desktop", "terminal", "file")
    config = run.get("stream", {})
    kinds = config.get("kinds", []) if isinstance(config, dict) else None
    if (not isinstance(kinds, list) or not all(k in supported for k in kinds)
            or len(set(kinds)) != len(kinds)):
        raise ReceiptError(f"{rel}: invalid stream.kinds")
    successful = 0
    for row in sessions:
        kind = row["kind"]
        action = actions.pop("stream_" + kind, None)
        errors = {"stream_" + key: n for key, n in row.get("errors", {}).items()}
        if (kind not in (kinds or supported) or action is None
                or action["count"] != row["sessions"] or action["failures"] != row["failures"]
                or action.get("errors", {}) != errors):
            raise ReceiptError(f"{rel}: inconsistent stream actions and sessions")
        # A session requires at least one stream and one verified step.
        # Extra transfers of one kind cannot supply another kind's traffic.
        if any(type(row.get(k)) is not int or not 0 <= row[k] < 2**63 for k in ("streams", "steps")):
            raise ReceiptError(f"{rel}: invalid stream traffic counts")
        successful += min(row["sessions"] - row["failures"], row["streams"], row["steps"])
    if actions:
        raise ReceiptError(f"{rel}: stream actions without sessions")

    _check_stream_integrity(rel, sessions, integrity)

    # Earlier manifests predate worker-by-worker reconciliation.
    if pairs:
        total = sum(row["sessions"] for row in sessions)
        matched = pairs[0].get("final", 0)
        if (len(pairs) != 1 or pairs[0].get("target") != run["run_id"]
                or type(matched) is not int or not 0 <= matched <= total
                or pairs[0]["status"] not in ("pass", "fail")
                or (pairs[0]["status"] == "pass" and matched != total)):
            raise ReceiptError(f"{rel}: inconsistent stream_actions verdict")
        if pairs[0]["status"] == "fail":
            successful = 0

    if len(checks) != 1 or checks[0].get("target"):
        raise ReceiptError(f"{rel}: missing or inconsistent stream_sessions check")
    count = checks[0].get("final", 0)
    if (type(count) is not int or not 0 <= count <= successful
            or checks[0]["status"] != ("pass" if count else "fail")):
        raise ReceiptError(f"{rel}: inconsistent stream_sessions verdict")


def _check_workloads(rel, run, report):
    # soak.Mix always writes checkpoint and pressure weights, even at zero.
    # Only the harness sees event timing, worker identity and operation IDs.
    # A summary can still rule out more cycles than successful component actions.
    mix = run.get("mix")
    canary = run.get("state_canary", False)
    if not isinstance(mix, dict) or type(canary) is not bool:
        raise ReceiptError(f"{rel}: invalid workload configuration")
    successes = {row["action"]: row["count"] - row["failures"] for row in report["actions"]}

    def enabled(field, default=None):
        weight = mix.get(field, default)
        if type(weight) is not int or not 0 <= weight < 2**63:
            raise ReceiptError(f"{rel}: invalid mix.{field}")
        return weight > 0

    def workload_check(name, required):
        matches = [c for c in report["checks"] if c["name"] == name]
        if not required and not matches:
            return None
        if not required or len(matches) != 1 or matches[0].get("target") != run["run_id"]:
            raise ReceiptError(f"{rel}: missing or inconsistent {name} check")
        return matches[0]

    def verdict(name, required, actions, minimum=0, all_attempts=None):
        check = workload_check(name, required)
        if check is None:
            return 0
        # Check.Final is omitted at zero.
        count = check.get("final", 0)
        if type(count) is not int or not minimum <= count <= min(successes.get(a, 0) for a in actions):
            raise ReceiptError(f"{rel}: inconsistent {name} verdict")
        passed = count > 0 and (all_attempts is None or count == all_attempts)
        if check["status"] != ("pass" if passed else "fail"):
            raise ReceiptError(f"{rel}: inconsistent {name} verdict")
        return count

    workers = run.get("session_workers", 0)
    if type(workers) is not int or not 0 <= workers <= 256:
        raise ReceiptError(f"{rel}: invalid session_workers")
    if not workers and "session" in successes:
        raise ReceiptError(f"{rel}: run_guest_sessions actions without session workers")
    verdict("run_guest_sessions", workers > 0, ("session",))

    budget = run.get("snapshot_budget")
    if "snapshot_budget" in run and (type(budget) is not int or not 1 <= budget <= 512):
        raise ReceiptError(f"{rel}: invalid snapshot_budget")
    check = workload_check("run_snapshot_budget", budget is not None)
    if check is not None:
        # Match soak.addWorkloadChecks. Refused and uncertain captures use
        # a slot too, and zero attempts can satisfy the budget.
        attempts = run.get("snapshot_attempts")
        if type(attempts) is not int or not 0 <= attempts < 2**63:
            raise ReceiptError(f"{rel}: invalid snapshot_attempts")
        captures = sum(row["count"] for row in report["actions"] if row["action"] == "snapshot_create")
        count = check.get("final", 0)
        passed = captures == attempts and captures <= budget
        if type(count) is not int or count != captures or check["status"] != ("pass" if passed else "fail"):
            raise ReceiptError(f"{rel}: inconsistent run_snapshot_budget verdict")

    _check_stream_actions(rel, run, report, enabled("stream", 0))
    cycle = ("suspend", "resume", "canary_verify") if canary else ("suspend", "resume")
    cycles = verdict("run_checkpoint_cycles", enabled("checkpoint_cycle"), cycle)
    verdict("run_storage_pressure", enabled("storage_pressure"), ("storage_pressure",))
    restore = ("snapshot_create", "snapshot_restore")
    restores = verdict("run_snapshot_restores", enabled("snapshot_restore", 0), restore)
    # A canary verifies one transition. Stop/start may supply extra checks.
    verdict("run_canary_verifications", canary, ("canary_verify",), cycles + restores if canary else 0)
    # runPublicationCheck also fails on a single unverified attempt, even
    # when actionStats counted it as a success. Zero weight may be omitted.
    attempts = sum(row["count"] for row in report["actions"] if row["action"] == "publication_restore")
    verdict("run_publication_restores", enabled("publication_restore", 0), ("publication_restore",),
            all_attempts=attempts)


def _check_processes(rel, run, report):
    # A successful recorded_run includes steady scrapes for every target.
    # processEvidence checks the gauges on every successful scrape.
    targets = run.get("targets")
    if (not isinstance(targets, list) or not targets
            or not all(isinstance(t, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", t) for t in targets)
            or len(set(targets)) != len(targets)):
        raise ReceiptError(f"{rel}: invalid process targets")
    targets = set(targets)
    checks = report["checks"]

    def by_target(rows, key, name):
        result = {}
        for row in rows:
            if row.get(key) != name:
                continue
            target = row.get("target")
            if not isinstance(target, str) or target not in targets or target in result:
                raise ReceiptError(f"{rel}: unknown or repeated {name} target")
            result[target] = row
        return result

    processes = by_target(checks, "name", "process_evidence")
    if processes.keys() != targets or any(c["status"] == "skipped" for c in processes.values()):
        raise ReceiptError(f"{rel}: incomplete process_evidence checks")
    gc = by_target(checks, "name", "gc_pause_p99")
    trends = report.get("trends")
    if trends is None:  # nil Go slice when all process observations failed
        trends = []
    if not isinstance(trends, list) or not all(isinstance(row, dict) for row in trends):
        raise ReceiptError(f"{rel}: invalid process trends")
    rss = by_target(trends, "metric", RSS_METRIC)
    tolerances = run.get("tolerances")
    tol = tolerances.get("gc_pause_p99_seconds") if isinstance(tolerances, dict) else None
    for target, process in processes.items():
        if process["status"] == "fail":
            if target in gc:
                raise ReceiptError(f"{rel}: gc_pause_p99 despite failed process_evidence")
            continue
        # evaluate skips the GC check without both leak endpoints. trends
        # still includes steady RSS and leaves an absent baseline at zero.
        missing = any(c["name"] == "leak_checks" and c.get("target") == target
                      and c["status"] == "fail" and c.get("detail") == "no successful baseline or final sample"
                      for c in checks)
        trend = rss.get(target, {})
        baseline, maximum, final = (trend.get(k) for k in ("baseline", "max", "final"))
        if (not all(type(v) in (int, float) and 0 <= v <= sys.float_info.max / RSS_ALERT_MARGIN
                    and int(v) == v for v in (baseline, maximum, final))
                or (not missing and baseline == 0) or not baseline <= maximum or not 0 < final <= maximum):
            raise ReceiptError(f"{rel}: inconsistent RSS trend for {target}")
        if missing:
            if target in gc:
                raise ReceiptError(f"{rel}: gc_pause_p99 without leak endpoints")
            continue
        check = gc.get(target, {})
        pause = check.get("final", 0)  # Check.Final is omitted at zero.
        if (type(tol) not in (int, float) or not -sys.float_info.max <= tol <= sys.float_info.max
                or type(pause) not in (int, float) or not 0 <= pause <= sys.float_info.max
                or check.get("status") != ("pass" if pause <= tol else "fail")):
            raise ReceiptError(f"{rel}: inconsistent gc_pause_p99 for {target}")


def _steady_window(rel, run):
    start, steady, drain, end = (_timestamp_ns(run.get(k), rel, k) for k in ("started", "steady_start", "drain_start", "finished"))
    if run.get("interrupted") or not start <= steady < drain <= end:
        raise ReceiptError(f"{rel}: inconsistent steady duration")
    return steady, drain


def _check_recording(rel, run, report):
    # Older ladder summaries can have a recorded_run check without a manifest. For
    # version 1, use the harness verdict on duration and target coverage.
    # A failed check ends the ladder normally so earlier steps still count.
    if "record_version" not in run and "records" not in run:
        return
    if type(run.get("record_version")) is not int or run["record_version"] != 1:
        raise ReceiptError(f"{rel}: unsupported recording version")
    records = run.get("records")
    if not isinstance(records, dict) or set(records) != {"samples.jsonl", "events.jsonl", "streams.jsonl"}:
        raise ReceiptError(f"{rel}: incomplete recording manifest")
    for record in records.values():
        if (not isinstance(record, dict) or type(record.get("rows")) is not int or record["rows"] < 0
                or not isinstance(record.get("sha256"), str) or not re.fullmatch("[0-9a-f]{64}", record["sha256"])):
            raise ReceiptError(f"{rel}: invalid recording manifest entry")
    if any(run.get(key) != report.get(key) for key in ("started", "finished")):
        raise ReceiptError(f"{rel}: report timestamps differ from run")
    checks = report.get("checks")
    if not isinstance(checks, list) or not all(isinstance(c, dict) for c in checks):
        raise ReceiptError(f"{rel}: missing report checks")
    if any(not isinstance(c.get("name"), str) or not c["name"]
           or c.get("status") not in ("pass", "fail", "skipped") for c in checks):
        raise ReceiptError(f"{rel}: invalid report check")
    # Match passOf in the Go harness before deciding which shared-target
    # failures are informational for an earlier tenant.
    if report.get("pass") is not all(c["status"] != "fail" for c in checks):
        raise ReceiptError(f"{rel}: report pass flag disagrees with checks")
    verdicts = [c for c in checks if c.get("name") == "recorded_run"]
    if (len(verdicts) != 1 or verdicts[0].get("target") != run["run_id"]
            or verdicts[0].get("status") not in ("pass", "fail")):
        raise ReceiptError(f"{rel}: missing or inconsistent recorded_run check")
    if verdicts[0]["status"] == "fail":
        return
    _check_totals(rel, records, report)
    _check_workloads(rel, run, report)
    _check_processes(rel, run, report)
    capacity = report.get("capacity")
    peak = capacity.get("peak_running_machines") if isinstance(capacity, dict) else None
    if type(peak) not in (int, float) or not 0 <= peak < 2**63 or int(peak) != peak:
        raise ReceiptError(f"{rel}: invalid peak_running_machines")
    steady, drain = _steady_window(rel, run)
    elapsed = report.get("steady_seconds")
    # Go renders duration.Seconds() as a float, but the configured minimum
    # and phase boundaries are integer nanoseconds.
    if (drain - steady < _duration_ns(run.get("duration"), rel)
            or type(elapsed) not in (int, float) or not 0 < elapsed <= sys.float_info.max
            or not math.isclose(elapsed, (drain - steady) / 10**9, abs_tol=0, rel_tol=1e-15)):
        raise ReceiptError(f"{rel}: inconsistent steady duration")


def load_ladder(root):
    root = Path(root)
    if not root.is_dir():
        raise ReceiptError(f"{root}: not a directory")
    steps = []
    seen_runs = {}
    for sdir in sorted(root.iterdir()):
        sm = STEP_RE.match(sdir.name)
        if not sm or not sdir.is_dir():
            continue
        tenants = []
        for tdir in sorted(sdir.iterdir()):
            tm = TENANT_RE.match(tdir.name)
            if not tm or not tdir.is_dir():
                continue
            rel = f"{sdir.name}/{tdir.name}/out"
            out = tdir / "out"
            run = _load(out / "run.json")
            report = _load(out / "report.json")
            run_id = run.get("run_id")
            if not isinstance(run_id, str) or not run_id:
                raise ReceiptError(f"{rel}/run.json: no run_id")
            if report.get("run_id") != run_id:
                raise ReceiptError(f"{rel}: report.json run_id {report.get('run_id')!r} != run.json {run_id!r}")
            if run_id in seen_runs:
                raise ReceiptError(f"{rel}: run_id {run_id!r} also in {seen_runs[run_id]}")
            _check_recording(rel, run, report)
            seen_runs[run_id] = rel
            tenants.append(Tenant(int(sm.group(1)), int(tm.group(1)), rel, run, report))
        if not tenants:
            raise ReceiptError(f"{sdir.name}: no tenant receipts")
        tenants.sort(key=lambda t: t.number)
        if len({t.number for t in tenants}) != len(tenants):
            raise ReceiptError(f"{sdir.name}: duplicate tenant numbers")
        steps.append(Step(int(sm.group(1)), tenants))
    if not steps:
        raise ReceiptError(f"{root}: no L<s> step directories")
    steps.sort(key=lambda s: s.number)
    numbers = [s.number for s in steps]
    if len(set(numbers)) != len(numbers):
        raise ReceiptError(f"{root}: duplicate step numbers {numbers}")
    return steps


def capacity_step(steps):
    """The last step before the first failing one, or None (runbook, stop conditions)."""
    point = None
    for s in steps:
        if not s.ok():
            break
        s.shared_steady_ns()
        point = s
    return point


def _fmt(v):
    return f"{v:.3f}"


def _ceil3(v):
    return math.ceil(round(v * 1000, 6)) / 1000


def _max_by(tenants, get):
    """(value, tenant) with the largest value; tenants without one are skipped."""
    best = None
    for t in tenants:
        v = get(t)
        if v is None:
            continue
        if best is None or v > best[0]:
            best = (float(v), t)
    return best


def _action_p99(name):
    def get(t):
        a = t.action(name)
        if a is None:
            return None
        count, failures = a.get("count", 0), a.get("failures", 0)
        if type(count) is not int or type(failures) is not int or not 0 <= failures <= count:
            raise ReceiptError(f"{t.source}: invalid {name} counts")
        if count == failures:
            return None
        v = a.get("p99_seconds")
        if type(v) not in (int, float) or not math.isfinite(v) or v < 0:
            raise ReceiptError(f"{t.source}: invalid {name} p99")
        return v

    return get


def _check_http_ranks(source, row, count):
    # soak.latencies selects the first cumulative bucket that covers q * count.
    # A shared rank must select the same bucket, even when it represents +Inf.
    previous_rank, previous = 0, 0
    for key, q in (("p50_seconds", 0.5), ("p90_seconds", 0.9), ("p99_seconds", 0.99)):
        rank = math.ceil(q * count)
        value = row.get(key)
        if (type(value) not in (int, float) or value not in HTTP_BUCKETS or value < previous
                or (rank == previous_rank and value != previous)):
            raise ReceiptError(f"{source}: inconsistent HTTP {key} for {count} observations")
        previous_rank, previous = rank, value


def _route_classes(tenants, cp_target):
    out = {}
    for t in tenants:
        seen = set()
        latencies = t.report.get("latencies")
        if latencies is None:
            continue
        if not isinstance(latencies, list) or not all(isinstance(row, dict) for row in latencies):
            raise ReceiptError(f"{t.source}: invalid latency summary")
        for lat in latencies:
            if lat.get("family") != HTTP_FAMILY or lat.get("target") != cp_target:
                continue
            labels = lat.get("labels")
            if not labels and "record_version" not in t.run:
                continue
            if not isinstance(labels, dict) or set(labels) != {"route_class"}:
                raise ReceiptError(f"{t.source}: invalid HTTP route labels")
            rc = labels["route_class"]
            count = lat.get("count")
            if "count" in lat or t.run.get("record_version") == 1:
                if type(count) is not int or not 0 < count < 2**53:
                    raise ReceiptError(f"{t.source}: invalid HTTP observation count")
            if not isinstance(rc, str) or rc not in HTTP_ROUTES or rc in seen:
                raise ReceiptError(f"{t.source}: unknown or repeated HTTP route class")
            seen.add(rc)
            if t.run.get("record_version") == 1:
                _check_http_ranks(t.source, lat, count)
            v = lat.get("p99_seconds")
            if v is None and not lat.get("count"):
                continue
            if type(v) not in (int, float) or not 0 < v <= HTTP_LAST_BUCKET:
                raise ReceiptError(f"{t.source}: invalid HTTP p99")
            if rc not in out or v > out[rc][0]:
                out[rc] = (v, t, count)
    return out


def _rss(tenants):
    out = {}
    for t in tenants:
        for tr in t.report.get("trends") or []:
            if tr.get("metric") != RSS_METRIC:
                continue
            target, v = tr.get("target"), tr.get("max")
            if v is None:
                continue
            v = float(v)
            if target not in out or v > out[target][0]:
                out[target] = (v, t)
    return out


def _gc(tenants):
    out = {}
    for t in tenants:
        tol = (t.run.get("tolerances") or {}).get("gc_pause_p99_seconds")
        for c in t.report.get("checks") or []:
            if c.get("name") != "gc_pause_p99":
                continue
            target, v = c.get("target"), c.get("final", 0 if "record_version" in t.run else None)
            if v is None:
                continue
            v = float(v)
            if target not in out or v > out[target][0]:
                out[target] = (v, t, tol)
    return out


def build(steps, cp_target="control-plane"):
    """Return (markdown, have_point)."""
    point = capacity_step(steps)
    lines = ["# D-06 capacity and SLO proposal (generated)", ""]
    lines.append(
        "Generated by `scripts/lab/capacity_proposal.py` from LW7 receipts. "
        "Nothing here is a supported limit until the owner answers each row (D-06)."
    )
    lines += ["", "## Ladder", ""]
    lines.append("| Step | Tenants | Failed checks | Informational failures | `api_no_capacity` | Peak running machines | Start skew s |")
    lines.append("| --- | --- | --- | --- | --- | --- | --- |")
    notes = []
    for s in steps:
        peak = _max_by(s.tenants, lambda t: (t.report.get("capacity") or {}).get("peak_running_machines"))
        skew = s.start_skew()
        auth, info = s.failures()
        lines.append(
            f"| {s.name} | {len(s.tenants)} | {len(auth)} | {len(info)} | {s.refusals()} | "
            f"{_fmt(peak[0]) if peak else '—'} | {_fmt(skew)} |"
        )
        for kind, items in (("failed", auth), ("informational (shared-target check of a harness that did not finish last)", info)):
            if items:
                names = ", ".join(f"t{t.number} `{n}`" for t, n in items)
                notes.append(f"{s.name} {kind}: {names}.")
        if skew > START_SKEW_SECONDS:
            notes.append(f"{s.name}: tenants started {_fmt(skew)} s apart (runbook: within {START_SKEW_SECONDS:g} s).")
    lines.append("")
    if point is None:
        lines.append(f"**No capacity point:** {steps[0].name} did not pass, so no row below has a measured value.")
    else:
        lines.append(
            f"**Capacity point: {point.name}** (the last step before the first step that failed "
            "or met a capacity refusal; docs/runbooks/lab-load-test.md, stop conditions)."
        )
    lines += ["", "## Proposal", ""]
    lines.append("| Item | Measured (step, value) | Proposed | Margin rule | Owner answer |")
    lines.append("| --- | --- | --- | --- | --- |")

    def row(item, measured, proposed, rule):
        lines.append(f"| {item} | {measured} | {proposed} | {rule} | |")

    none = "no capacity point"
    if point is None:
        for item in (
            "Machines per node, fixture shape",
            "Concurrent tenants per node",
            "Lifecycle latency SLO (create to running, p99)",
            "Suspend latency (p99)",
            "Resume latency (p99)",
            "CP API p99 per route class",
            "CP and node RSS at the proposed load",
            "`gc_pause_p99`",
            "Soak concurrency for LW11",
        ):
            row(item, none, "—", "—")
    else:
        ts = point.tenants
        peak = _max_by(ts, lambda t: (t.report.get("capacity") or {}).get("peak_running_machines"))
        machines = None
        if peak is None:
            row("Machines per node, fixture shape", f"{point.name}: no `peak_running_machines`", "—", "75 % of the measured capacity point")
        else:
            machines = math.floor(peak[0] * MACHINES_MARGIN)
            row(
                "Machines per node, fixture shape",
                f"{point.name}, {_fmt(peak[0])} peak running (`{peak[1].source}`)",
                str(machines),
                "75 % of the measured capacity point, rounded down",
            )
        tenants = len(ts)
        measured = f"{point.name}, {tenants} harness processes"
        shared = point.shared_steady_ns()
        if shared is not None:
            seconds, nanos = divmod(shared, 10**9)
            duration = f"{seconds}.{nanos:09d}".rstrip("0").rstrip(".")
            measured += f", {duration} s shared steady time"
        row("Concurrent tenants per node", measured, str(tenants), "—")
        for item, action, rule in (
            ("Lifecycle latency SLO (create to running, p99)", "create", "× 2, rounded up to the second"),
            ("Suspend latency (p99)", "suspend", "× 2"),
            ("Resume latency (p99)", "resume", "× 2"),
        ):
            m = _max_by(ts, _action_p99(action))
            if m is None:
                row(item, f"{point.name}: no successful `{action}` event", "—", rule)
                continue
            proposed = math.ceil(m[0] * LATENCY_MARGIN) if action == "create" else _ceil3(m[0] * LATENCY_MARGIN)
            unit = f"{proposed} s" if action == "create" else f"{_fmt(proposed)} s"
            observations = ""
            if "record_version" in m[1].run:
                a = m[1].action(action)
                observations = f", {a['count'] - a['failures']} successful of {a['count']} attempts"
            row(item, f"{point.name}, client p99 {_fmt(m[0])} s, worst tenant{observations} (`{m[1].source}`)", unit, rule + "; nested-VM numbers are not reference hardware")
        routes = _route_classes(ts, cp_target)
        if not routes:
            row("CP API p99 per route class", f"{point.name}: no `{HTTP_FAMILY}` on target `{cp_target}`", "—", "× 2")
        for rc in sorted(routes):
            v, t, count = routes[rc]
            observations = f", {count} observations" if "record_version" in t.run else ""
            if v == HTTP_LAST_BUCKET:
                row(f"CP API p99, `{rc}`", f"{point.name}, last bucket or overflow{observations} (`{t.source}`)",
                    "—", "check private histogram deltas before proposing a bound")
                continue
            row(f"CP API p99, `{rc}`", f"{point.name}, {_fmt(v)} s{observations} (`{t.source}`)", f"{_fmt(_ceil3(v * LATENCY_MARGIN))} s", "× 2; bucket upper bounds are conservative")
        rss = _rss(ts)
        if not rss:
            row("CP and node RSS at the proposed load", f"{point.name}: no `{RSS_METRIC}` trend", "—", "alert at 1.5 × peak")
        for target in sorted(rss):
            v, t = rss[target]
            row(f"RSS, `{target}`", f"{point.name}, peak {v:.0f} B (`{t.source}`)", f"alert at {math.ceil(v * RSS_ALERT_MARGIN)} B", "1.5 × peak")
        gc = _gc(ts)
        if not gc:
            row("`gc_pause_p99`", f"{point.name}: no `gc_pause_p99` check", "—", "the soak tolerance if below it")
        for target in sorted(gc):
            v, t, tol = gc[target]
            measured = f"{point.name}, {_fmt(v)} s at the final sample (`{t.source}`)"
            if tol is None:
                row(f"`gc_pause_p99`, `{target}`", measured, "— (no tolerance in run.json)", "the soak tolerance if below it")
            elif v <= float(tol):
                row(f"`gc_pause_p99`, `{target}`", measured, f"{float(tol):g} s (soak tolerance)", "the soak tolerance if below it")
            else:
                row(f"`gc_pause_p99`, `{target}`", measured, f"— (above the {float(tol):g} s tolerance: owner decides)", "the soak tolerance if below it")
        rule = "the 72 h run must stay under capacity: `max_machines` sums to the machine proposal"
        if machines is None or machines < 1:
            row("Soak concurrency for LW11", "—", "— (no machine proposal)", rule)
        elif machines < tenants:
            row("Soak concurrency for LW11", "—", f"— ({machines} proposed machines for {tenants} tenants: owner decides)", rule)
        else:
            q, r = divmod(machines, tenants)
            split = f"`max_machines` {q} each" if r == 0 else f"`max_machines` {q + 1} for {r} and {q} for {tenants - r} (total {machines})"
            row("Soak concurrency for LW11", "—", f"{tenants} tenants, {split}, `workers` {SOAK_WORKERS} each", rule)
    lines += ["", HARDWARE_NOTE]
    lines.append(
        "A step passes when no report has a failed check that counts for it: shared-target checks "
        "count only for the harness that finished last. "
        "Latency rows take the worst tenant's p99, because per-tenant quantiles cannot be merged. "
        "`gc_pause_p99` is the final sample's value; the report keeps no worst sample."
    )
    if notes:
        lines += ["", "## Notes", ""] + [f"- {n}" for n in notes]
    return "\n".join(lines) + "\n", point is not None


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--run-root", required=True, help="LW7 run root holding L<s>/t<k>/out/")
    p.add_argument("--control-plane-target", default="control-plane", help="metrics target name of the CP (default control-plane)")
    p.add_argument("--output", help="write the Markdown here instead of stdout")
    a = p.parse_args(argv)
    try:
        steps = load_ladder(a.run_root)
        text, have = build(steps, a.control_plane_target)
    except ReceiptError as e:
        print(f"capacity_proposal: {e}", file=sys.stderr)
        return 2
    if a.output:
        Path(a.output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0 if have else 1


if __name__ == "__main__":
    sys.exit(main())
