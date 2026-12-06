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
from datetime import datetime
from pathlib import Path

STEP_RE = re.compile(r"^L(\d+)$")
TENANT_RE = re.compile(r"^t(\d+)$")
CAPACITY_REFUSAL = "api_no_capacity"
HTTP_FAMILY = "agents_cloud_http_request_duration_seconds"
RSS_METRIC = "agents_cloud_process_resident_memory_bytes"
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


def _load(path):
    try:
        with open(path, encoding="utf-8") as f:
            value = json.load(f)
    except FileNotFoundError:
        raise ReceiptError(f"missing {path}") from None
    except (OSError, ValueError) as e:
        raise ReceiptError(f"unreadable {path}: {e}") from None
    if not isinstance(value, dict):
        raise ReceiptError(f"{path}: not a JSON object")
    return value


def _ts(value, where, what="start"):
    """Parse an RFC 3339 time (Go's encoding) to seconds since the epoch."""
    if not isinstance(value, str) or not value:
        raise ReceiptError(f"{where}: missing {what} time")
    text = value.replace("Z", "+00:00")
    m = re.match(r"^(.*T\d\d:\d\d:\d\d)(\.\d+)?(.*)$", text)
    if m:
        frac = (m.group(2) or "")[:7]
        text = m.group(1) + frac + m.group(3)
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        raise ReceiptError(f"{where}: bad {what} time {value!r}") from None
    # encoding/json's omitempty never omits a time.Time, so an unset
    # RunInfo.Finished is written as Go's zero time, year 1.
    if parsed.year == 1:
        raise ReceiptError(f"{where}: missing {what} time (Go zero time {value!r})")
    return parsed.timestamp()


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
        for a in self.report.get("actions") or []:
            if a.get("action") == name:
                return a
        return None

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
        ends = {t.number: _ts(t.run.get("finished"), t.rel + "/run.json", "finish") for t in self.tenants}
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
        starts = [_ts(t.run.get("started"), t.rel + "/run.json") for t in self.tenants]
        return max(starts) - min(starts)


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
            if not run_id:
                raise ReceiptError(f"{rel}/run.json: no run_id")
            if report.get("run_id") != run_id:
                raise ReceiptError(f"{rel}: report.json run_id {report.get('run_id')!r} != run.json {run_id!r}")
            if run_id in seen_runs:
                raise ReceiptError(f"{rel}: run_id {run_id!r} also in {seen_runs[run_id]}")
            seen_runs[run_id] = rel
            tenants.append(Tenant(int(sm.group(1)), int(tm.group(1)), rel, run, report))
        if not tenants:
            raise ReceiptError(f"{sdir.name}: no tenant receipts")
        tenants.sort(key=lambda t: t.number)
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
        if a is None or int(a.get("count", 0)) - int(a.get("failures", 0)) <= 0:
            return None
        return a.get("p99_seconds")

    return get


def _route_classes(tenants, cp_target):
    out = {}
    for t in tenants:
        for lat in t.report.get("latencies") or []:
            if lat.get("family") != HTTP_FAMILY or lat.get("target") != cp_target:
                continue
            rc = (lat.get("labels") or {}).get("route_class")
            if not rc:
                continue
            v = lat.get("p99_seconds")
            if v is None:
                continue
            v = float(v)
            if rc not in out or v > out[rc][0]:
                out[rc] = (v, t)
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
            target, v = c.get("target"), c.get("final")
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
        row("Concurrent tenants per node", f"{point.name}, {tenants} harness processes", str(tenants), "—")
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
            row(item, f"{point.name}, client p99 {_fmt(m[0])} s, worst tenant (`{m[1].source}`)", unit, rule + "; nested-VM numbers are not reference hardware")
        routes = _route_classes(ts, cp_target)
        if not routes:
            row("CP API p99 per route class", f"{point.name}: no `{HTTP_FAMILY}` on target `{cp_target}`", "—", "× 2")
        for rc in sorted(routes):
            v, t = routes[rc]
            row(f"CP API p99, `{rc}`", f"{point.name}, {_fmt(v)} s (`{t.source}`)", f"{_fmt(_ceil3(v * LATENCY_MARGIN))} s", "× 2; bucket upper bounds are conservative")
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
