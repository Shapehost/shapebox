import contextlib
import copy
import io
import json
import tempfile
import unittest
from pathlib import Path

import capacity_proposal as cp

HERE = Path(__file__).resolve().parent
FIXTURE = HERE / "testdata" / "capacity_proposal" / "ladder"
GOLDEN = HERE / "testdata" / "capacity_proposal" / "ladder.expected.md"


def report(run_id, *, passed=True, peak=4, create=30.0, suspend=6.0, resume=8.0, errors=None,
           routes=None, rss=None, gc=None, extra_actions=()):
    actions = [
        {"action": "create", "count": 10, "failures": 0, "p99_seconds": create},
        {"action": "suspend", "count": 5, "failures": 0, "p99_seconds": suspend},
        {"action": "resume", "count": 5, "failures": 0, "p99_seconds": resume},
    ]
    if errors:
        actions[0]["errors"] = errors
    actions += list(extra_actions)
    routes = {"project": 0.2} if routes is None else routes
    rss = {"control-plane": 1000.0} if rss is None else rss
    gc = {"control-plane": 0.01} if gc is None else gc
    return {
        "pass": passed,
        "run_id": run_id,
        "actions": actions,
        "latencies": [
            {"target": "control-plane", "family": cp.HTTP_FAMILY, "labels": {"route_class": rc}, "p99_seconds": v}
            for rc, v in routes.items()
        ],
        "capacity": {"peak_running_machines": peak},
        "trends": [{"target": t, "metric": cp.RSS_METRIC, "max": v} for t, v in rss.items()],
        "checks": [{"name": "action_failure_ratio", "status": "pass" if passed is True else "fail"}]
        + [{"name": "gc_pause_p99", "target": t, "final": v} for t, v in gc.items()],
    }


def run_json(run_id, started="2026-12-10T10:00:00Z", gc_tol=0.1, finished="2026-12-10T10:30:00Z"):
    r = {"run_id": run_id, "started": started, "finished": finished}
    if gc_tol is not None:
        r["tolerances"] = {"gc_pause_p99_seconds": gc_tol}
    return r


class Ladder:
    """Writes receipts into a temporary run root."""

    def __init__(self, tc):
        self._tmp = tempfile.TemporaryDirectory()
        tc.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def put(self, step, tenant, rep=None, run=None, *, step_dir=None):
        rid = f"r-{step}-{tenant}"
        if isinstance(rep, dict):
            rid = rep.get("run_id", rid)
        rep = report(rid) if rep is None else rep
        run = run_json(rid) if run is None else run
        out = self.root / (step_dir or f"L{step}") / f"t{tenant}" / "out"
        out.mkdir(parents=True, exist_ok=True)
        for name, value in (("run.json", run), ("report.json", rep)):
            if value is not ...:
                (out / name).write_text(value if isinstance(value, str) else json.dumps(value))
        return out

    def build(self, **kw):
        return cp.build(cp.load_ladder(self.root), **kw)


def rows(text):
    return {line.split(" | ")[0].lstrip("| "): line for line in text.splitlines() if line.startswith("| ")}


class GoldenTests(unittest.TestCase):
    def test_fixture_ladder_matches_recorded_proposal(self):
        text, have = cp.build(cp.load_ladder(FIXTURE))
        self.assertTrue(have)
        self.assertEqual(text, GOLDEN.read_text())

    def test_main_writes_output_file_and_exits_zero(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "p.md"
            self.assertEqual(cp.main(["--run-root", str(FIXTURE), "--output", str(out)]), 0)
            self.assertEqual(out.read_text(), GOLDEN.read_text())

    def test_main_prints_to_stdout(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(cp.main(["--run-root", str(FIXTURE)]), 0)
        self.assertEqual(buf.getvalue(), GOLDEN.read_text())


class CapacityPointTests(unittest.TestCase):
    def test_failed_report_ends_ladder_at_previous_step(self):
        lad = Ladder(self)
        lad.put(0, 1, report("a", peak=1))
        lad.put(1, 1, report("b", peak=8))
        lad.put(2, 1, report("c", peak=20, passed=False))
        lad.put(3, 1, report("d", peak=40))
        text, have = lad.build()
        self.assertTrue(have)
        self.assertIn("**Capacity point: L1**", text)
        self.assertIn("| 6 |", rows(text)["Machines per node, fixture shape"])

    def test_capacity_refusal_ends_ladder_even_when_report_passes(self):
        lad = Ladder(self)
        lad.put(0, 1, report("a", peak=4))
        lad.put(1, 1, report("b", peak=8, errors={"api_no_capacity": 1}))
        text, _ = lad.build()
        self.assertIn("**Capacity point: L0**", text)
        self.assertIn("| L1 | 1 | 0 | 0 | 1 |", text)

    def test_refusals_counted_across_actions_and_tenants(self):
        lad = Ladder(self)
        lad.put(0, 1, report("a"))
        lad.put(1, 1, report("b", errors={"api_no_capacity": 2, "timeout": 5},
                             extra_actions=[{"action": "start", "count": 1, "failures": 1, "errors": {"api_no_capacity": 3}}]))
        lad.put(1, 2, report("c", errors={"api_no_capacity": 1}))
        text, _ = lad.build()
        self.assertIn("| L1 | 2 | 0 | 0 | 6 |", text)

    def test_other_error_categories_are_not_capacity_refusals(self):
        lad = Ladder(self)
        lad.put(0, 1, report("a", errors={"api_quota_exceeded": 4, "timeout": 1}))
        text, have = lad.build()
        self.assertTrue(have)
        self.assertIn("| L0 | 1 | 0 | 0 | 0 |", text)

    def test_one_failing_tenant_fails_the_step(self):
        lad = Ladder(self)
        lad.put(0, 1, report("a"))
        lad.put(1, 1, report("b"))
        lad.put(1, 2, report("c", passed=False))
        text, _ = lad.build()
        self.assertIn("| L1 | 2 | 1 | 0 | 0 |", text)
        self.assertIn("**Capacity point: L0**", text)

    def test_pass_must_be_literal_true(self):
        lad = Ladder(self)
        rep = report("a")
        rep["pass"] = "true"
        lad.put(0, 1, rep)
        text, have = lad.build()
        self.assertFalse(have)

    def test_no_passing_step_gives_exit_one_and_no_values(self):
        lad = Ladder(self)
        lad.put(0, 1, report("a", passed=False))
        lad.put(1, 1, report("b"))
        text, have = lad.build()
        self.assertFalse(have)
        self.assertIn("**No capacity point:** L0 did not pass", text)
        r = rows(text)
        for item in ("Machines per node, fixture shape", "Concurrent tenants per node",
                     "Lifecycle latency SLO (create to running, p99)", "Suspend latency (p99)",
                     "Resume latency (p99)", "CP API p99 per route class",
                     "CP and node RSS at the proposed load", "`gc_pause_p99`", "Soak concurrency for LW11"):
            self.assertEqual(r[item], f"| {item} | no capacity point | — | — | |")
        self.assertNotIn("Capacity point:", text.replace("No capacity point", ""))
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            self.assertEqual(cp.main(["--run-root", str(lad.root)]), 1)

    def test_steps_order_numerically(self):
        lad = Ladder(self)
        lad.put(2, 1, report("a", peak=4))
        lad.put(10, 1, report("b", peak=40, passed=False))
        text, _ = lad.build()
        self.assertLess(text.index("| L2 |"), text.index("| L10 |"))
        self.assertIn("**Capacity point: L2**", text)

    def test_tenants_counted_and_numeric_names(self):
        lad = Ladder(self)
        for k in (1, 2, 10):
            lad.put(0, k, report(f"x{k}"))
        text, _ = lad.build()
        self.assertIn("| L0, 3 harness processes | 3 |", rows(text)["Concurrent tenants per node"])


class RowTests(unittest.TestCase):
    def one(self, rep=None, run=None, **kw):
        lad = Ladder(self)
        lad.put(0, 1, rep, run)
        text, have = lad.build(**kw)
        return text, rows(text)

    def test_machines_margin_rounds_down(self):
        _, r = self.one(report("a", peak=7))
        self.assertIn("| L0, 7.000 peak running (`L0/t1/out/report.json`) | 5 |", r["Machines per node, fixture shape"])

    def test_machines_take_highest_tenant_peak(self):
        lad = Ladder(self)
        lad.put(0, 1, report("a", peak=4))
        lad.put(0, 2, report("b", peak=12))
        lad.put(0, 3, report("c", peak=8))
        r = rows(lad.build()[0])
        self.assertIn("12.000 peak running (`L0/t2/out/report.json`) | 9 |", r["Machines per node, fixture shape"])
        self.assertIn("| L0 | 3 | 0 | 0 | 0 | 12.000 |", lad.build()[0])

    def test_missing_peak(self):
        rep = report("a")
        rep["capacity"] = {}
        text, r = self.one(rep)
        self.assertEqual(r["Machines per node, fixture shape"],
                         "| Machines per node, fixture shape | L0: no `peak_running_machines` | — | 75 % of the measured capacity point | |")
        self.assertIn("| — (no machine proposal) |", r["Soak concurrency for LW11"])
        self.assertIn("| L0 | 1 | 0 | 0 | 0 | — |", text)

    def test_soak_concurrency_splits_machines_over_tenants(self):
        lad = Ladder(self)
        lad.put(0, 1, report("a", peak=10))
        lad.put(0, 2, report("b", peak=10))
        lad.put(0, 3, report("c", peak=10))
        r = rows(lad.build()[0])
        self.assertEqual(r["Soak concurrency for LW11"],
                         "| Soak concurrency for LW11 | — | 3 tenants, `max_machines` 3 for 1 and 2 for 2 (total 7), `workers` 2 each | the 72 h run must stay under capacity: `max_machines` sums to the machine proposal | |")

    def test_soak_concurrency_needs_at_least_one_machine(self):
        _, r = self.one(report("a", peak=1))
        self.assertIn("| 0 |", r["Machines per node, fixture shape"])
        self.assertIn("— (no machine proposal)", r["Soak concurrency for LW11"])

    def test_soak_concurrency_with_exactly_one_machine(self):
        _, r = self.one(report("a", peak=2))
        self.assertIn("1 tenants, `max_machines` 1 each", r["Soak concurrency for LW11"])

    def test_create_slo_rounds_up_to_whole_second(self):
        _, r = self.one(report("a", create=30.2))
        self.assertIn("client p99 30.200 s, worst tenant (`L0/t1/out/report.json`) | 61 s |",
                      r["Lifecycle latency SLO (create to running, p99)"])
        _, r = self.one(report("a", create=30.0))
        self.assertIn("| 60 s |", r["Lifecycle latency SLO (create to running, p99)"])

    def test_suspend_resume_keep_millisecond_precision_rounding_up(self):
        _, r = self.one(report("a", suspend=0.1, resume=1.2345))
        self.assertIn("client p99 0.100 s, worst tenant (`L0/t1/out/report.json`) | 0.200 s | × 2; nested-VM",
                      r["Suspend latency (p99)"])
        self.assertIn("| 2.469 s |", r["Resume latency (p99)"])

    def test_latency_takes_worst_tenant(self):
        lad = Ladder(self)
        lad.put(0, 1, report("a", create=10.0, resume=5.0))
        lad.put(0, 2, report("b", create=40.0, resume=3.0))
        r = rows(lad.build()[0])
        self.assertIn("client p99 40.000 s, worst tenant (`L0/t2/out/report.json`) | 80 s |",
                      r["Lifecycle latency SLO (create to running, p99)"])
        self.assertIn("client p99 5.000 s, worst tenant (`L0/t1/out/report.json`) | 10.000 s |", r["Resume latency (p99)"])

    def test_action_without_successes_is_not_measured(self):
        rep = report("a")
        rep["actions"][1].update({"count": 3, "failures": 3})
        rep["actions"] = [a for a in rep["actions"] if a["action"] != "resume"]
        _, r = self.one(rep)
        self.assertEqual(r["Suspend latency (p99)"],
                         "| Suspend latency (p99) | L0: no successful `suspend` event | — | × 2 | |")
        self.assertIn("L0: no successful `resume` event", r["Resume latency (p99)"])

    def test_action_with_one_success_is_measured(self):
        rep = report("a", suspend=2.0)
        rep["actions"][1].update({"count": 3, "failures": 2})
        _, r = self.one(rep)
        self.assertIn("| 4.000 s |", r["Suspend latency (p99)"])

    def test_route_classes_from_cp_http_family_only(self):
        rep = report("a", routes={"project": 0.3, "auth": 0.05})
        rep["latencies"] += [
            {"target": "node-1", "family": cp.HTTP_FAMILY, "labels": {"route_class": "project"}, "p99_seconds": 9.0},
            {"target": "control-plane", "family": "agents_cloud_operation_step_duration_seconds", "labels": {"route_class": "project"}, "p99_seconds": 8.0},
            {"target": "control-plane", "family": cp.HTTP_FAMILY, "labels": {}, "p99_seconds": 7.0},
        ]
        text, r = self.one(rep)
        self.assertIn("| L0, 0.300 s (`L0/t1/out/report.json`) | 0.600 s | × 2; bucket", r["CP API p99, `project`"])
        self.assertIn("| 0.100 s |", r["CP API p99, `auth`"])
        self.assertLess(text.index("`auth`"), text.index("`project`"))
        self.assertNotIn("CP API p99 per route class", r)

    def test_route_class_takes_highest_tenant(self):
        lad = Ladder(self)
        lad.put(0, 1, report("a", routes={"project": 0.5}))
        lad.put(0, 2, report("b", routes={"project": 0.25}))
        lad.put(0, 3, report("c", routes={"project": 1.0}))
        r = rows(lad.build()[0])
        self.assertIn("1.000 s (`L0/t3/out/report.json`) | 2.000 s", r["CP API p99, `project`"])

    def test_control_plane_target_option(self):
        rep = report("a", routes={})
        rep["latencies"] = [{"target": "cp", "family": cp.HTTP_FAMILY, "labels": {"route_class": "admin"}, "p99_seconds": 1.0}]
        _, r = self.one(rep)
        self.assertEqual(r["CP API p99 per route class"],
                         "| CP API p99 per route class | L0: no `agents_cloud_http_request_duration_seconds` on target `control-plane` | — | × 2 | |")
        _, r = self.one(rep, cp_target="cp")
        self.assertIn("| 2.000 s |", r["CP API p99, `admin`"])

    def test_cli_control_plane_target(self):
        lad = Ladder(self)
        rep = report("a")
        rep["latencies"][0]["target"] = "cp"
        lad.put(0, 1, rep)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            cp.main(["--run-root", str(lad.root), "--control-plane-target", "cp"])
        self.assertIn("CP API p99, `project`", buf.getvalue())

    def test_rss_per_target_highest_tenant(self):
        lad = Ladder(self)
        lad.put(0, 1, report("a", rss={"control-plane": 100.0, "node-1": 51.0}))
        lad.put(0, 2, report("b", rss={"control-plane": 300.0, "node-1": 50.0}))
        rep = report("c", rss={"control-plane": 200.0})
        rep["trends"].append({"target": "control-plane", "metric": "agents_cloud_go_goroutines", "max": 9999.0})
        lad.put(0, 3, rep)
        r = rows(lad.build()[0])
        self.assertEqual(r["RSS, `control-plane`"],
                         "| RSS, `control-plane` | L0, peak 300 B (`L0/t2/out/report.json`) | alert at 450 B | 1.5 × peak | |")
        self.assertIn("peak 51 B (`L0/t1/out/report.json`) | alert at 77 B |", r["RSS, `node-1`"])

    def test_no_rss(self):
        _, r = self.one(report("a", rss={}))
        self.assertEqual(r["CP and node RSS at the proposed load"],
                         "| CP and node RSS at the proposed load | L0: no `agents_cloud_process_resident_memory_bytes` trend | — | alert at 1.5 × peak | |")

    def test_gc_at_or_below_tolerance_proposes_tolerance(self):
        _, r = self.one(report("a", gc={"control-plane": 0.1}))
        self.assertEqual(r["`gc_pause_p99`, `control-plane`"],
                         "| `gc_pause_p99`, `control-plane` | L0, 0.100 s at the final sample (`L0/t1/out/report.json`) | 0.1 s (soak tolerance) | the soak tolerance if below it | |")

    def test_gc_above_tolerance_leaves_it_to_owner(self):
        _, r = self.one(report("a", gc={"node-1": 0.25}))
        self.assertIn("| — (above the 0.1 s tolerance: owner decides) |", r["`gc_pause_p99`, `node-1`"])

    def test_gc_without_tolerance(self):
        rid = "a"
        _, r = self.one(report(rid), run_json(rid, gc_tol=None))
        self.assertIn("| — (no tolerance in run.json) |", r["`gc_pause_p99`, `control-plane`"])

    def test_gc_takes_worst_tenant_and_ignores_other_checks(self):
        lad = Ladder(self)
        lad.put(0, 1, report("a", gc={"control-plane": 0.02}))
        rep = report("b", gc={"control-plane": 0.05})
        rep["checks"].append({"name": "goroutines", "target": "control-plane", "final": 0.9})
        lad.put(0, 2, rep)
        lad.put(0, 3, report("c", gc={"control-plane": 0.03}))
        r = rows(lad.build()[0])
        self.assertIn("0.050 s at the final sample (`L0/t2/out/report.json`)", r["`gc_pause_p99`, `control-plane`"])

    def test_no_gc(self):
        _, r = self.one(report("a", gc={}))
        self.assertEqual(r["`gc_pause_p99`"], "| `gc_pause_p99` | L0: no `gc_pause_p99` check | — | the soak tolerance if below it | |")

    def test_entries_without_a_value_are_skipped(self):
        rep = report("a", routes={"project": 0.2}, rss={"node-1": 10.0}, gc={"node-1": 0.01})
        rep["latencies"].append({"target": "control-plane", "family": cp.HTTP_FAMILY, "labels": {"route_class": "auth"}})
        rep["trends"].append({"target": "control-plane", "metric": cp.RSS_METRIC})
        rep["checks"].append({"name": "gc_pause_p99", "target": "control-plane"})
        _, r = self.one(rep)
        self.assertNotIn("CP API p99, `auth`", r)
        self.assertNotIn("RSS, `control-plane`", r)
        self.assertNotIn("`gc_pause_p99`, `control-plane`", r)
        self.assertIn("RSS, `node-1`", r)

    def test_action_counts_default_to_zero(self):
        rep = report("a", suspend=2.0)
        del rep["actions"][1]["failures"]
        rep["actions"][1]["count"] = 1
        del rep["actions"][2]["count"]
        _, r = self.one(rep)
        self.assertIn("| 4.000 s |", r["Suspend latency (p99)"])
        self.assertIn("L0: no successful `resume` event", r["Resume latency (p99)"])

    def test_millisecond_rounding_is_upward(self):
        _, r = self.one(report("a", resume=1.23456))
        self.assertIn("| 2.470 s |", r["Resume latency (p99)"])

    def test_hardware_statement_always_present(self):
        text, _ = self.one()
        self.assertIn(cp.HARDWARE_NOTE, text)
        self.assertTrue(text.endswith("no worst sample.\n"))


class SkewTests(unittest.TestCase):
    def skew_text(self, second_start):
        lad = Ladder(self)
        lad.put(0, 1, run=run_json("r-0-1", "2026-12-10T10:00:00Z"))
        lad.put(0, 2, run=run_json("r-0-2", second_start))
        return lad.build()[0]

    def test_five_seconds_is_allowed(self):
        text = self.skew_text("2026-12-10T10:00:05Z")
        self.assertIn("| 5.000 |", text)
        self.assertNotIn("## Notes", text)

    def test_more_than_five_seconds_is_noted(self):
        text = self.skew_text("2026-12-10T10:00:05.5Z")
        self.assertIn("## Notes\n\n- L0: tenants started 5.500 s apart (runbook: within 5 s).", text)

    def test_go_nanosecond_and_offset_times(self):
        text = self.skew_text("2026-12-10T11:00:01.250000999+01:00")
        self.assertIn("| 1.250 |", text)

    def test_bad_or_missing_start_time(self):
        for bad in ("yesterday", "", None, 1765360800):
            lad = Ladder(self)
            run = run_json("r-0-1")
            run["started"] = bad
            lad.put(0, 1, run=run)
            with self.assertRaises(cp.ReceiptError) as ctx:
                lad.build()
            self.assertIn(" start time", str(ctx.exception))


class ReceiptErrorTests(unittest.TestCase):
    def expect(self, lad, fragment):
        with self.assertRaises(cp.ReceiptError) as ctx:
            cp.load_ladder(lad.root if isinstance(lad, Ladder) else lad)
        self.assertIn(fragment, str(ctx.exception))
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cp.main(["--run-root", str(lad.root if isinstance(lad, Ladder) else lad)]), 2)
        self.assertTrue(err.getvalue().startswith("capacity_proposal: "), err.getvalue())
        self.assertIn(fragment, err.getvalue())

    def test_not_a_directory(self):
        self.expect(Path("/nonexistent/lw7"), "not a directory")

    def test_no_steps(self):
        lad = Ladder(self)
        (lad.root / "notes").mkdir()
        (lad.root / "L1").write_text("a file, not a step")
        self.expect(lad, "no L<s> step directories")

    def test_step_without_tenants(self):
        lad = Ladder(self)
        lad.put(0, 1)
        (lad.root / "L1" / "x1").mkdir(parents=True)
        (lad.root / "L1" / "t2").write_text("a file")
        self.expect(lad, "L1: no tenant receipts")

    def test_missing_report(self):
        lad = Ladder(self)
        lad.put(0, 1, rep=...)
        self.expect(lad, "missing ")

    def test_missing_run(self):
        lad = Ladder(self)
        lad.put(0, 1, run=...)
        self.expect(lad, "run.json")

    def test_malformed_json(self):
        lad = Ladder(self)
        lad.put(0, 1, rep="{not json")
        self.expect(lad, "unreadable ")

    def test_not_an_object(self):
        lad = Ladder(self)
        lad.put(0, 1, rep="[1, 2]")
        self.expect(lad, "not a JSON object")

    def test_run_without_id(self):
        lad = Ladder(self)
        lad.put(0, 1, run={"started": "2026-12-10T10:00:00Z"})
        self.expect(lad, "L0/t1/out/run.json: no run_id")

    def test_run_id_mismatch(self):
        lad = Ladder(self)
        lad.put(0, 1, rep=report("other"), run=run_json("mine"))
        self.expect(lad, "L0/t1/out: report.json run_id 'other' != run.json 'mine'")

    def test_duplicate_run_ids(self):
        lad = Ladder(self)
        lad.put(0, 1, report("same"), run_json("same"))
        lad.put(1, 1, report("same"), run_json("same"))
        self.expect(lad, "L1/t1/out: run_id 'same' also in L0/t1/out")

    def test_duplicate_step_numbers(self):
        lad = Ladder(self)
        lad.put(1, 1)
        lad.put(1, 2, report("z"), run_json("z"), step_dir="L01")
        self.expect(lad, "duplicate step numbers [1, 1]")

    def test_load_returns_receipts_in_order(self):
        steps = cp.load_ladder(FIXTURE)
        self.assertEqual([s.name for s in steps], ["L0", "L1", "L2", "L3"])
        self.assertEqual([[t.number for t in s.tenants] for s in steps], [[1], [1], [1, 2], [1, 2, 3, 4]])
        self.assertEqual(cp.capacity_step(steps).name, "L2")
        self.assertIsNone(cp.capacity_step([]))
        clone = copy.deepcopy(steps)
        clone[0].tenants[0].report["pass"] = False
        self.assertIsNone(cp.capacity_step(clone))


class SharedCheckTests(unittest.TestCase):
    """Shared-target checks count only for the harness that finished last."""

    def ladder(self, finishes, failing):
        lad = Ladder(self)
        for k, fin in finishes.items():
            rep = report(f"x{k}")
            for name in failing.get(k, ()):
                rep["checks"].append({"name": name, "status": "fail"})
                rep["pass"] = False
            lad.put(0, k, rep, run_json(f"x{k}", finished=fin))
        return lad.build()

    def test_shared_failure_of_earlier_harness_is_informational(self):
        text, have = self.ladder({1: "2026-12-10T10:30:00Z", 2: "2026-12-10T10:31:00Z"},
                                 {1: ["reserved_machines", "holds_checkpoint", "disk_free_runtime", "goroutines"]})
        self.assertTrue(have)
        self.assertIn("| L0 | 2 | 0 | 4 | 0 |", text)
        self.assertIn("- L0 informational (shared-target check of a harness that did not finish last): "
                      "t1 `reserved_machines`, t1 `holds_checkpoint`, t1 `disk_free_runtime`, t1 `goroutines`.", text)

    def test_shared_failure_of_last_harness_fails_the_step(self):
        text, have = self.ladder({1: "2026-12-10T10:30:00Z", 2: "2026-12-10T10:31:00Z"}, {2: ["reserved_vcpu"]})
        self.assertFalse(have)
        self.assertIn("| L0 | 2 | 1 | 0 | 0 |", text)
        self.assertIn("- L0 failed: t2 `reserved_vcpu`.", text)

    def test_tied_last_harnesses_are_both_authoritative(self):
        text, have = self.ladder({1: "2026-12-10T10:31:00Z", 2: "2026-12-10T10:31:00Z"}, {1: ["open_fds"]})
        self.assertFalse(have)

    def test_per_harness_checks_count_for_every_tenant(self):
        for name in ("action_failure_ratio", "drain_complete", "run_complete", "phases_recorded",
                     "scrape_failure_ratio", "control_plane_accounting", "helper_oom_kills", "host_oom_kills"):
            text, have = self.ladder({1: "2026-12-10T10:30:00Z", 2: "2026-12-10T10:31:00Z"}, {1: [name]})
            self.assertFalse(have, name)

    def test_every_shared_name_is_recognised(self):
        # Every leak check of internal/soak/report.go Evaluate on a shared target.
        for name in ("leak_checks", "reserved_machines", "reserved_vcpu", "reserved_memory_mib", "reserved_disk_mib",
                     "holds_checkpoint", "holds_resume_copy", "active_operations", "active_sessions", "open_streams",
                     "open_fds", "goroutines", "series_refused", "resident_growth_ratio", "gc_pause_p99",
                     "helper_processes", "disk_free_runtime", "disk_free_snapshot", "kernel_objects"):
            self.assertTrue(cp.shared_check(name), name)
        for name in ("action_failure_ratio", "drain_complete", "helper_oom_kills", "host_oom_kills", "x_reserved_",
                     "state_loss", "combined_window"):
            self.assertFalse(cp.shared_check(name), name)

    def test_failed_report_without_a_failed_check_fails(self):
        lad = Ladder(self)
        rep = report("a")
        rep["pass"] = False
        lad.put(0, 1, rep)
        text, have = lad.build()
        self.assertFalse(have)
        self.assertIn("- L0 failed: t1 `pass`.", text)

    def test_missing_finish_time(self):
        lad = Ladder(self)
        run = run_json("r-0-1")
        del run["finished"]
        lad.put(0, 1, run=run)
        with self.assertRaises(cp.ReceiptError) as ctx:
            lad.build()
        self.assertIn("missing finish time", str(ctx.exception))

    def test_go_zero_finish_time_is_missing(self):
        # RunInfo.Finished is a time.Time with omitempty, which encoding/json
        # never omits: a run that did not finish carries Go's zero time.
        for zero in ("0001-01-01T00:00:00Z", "0001-01-01T00:00:00.000000001+00:00"):
            lad = Ladder(self)
            lad.put(0, 1, run=run_json("r-0-1", finished=zero))
            with self.assertRaises(cp.ReceiptError) as ctx:
                lad.build()
            self.assertIn("missing finish time (Go zero time", str(ctx.exception))
        lad = Ladder(self)
        lad.put(0, 1, run=run_json("r-0-1", finished="0002-01-01T00:00:00Z"))
        self.assertTrue(lad.build()[1])


class SoakSplitTests(unittest.TestCase):
    def soak(self, tenants, peak):
        lad = Ladder(self)
        for k in range(1, tenants + 1):
            lad.put(0, k, report(f"s{k}", peak=peak))
        return rows(lad.build()[0])["Soak concurrency for LW11"]

    def test_even_split(self):
        self.assertIn("2 tenants, `max_machines` 3 each, `workers` 2 each", self.soak(2, 8))

    def test_remainder_never_exceeds_proposal(self):
        self.assertIn("4 tenants, `max_machines` 3 for 2 and 2 for 2 (total 10), `workers` 2 each", self.soak(4, 14))

    def test_fewer_machines_than_tenants(self):
        self.assertIn("— (2 proposed machines for 3 tenants: owner decides)", self.soak(3, 3))

    def test_machines_equal_tenants(self):
        self.assertIn("3 tenants, `max_machines` 1 each", self.soak(3, 4))


if __name__ == "__main__":
    unittest.main()
