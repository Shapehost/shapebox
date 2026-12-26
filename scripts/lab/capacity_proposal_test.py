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


class RecordedRunTests(unittest.TestCase):
    def setUp(self):
        self.run = run_json("v1")
        records = {name: {"rows": 10, "sha256": "a" * 64}
                   for name in ("samples.jsonl", "events.jsonl", "streams.jsonl")}
        records["events.jsonl"]["rows"] = 30
        self.run.update(record_version=1, records=records, duration="20m0s", targets=["control-plane"],
                        mix=dict(create=3, checkpoint_cycle=0, storage_pressure=0, stream=1),
                        steady_start="2026-12-10T10:01:00.123456789Z",
                        drain_start="2026-12-10T10:21:00.123456900Z")
        self.rep = report("v1", routes={"project": 0.5})
        self.rep.update(started=self.run["started"], finished=self.run["finished"], steady_seconds=1200.000000111)
        self.rep.update(samples_by_phase={"baseline": 1, "steady": 8, "final": 1},
                        streams=[dict(kind="terminal", sessions=10, failures=0, streams=10, steps=20, integrity_failures=0)])
        self.rep["actions"].append(dict(action="stream_terminal", count=10, failures=0, p99_seconds=1))
        self.rep["trends"][0].update(baseline=500, final=800)
        self.rep["checks"].append(dict(name="process_evidence", target="control-plane", status="pass"))
        self.rep["checks"].append(dict(name="stream_integrity", status="pass"))
        self.rep["checks"].append(dict(name="stream_sessions", status="pass", final=10))
        for a in self.rep["actions"]:
            a.update(p50_seconds=1, p90_seconds=a["p99_seconds"], max_seconds=a["p99_seconds"])
        for check in self.rep["checks"]:
            check.setdefault("status", "pass")
        self.rep["checks"].append({"name": "recorded_run", "status": "pass", "target": "v1"})
        self.rep["latencies"][0].update(count=10, p50_seconds=0.1, p90_seconds=0.25)

    def build(self, run=None, rep=None):
        lad = Ladder(self)
        lad.put(0, 1, rep or self.rep, run or self.run)
        return lad.build()[1]

    def test_recorded_process_targets_and_rss(self):
        for targets in ([], None, ["node"], ["control-plane"] * 2, ["control-plane", "node"]):
            with self.subTest(targets=targets), self.assertRaises(cp.ReceiptError):
                self.build(run=dict(self.run, targets=targets))
        for name in ("process_evidence", "gc_pause_p99"):
            check = next(c for c in self.rep["checks"] if c["name"] == name)
            other = [c for c in self.rep["checks"] if c is not check]
            for extra in ([], [check, check], [dict(check, target="node")], [dict(check, status="skipped")]):
                with self.subTest(name=name, extra=extra), self.assertRaises(cp.ReceiptError):
                    self.build(rep=dict(self.rep, checks=other + extra))
        trend = self.rep["trends"][0]
        for trends in (None, {}, [None], [], [trend, trend], [dict(trend, target="node")],
                       [dict(trend, baseline=1001)], [dict(trend, final=1001)], [dict(trend, baseline=0)],
                       [dict(trend, final=0)], [dict(trend, max=2000.5)], [dict(trend, max="2000")],
                       [dict(trend, max=-1)], [dict(trend, final=True)]):
            with self.subTest(trends=trends), self.assertRaises(cp.ReceiptError):
                self.build(rep=dict(self.rep, trends=trends))

    def test_recorded_gc_uses_zero_and_checks_tolerance(self):
        gc = next(c for c in self.rep["checks"] if c["name"] == "gc_pause_p99")
        del gc["final"]
        lad = Ladder(self)
        lad.put(0, 1, self.rep, self.run)
        text, have = lad.build()
        self.assertTrue(have)
        self.assertIn("0.000 s at the final sample", rows(text)["`gc_pause_p99`, `control-plane`"])
        for tol in (None, {}, {"gc_pause_p99_seconds": False}, {"gc_pause_p99_seconds": "0.1"}):
            with self.subTest(tolerance=tol), self.assertRaises(cp.ReceiptError):
                self.build(run=dict(self.run, tolerances=tol))
        for pause in (None, True, "0.05", -1, 0.101):
            gc["final"] = pause
            with self.subTest(pause=pause), self.assertRaises(cp.ReceiptError):
                self.build()
        gc["final"] = 0.1
        self.assertTrue(self.build())
        gc["status"], self.rep["pass"] = "fail", False
        with self.assertRaises(cp.ReceiptError):
            self.build()
        gc["final"] = 0.101
        self.assertFalse(self.build())

    def test_failed_process_and_missing_endpoints_end_ladder(self):
        self.rep["pass"] = False
        self.rep["checks"] = [c for c in self.rep["checks"] if c["name"] != "gc_pause_p99"]
        self.rep["checks"].append(dict(name="leak_checks", target="control-plane", status="fail",
                                       detail="no successful baseline or final sample"))
        self.rep["trends"][0]["baseline"] = 0
        self.assertFalse(self.build())
        self.rep["checks"].pop()
        next(c for c in self.rep["checks"] if c["name"] == "process_evidence")["status"] = "fail"
        self.rep["trends"] = None
        self.assertFalse(self.build())

    def test_recorded_running_peak(self):
        for peak in (None, True, -1, 0.5, "1", 2**63):
            with self.subTest(peak=peak), self.assertRaisesRegex(cp.ReceiptError, "peak_running_machines"):
                self.build(rep=dict(self.rep, capacity=dict(peak_running_machines=peak)))
        for peak in (0, 4.0):
            self.assertTrue(self.build(rep=dict(self.rep, capacity=dict(peak_running_machines=peak))))

    def test_workload_verdicts_belong_to_this_recording(self):
        for weight, name in (("storage_pressure", "run_storage_pressure"),
                             ("checkpoint_cycle", "run_checkpoint_cycles")):
            run = dict(self.run, mix=dict(self.run["mix"], **{weight: 1}))
            rep = copy.deepcopy(self.rep)
            if weight == "storage_pressure":
                rep["actions"][1]["action"] = "storage_pressure"
            check = dict(name=name, target="v1", status="pass", final=5)
            for extra in ([], [check, check], [dict(check, target="peer")],
                          [dict(check, status="skipped")], [dict(check, final=True)],
                          [dict(check, final=0)], [dict(check, final=6)]):
                with self.subTest(weight=weight, extra=extra), self.assertRaisesRegex(cp.ReceiptError, name):
                    self.build(run, dict(rep, checks=rep["checks"] + extra))
            rep["checks"].append(check)
            self.assertTrue(self.build(run, rep))
            with self.assertRaisesRegex(cp.ReceiptError, name):
                self.build(self.run, rep)
            # Go omits the zero final count. A failed gate ends the ladder.
            del check["final"]
            with self.assertRaisesRegex(cp.ReceiptError, name):
                self.build(run, rep)
            check["status"], rep["pass"] = "fail", False
            self.assertFalse(self.build(run, rep))

    def test_workload_mix_and_action_bounds(self):
        for mix in (None, {}, {"checkpoint_cycle": 0}, {"storage_pressure": 0},
                    dict(self.run["mix"], storage_pressure=True), dict(self.run["mix"], checkpoint_cycle=-1)):
            with self.subTest(mix=mix), self.assertRaises(cp.ReceiptError):
                self.build(dict(self.run, mix=mix))
        self.run["mix"].update(storage_pressure=1, checkpoint_cycle=2)
        self.rep["checks"].extend([dict(name="run_checkpoint_cycles", target="v1", status="pass", final=5),
                                   dict(name="run_storage_pressure", target="v1", status="pass", final=1)])
        with self.assertRaisesRegex(cp.ReceiptError, "run_storage_pressure"):
            self.build()
        self.rep["actions"].append(dict(self.rep["actions"][0], action="storage_pressure"))
        self.run["records"]["events.jsonl"]["rows"] += 10
        self.assertTrue(self.build())
        self.run["state_canary"] = True
        with self.assertRaisesRegex(cp.ReceiptError, "run_checkpoint_cycles"):
            self.build()

    def test_guest_sessions_need_own_successful_session_actions(self):
        for workers in (True, None, -1, 257):
            with self.subTest(workers=workers), self.assertRaisesRegex(cp.ReceiptError, "session_workers"):
                self.build(dict(self.run, session_workers=workers))
        run = dict(self.run, session_workers=256)
        check = dict(name="run_guest_sessions", target="v1", status="pass", final=1)
        with self.assertRaisesRegex(cp.ReceiptError, "run_guest_sessions"):
            self.build(run)
        self.rep["checks"].append(check)
        # Neither the browser stream nor ordinary execs supply a guest session.
        action = self.rep["actions"][1]
        action.update(action="exec", failures=1, errors={"exec": 1})
        with self.assertRaisesRegex(cp.ReceiptError, "run_guest_sessions"):
            self.build(run)
        action["action"] = "session"
        self.assertTrue(self.build(run))
        with self.assertRaisesRegex(cp.ReceiptError, "run_guest_sessions"):
            self.build(dict(run, session_workers=0))
        without_check = dict(self.rep, checks=self.rep["checks"][:-1])
        for disabled in (self.run, dict(run, session_workers=0)):
            with self.assertRaisesRegex(cp.ReceiptError, "run_guest_sessions"):
                self.build(disabled, without_check)
        for change in (dict(target="peer"), dict(final=5), dict(status="skipped")):
            rep = dict(self.rep, checks=self.rep["checks"][:-1] + [dict(check, **change)])
            with self.subTest(change=change), self.assertRaisesRegex(cp.ReceiptError, "run_guest_sessions"):
                self.build(run, rep)
        # Successful actions can all lie outside steady time.
        del check["final"]
        check["status"], self.rep["pass"] = "fail", False
        self.assertFalse(self.build(run))

    def test_snapshot_budget_checks_owner_and_zero_attempts(self):
        for budget in (True, None, 0, 513):
            with self.subTest(budget=budget), self.assertRaisesRegex(cp.ReceiptError, "snapshot_budget"):
                self.build(dict(self.run, snapshot_budget=budget))
        run = dict(self.run, snapshot_budget=512, snapshot_attempts=0)
        check = dict(name="run_snapshot_budget", target="v1", status="pass")
        for extra in ([], [check, check], [dict(check, target="peer")], [dict(check, status="skipped")],
                      [dict(check, final=False)], [dict(check, final=1)]):
            with self.subTest(extra=extra), self.assertRaisesRegex(cp.ReceiptError, "run_snapshot_budget"):
                self.build(run, dict(self.rep, checks=self.rep["checks"] + extra))
        self.rep["checks"].append(check)
        self.assertTrue(self.build(run))
        with self.assertRaisesRegex(cp.ReceiptError, "run_snapshot_budget"):
            self.build()
        for attempts in (False, None, -1, 2**63):
            with self.subTest(attempts=attempts), self.assertRaisesRegex(cp.ReceiptError, "snapshot_attempts"):
                self.build(dict(run, snapshot_attempts=attempts))
        del run["snapshot_attempts"]
        with self.assertRaisesRegex(cp.ReceiptError, "snapshot_attempts"):
            self.build(run)

    def test_snapshot_budget_includes_refused_captures(self):
        self.run.update(snapshot_budget=5, snapshot_attempts=5)
        self.run["mix"]["snapshot"] = 1
        self.rep["actions"][1].update(action="snapshot_create", failures=1, errors={"refused": 1})
        check = dict(name="run_snapshot_budget", target="v1", status="pass", final=5)
        self.rep["checks"].append(check)
        self.assertTrue(self.build())
        # A summary cannot discard the failed capture from both counters.
        check["final"] = 4
        with self.assertRaisesRegex(cp.ReceiptError, "run_snapshot_budget"):
            self.build(dict(self.run, snapshot_attempts=4))
        check["final"] = 5
        for change in (dict(snapshot_budget=4), dict(snapshot_attempts=4)):
            run = dict(self.run, **change)
            with self.subTest(change=change), self.assertRaisesRegex(cp.ReceiptError, "run_snapshot_budget"):
                self.build(run)
            failed = dict(self.rep, checks=self.rep["checks"][:-1] + [dict(check, status="fail")])
            failed["pass"] = False
            self.assertFalse(self.build(run, failed))

    def test_snapshot_restore_requires_capture_and_own_canary(self):
        self.run["mix"].update(snapshot_restore=1, checkpoint_cycle=1)
        self.run["state_canary"] = True
        self.rep["checks"].extend([
            dict(name="run_checkpoint_cycles", target="v1", status="pass", final=3),
            dict(name="run_canary_verifications", target="v1", status="pass", final=5)])
        for action in ("canary_verify", "snapshot_restore"):
            self.rep["actions"].append(dict(self.rep["actions"][1], action=action))
            self.run["records"]["events.jsonl"]["rows"] += 5
        with self.assertRaisesRegex(cp.ReceiptError, "run_snapshot_restores"):
            self.build()
        restore = dict(name="run_snapshot_restores", target="v1", status="pass", final=3)
        self.rep["checks"].append(restore)
        with self.assertRaisesRegex(cp.ReceiptError, "run_snapshot_restores"):
            self.build()
        self.rep["actions"].append(dict(self.rep["actions"][1], action="snapshot_create"))
        self.run["records"]["events.jsonl"]["rows"] += 5
        with self.assertRaisesRegex(cp.ReceiptError, "run_canary_verifications"):
            self.build()
        restore["final"] = 2
        self.assertTrue(self.build())

    def test_canary_verdict_bounds_checkpoint_cycles(self):
        self.run["state_canary"] = True
        self.run["mix"]["checkpoint_cycle"] = 1
        self.rep["actions"].append(dict(self.rep["actions"][1], action="canary_verify"))
        self.run["records"]["events.jsonl"]["rows"] += 5
        cycles = dict(name="run_checkpoint_cycles", target="v1", status="pass", final=5)
        self.rep["checks"].append(cycles)
        check = dict(name="run_canary_verifications", target="v1", status="pass", final=5)
        for extra in ([], [check, check], [dict(check, target="peer")],
                      [dict(check, status="skipped")], [dict(check, final=True)],
                      [dict(check, final=1)], [dict(check, final=6)]):
            with self.subTest(extra=extra), self.assertRaisesRegex(cp.ReceiptError, "run_canary_verifications"):
                self.build(rep=dict(self.rep, checks=self.rep["checks"] + extra))
        self.rep["checks"].append(check)
        self.assertTrue(self.build())
        # Stop/start and snapshot restore verifications can raise this total.
        cycles["final"] = 2
        self.assertTrue(self.build())
        check["status"], self.rep["pass"] = "fail", False
        del check["final"]
        with self.assertRaisesRegex(cp.ReceiptError, "run_canary_verifications"):
            self.build()
        cycles["status"] = "fail"
        del cycles["final"]
        self.assertFalse(self.build())

    def test_canary_verdict_without_checkpoint_workload(self):
        self.run["state_canary"] = True
        with self.assertRaisesRegex(cp.ReceiptError, "run_canary_verifications"):
            self.build()
        self.rep["checks"].append(dict(name="run_canary_verifications", target="v1", status="fail"))
        self.rep["pass"] = False
        self.assertFalse(self.build())
        del self.run["state_canary"]
        with self.assertRaisesRegex(cp.ReceiptError, "run_canary_verifications"):
            self.build()

    def test_publication_requires_all_attempts_verified(self):
        self.run["mix"]["publication_restore"] = 1
        check = dict(name="run_publication_restores", target="v1", status="pass", final=5)
        action = dict(self.rep["actions"][1], action="publication_restore")
        self.rep["actions"].append(action)
        self.run["records"]["events.jsonl"]["rows"] += 5
        for extra in ([], [check, check], [dict(check, target="peer")],
                      [dict(check, final=4)], [dict(check, final=6)], [dict(check, status="skipped")]):
            with self.subTest(extra=extra), self.assertRaisesRegex(cp.ReceiptError, "run_publication_restores"):
                self.build(rep=dict(self.rep, checks=self.rep["checks"] + extra))
        self.rep["checks"].append(check)
        self.assertTrue(self.build())
        check["status"], self.rep["pass"] = "fail", False
        with self.assertRaisesRegex(cp.ReceiptError, "run_publication_restores"):
            self.build()
        # A nominal success can lack a valid operation ID. The harness
        # counts only the other four verified restores and fails this run.
        check["final"] = 4
        self.assertFalse(self.build())
        action.update(failures=1, errors={"timeout": 1})
        self.assertFalse(self.build())
        check["status"], self.rep["pass"] = "pass", True
        with self.assertRaisesRegex(cp.ReceiptError, "run_publication_restores"):
            self.build()

    def test_optional_publication_weight_and_zero_verdict(self):
        self.assertTrue(self.build())
        self.run["mix"]["publication_restore"] = 0
        self.assertTrue(self.build())
        self.rep["checks"].append(dict(name="run_publication_restores", target="v1", status="fail"))
        self.rep["pass"] = False
        with self.assertRaisesRegex(cp.ReceiptError, "run_publication_restores"):
            self.build()
        self.run["mix"]["publication_restore"] = 1
        self.assertFalse(self.build())
        for weight in (None, False, -1, 1.0, 2**63):
            self.run["mix"]["publication_restore"] = weight
            with self.subTest(weight=weight), self.assertRaisesRegex(cp.ReceiptError, "mix.publication_restore"):
                self.build()

    def test_failed_tenant_cannot_borrow_a_cycle(self):
        self.run["mix"]["checkpoint_cycle"] = 1
        self.rep["checks"].append(dict(name="run_checkpoint_cycles", target="v1", status="pass", final=1))
        peer = copy.deepcopy(self.rep)
        peer["run_id"] = "peer"
        for c in peer["checks"]:
            if c.get("target") == "v1":
                c["target"] = "peer"
        peer["finished"] = "2026-12-10T10:31:00Z"
        lad = Ladder(self)
        lad.put(0, 2, peer, dict(self.run, run_id="peer", finished=peer["finished"]))
        lad.put(0, 1, self.rep, self.run)
        self.assertTrue(lad.build()[1])
        self.rep["pass"] = False
        self.rep["checks"][-1].update(status="fail", final=0)
        lad.put(0, 1, self.rep, self.run)
        self.assertFalse(lad.build()[1])

    def test_duplicate_weight_cannot_disable_a_gate(self):
        raw = json.dumps(self.run).replace('"storage_pressure": 0', '"storage_pressure": 1, "storage_pressure": 0')
        with self.assertRaisesRegex(cp.ReceiptError, "duplicate receipt field"):
            self.build(run=raw)

    def test_recorded_duration_and_checks(self):
        self.assertTrue(self.build())
        for change in (dict(interrupted=True), dict(drain_start=self.run["finished"]),
                       dict(started=self.run["steady_start"]), dict(record_version=True),
                       dict(records={}), dict(records=dict(self.run["records"], **{"samples.jsonl": {}}))):
            with self.subTest(change=change), self.assertRaises(cp.ReceiptError):
                self.build(run=dict(self.run, **change))
        for change in (dict(steady_seconds=1199), dict(checks=[]), dict(checks=self.rep["checks"] * 2)):
            with self.subTest(change=change), self.assertRaises(cp.ReceiptError):
                self.build(rep=dict(self.rep, **change))

    def test_invalid_recorded_verdicts(self):
        for change in ({"status": "incomplete"}, {"name": []}, {"name": ""}, {"status": "fail"}):
            rep = copy.deepcopy(self.rep)
            rep["checks"][0].update(change)
            with self.subTest(change=change), self.assertRaises(cp.ReceiptError):
                self.build(rep=rep)
        for passed in (False, 1, None):
            with self.subTest(passed=passed), self.assertRaises(cp.ReceiptError):
                self.build(rep={**self.rep, "pass": passed})
        self.rep["checks"].append({"name": "storage_paths", "status": "skipped"})
        self.assertTrue(self.build())

    def test_legacy_recorded_check_predates_manifest(self):
        del self.run["record_version"], self.run["records"], self.run["mix"]
        self.run.update(session_workers=1, snapshot_budget=1)
        self.assertTrue(self.build())

    def test_go_duration_encoding(self):
        for text, ns in (("1ns", 1), ("1.002µs", 1002), ("3.000004ms", 3000004),
                         ("72h0m0s", 72 * 3600 * 10**9),
                         ("2562047h47m16.854775807s", 2**63 - 1)):
            self.assertEqual(cp._duration_ns(text, "fixture"), ns)
        for text in (None, 1, "0s", "-1s", "1.1ns", "1h0ms", "2562047h47m16.854775808s"):
            with self.subTest(text=text), self.assertRaises(cp.ReceiptError):
                cp._duration_ns(text, "fixture")

    def test_recorded_timing_boundaries(self):
        for drain in ("2026-12-10T10:21:00.123456788Z", "2026-12-10T10:21:00.1234569009Z"):
            with self.subTest(drain=drain), self.assertRaises(cp.ReceiptError):
                self.build(run=dict(self.run, drain_start=drain))
        with self.assertRaises(cp.ReceiptError):
            self.build(run=dict(self.run, duration="20m0.000000112s"))
        self.assertTrue(self.build(run=dict(self.run, duration="20m0.000000111s")))

    def paired_runs(self, fraction):
        lad = Ladder(self)
        lad.put(0, 1, self.rep, self.run)
        run, rep = copy.deepcopy(self.run), copy.deepcopy(self.rep)
        run["run_id"] = rep["run_id"] = rep["checks"][-1]["target"] = "second"
        run["steady_start"] = f"2026-12-10T11:21:00.{fraction}+01:00"
        run["drain_start"] = f"2026-12-10T10:41:00.{fraction}Z"
        run["finished"] = rep["finished"] = "2026-12-10T10:45:00Z"
        rep["steady_seconds"] = 1200
        lad.put(0, 2, rep, run)
        return lad

    def test_no_shared_steady_time_rejects_proposal(self):
        for fraction in (123456900, 123456901):
            lad = self.paired_runs(fraction)
            output = lad.root / "proposal.md"
            with self.subTest(fraction=fraction), contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(cp.main(["--run-root", str(lad.root), "--output", str(output)]), 2)
                self.assertIn("L0: no shared steady time", err.getvalue())
                self.assertFalse(output.exists())

    def test_shared_time_includes_every_tenant(self):
        lad = self.paired_runs(123456899)
        text, have = lad.build()
        self.assertTrue(have)
        self.assertIn("0.000000001 s shared steady time", rows(text)["Concurrent tenants per node"])
        lad.put(0, 3)
        with self.assertRaises(cp.ReceiptError):
            lad.build()

    def test_failed_recording_needs_no_shared_window(self):
        lad = Ladder(self)
        lad.put(0, 1)
        lad.put(1, 1)
        self.rep["pass"] = False
        self.rep["checks"][-1]["status"] = "fail"
        del self.run["steady_start"]
        lad.put(1, 2, self.rep, self.run)
        text, have = lad.build()
        self.assertTrue(have)
        self.assertIn("L0,", rows(text)["Concurrent tenants per node"])

    def test_report_totals_match_all_three_files(self):
        for name in self.run["records"]:
            run = copy.deepcopy(self.run)
            run["records"][name]["rows"] -= 1
            with self.subTest(name=name), self.assertRaises(cp.ReceiptError):
                self.build(run=run)
        del self.rep["streams"], self.run["mix"]["stream"]
        self.rep["actions"].pop()
        del self.rep["checks"][-3:-1]
        self.run["records"]["events.jsonl"]["rows"] -= 10
        self.run["records"]["streams.jsonl"]["rows"] = 0
        self.assertTrue(self.build())

    def test_stream_action_pairing_verdict(self):
        pair = dict(name="stream_actions", status="pass", final=10, target="v1")
        self.rep["checks"].append(pair)
        self.build()
        for change in (dict(final=9), dict(final=True), dict(target="other")):
            self.rep["checks"][-1] = dict(pair, **change)
            with self.assertRaisesRegex(cp.ReceiptError, "stream_actions"):
                self.build()
        self.rep["checks"][-1] = dict(pair, status="fail")
        self.rep["pass"] = False
        with self.assertRaisesRegex(cp.ReceiptError, "stream_sessions"):
            self.build()

    def test_stream_sessions_match_actions_by_kind(self):
        # The two manifests can both balance while the per-kind counts differ.
        terminal = self.rep["actions"][-1]
        terminal["count"] = 7
        self.rep["actions"].append(dict(terminal, action="stream_file", count=3))
        self.rep["streams"][0].update(sessions=7)
        self.rep["streams"].append(dict(kind="file", sessions=3, failures=0, streams=6, steps=6, integrity_failures=0))
        self.assertTrue(self.build())
        for field in ("streams", "steps"):
            rep = copy.deepcopy(self.rep)
            rep["streams"][0][field] = 6  # still 12 in total, but only 6 terminal sessions possible
            with self.subTest(field=field), self.assertRaisesRegex(cp.ReceiptError, "stream_sessions"):
                self.build(rep=rep)
        for counts in ((6, 4), (3, 7)):
            for row, n in zip(self.rep["streams"], counts):
                row["sessions"] = n
            with self.assertRaisesRegex(cp.ReceiptError, "stream actions"):
                self.build()
        for row, n in zip(self.rep["streams"], (7, 3)):
            row["sessions"] = n
        for action in ("stream", "stream_desktop", "exec"):
            terminal["action"] = action
            with self.assertRaisesRegex(cp.ReceiptError, "stream actions"):
                self.build()

    def test_stream_traffic_counts(self):
        for field in ("streams", "steps", "integrity_failures"):
            for value in (None, True, 1.5, -1, 2**63, 0 if field != "integrity_failures" else 1):
                rep = copy.deepcopy(self.rep)
                if value is None:
                    del rep["streams"][0][field]
                else:
                    rep["streams"][0][field] = value
                with self.subTest(field=field, value=value), self.assertRaises(cp.ReceiptError):
                    self.build(rep=rep)

    def test_stream_integrity_verdict(self):
        check = self.rep["checks"][-3]
        other = self.rep["checks"][:-3] + self.rep["checks"][-2:]
        for extra in ([], [check, check], [dict(check, target="other")], [dict(check, final=True)],
                      [dict(check, final=1)], [dict(check, status="skipped")]):
            with self.subTest(extra=extra), self.assertRaisesRegex(cp.ReceiptError, "stream_integrity"):
                self.build(rep=dict(self.rep, checks=other + extra))
        row = self.rep["streams"][0]
        self.rep["actions"][-1].update(failures=1, errors={"stream_integrity": 1})
        row.update(failures=1, errors={"integrity": 1})
        self.rep["checks"][-2]["final"] = 9
        with self.assertRaisesRegex(cp.ReceiptError, "stream_integrity"):
            self.build()
        # Even without a counter increment, the integrity error fails the gate.
        check["status"], self.rep["pass"] = "fail", False
        self.assertFalse(self.build())
        row["integrity_failures"] = 2
        with self.assertRaisesRegex(cp.ReceiptError, "stream_integrity"):
            self.build()
        check["final"] = 2
        self.assertFalse(self.build())
        row["integrity_overflow"] = True
        with self.assertRaisesRegex(cp.ReceiptError, "stream_integrity"):
            self.build()
        row["integrity_failures"] = 2**63 - 1
        check["final"] = 2**64
        self.assertFalse(self.build())

    def test_stream_failure_categories_and_verified_count(self):
        action = self.rep["actions"][-1]
        stream = self.rep["streams"][0]
        check = self.rep["checks"][-2]
        action.update(failures=2, errors={"stream_login_failed": 1, "stream_stream_unsupported": 1})
        stream.update(failures=2, errors={"login_failed": 1, "stream_unsupported": 1})
        with self.assertRaisesRegex(cp.ReceiptError, "stream_sessions"):
            self.build()
        check["final"] = 7
        self.assertTrue(self.build())
        for errors in ({"login_failed": 2}, {"stream_login_failed": 1, "stream_unsupported": 1},
                       {"login_failed": 1}):
            stream.update(failures=sum(errors.values()), errors=errors)
            with self.assertRaisesRegex(cp.ReceiptError, "stream actions"):
                self.build()

    def test_stream_workload_configuration(self):
        self.assertTrue(self.build(run=dict(self.run, stream={"kinds": ["terminal"]})))
        for kinds in (["file"], ["terminal", "terminal"], ["other"], "terminal", [{}]):
            with self.subTest(kinds=kinds), self.assertRaises(cp.ReceiptError):
                self.build(run=dict(self.run, stream={"kinds": kinds}))
        for weight in (0, False, -1):
            with self.subTest(weight=weight), self.assertRaises(cp.ReceiptError):
                self.build(run=dict(self.run, mix=dict(self.run["mix"], stream=weight)))
        self.rep["streams"].clear()
        self.run["records"]["streams.jsonl"]["rows"] = 0
        with self.assertRaisesRegex(cp.ReceiptError, "stream actions without sessions"):
            self.build()
        self.rep["actions"].pop()
        self.run["records"]["events.jsonl"]["rows"] -= 10
        with self.assertRaisesRegex(cp.ReceiptError, "stream_sessions"):
            self.build()
        self.rep["checks"][-2] = dict(name="stream_sessions", status="fail")
        self.rep["pass"] = False
        self.assertFalse(self.build())

    def test_steady_workload_required(self):
        for phases in ({"baseline": 10}, {"steady": True, "final": 9}, {"steady": 11, "final": -1}):
            with self.subTest(phases=phases), self.assertRaises(cp.ReceiptError):
                self.build(rep=dict(self.rep, samples_by_phase=phases))
        for a in self.rep["actions"]:
            a["action"] = "drain_" + a["action"]
        with self.assertRaises(cp.ReceiptError):
            self.build()

    def test_invalid_breakdowns(self):
        for field, change in (
                ("actions", dict(action="resume")), ("actions", dict(count=10.0)),
                ("actions", dict(failures=1)), ("actions", dict(errors={cp.CAPACITY_REFUSAL: -1})),
                ("actions", dict(failures=1, errors={"unknown": True})),
                ("streams", dict(sessions=10.0)), ("streams", dict(failures=11, errors={"other": 11}))):
            rep = copy.deepcopy(self.rep)
            rep[field][0].update(change)
            with self.subTest(field=field, change=change), self.assertRaises(cp.ReceiptError):
                self.build(rep=rep)
        self.rep["streams"] *= 2
        self.run["records"]["streams.jsonl"]["rows"] = 20
        with self.assertRaises(cp.ReceiptError):
            self.build()

    def test_quantiles_use_successful_events(self):
        action = self.rep["actions"][0]
        action.update(count=101, failures=1, errors={"unknown": 1}, max_seconds=40)
        self.run["records"]["events.jsonl"]["rows"] = 121
        self.assertTrue(self.build())
        for change in (dict(failures=2, errors={"unknown": 2}), dict(p50_seconds=-1),
                       dict(p90_seconds=31), dict(p50_seconds=float("nan")), dict(max_seconds=True)):
            rep = copy.deepcopy(self.rep)
            rep["actions"][0].update(change)
            with self.subTest(change=change), self.assertRaises(cp.ReceiptError):
                self.build(rep=rep)
        action.update(failures=101, errors={"unknown": 101})
        with self.assertRaises(cp.ReceiptError):
            self.build()
        action.update(p50_seconds=0, p90_seconds=0, p99_seconds=0, max_seconds=0)
        self.assertTrue(self.build())

    def test_observations_follow_worst_tenant_for_each_measurement(self):
        lad = Ladder(self)
        self.rep["actions"][0].update(failures=1, errors={"unknown": 1})
        lad.put(0, 1, self.rep, self.run)
        self.rep["run_id"] = self.run["run_id"] = self.rep["checks"][-1]["target"] = "other"
        self.rep["actions"][0].update(failures=0, errors={}, p99_seconds=10, p90_seconds=10, max_seconds=10)
        self.rep["latencies"][0].update(count=99, p99_seconds=cp.HTTP_LAST_BUCKET)
        lad.put(0, 2, self.rep, self.run)
        text, have = lad.build()
        self.assertTrue(have)
        self.assertIn("9 successful of 10 attempts (`L0/t1/out/report.json`)", text)
        self.assertIn("last bucket or overflow, 99 observations (`L0/t2/out/report.json`)", text)

    def test_inconsistent_later_step_writes_no_proposal(self):
        lad = Ladder(self)
        lad.put(0, 1)
        self.rep["actions"].pop()
        lad.put(1, 1, self.rep, self.run)
        dest = lad.root / "proposal.md"
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(cp.main(["--run-root", str(lad.root), "--output", str(dest)]), 2)
        self.assertIn("events.jsonl", err.getvalue())
        self.assertFalse(dest.exists())

    def test_failed_recording_ends_ladder(self):
        self.run["interrupted"] = True
        self.rep["pass"] = False
        self.rep["checks"][-1]["status"] = "fail"
        self.assertFalse(self.build())

    def test_http_summary_shape(self):
        for value in (None, []):
            self.assertTrue(self.build(rep=dict(self.rep, latencies=value)))
        for value in ({}, "bad", [None]):
            with self.subTest(latencies=value), self.assertRaises(cp.ReceiptError):
                self.build(rep=dict(self.rep, latencies=value))

    def test_http_ranks_follow_histogram_buckets(self):
        for change in (dict(p50_seconds=None), dict(p50_seconds=True), dict(p90_seconds="0.25"),
                       dict(p50_seconds=0.2), dict(p99_seconds=0.4), dict(p90_seconds=1),
                       dict(p50_seconds=0.5), dict(count=1), dict(count=9)):
            with self.subTest(change=change), self.assertRaises(cp.ReceiptError):
                self.build(rep=dict(self.rep, latencies=[dict(self.rep["latencies"][0], **change)]))
        # At nine observations both p90 and p99 represent the ninth observation.
        self.rep["latencies"][0].update(count=9, p90_seconds=0.5)
        self.assertTrue(self.build())

    def test_http_one_observation_per_bucket(self):
        for v in (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30):
            with self.subTest(bucket=v):
                self.rep["latencies"][0].update(count=1, p50_seconds=v, p90_seconds=v, p99_seconds=v)
                self.assertTrue(self.build())

    def test_incomplete_route(self):
        for change in (dict(count=-1), dict(count=True), dict(count=1.5), dict(count=0), dict(labels={}),
                       dict(labels={"route_class": "project", "unrelated": "x"})):
            with self.subTest(change=change), self.assertRaises(cp.ReceiptError):
                self.build(rep=dict(self.rep, latencies=[dict(self.rep["latencies"][0], **change)]))
        del self.rep["latencies"][0]["count"]
        with self.assertRaises(cp.ReceiptError):
            self.build()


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

    def test_invalid_tenant_cannot_lower_worst_latency(self):
        for change in ({"count": 1.5}, {"failures": -1}, {"failures": 11},
                       {"p99_seconds": None}, {"p99_seconds": -1}, {"p99_seconds": float("inf")}):
            with self.subTest(change=change), self.assertRaises(cp.ReceiptError):
                lad = Ladder(self)
                lad.put(0, 1, report("a"))
                rep = report("b")
                rep["actions"][0].update(change)
                lad.put(0, 2, rep)
                lad.build()
        with self.assertRaises(cp.ReceiptError):
            self.one(report("a", extra_actions=[{"action": "create"}]))
        rep = report("a")
        rep["latencies"][0].update(count=1, p99_seconds=None)
        with self.assertRaises(cp.ReceiptError):
            self.one(rep)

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
            {"target": "control-plane", "family": "shapebox_operation_step_duration_seconds", "labels": {"route_class": "project"}, "p99_seconds": 8.0},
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

    def test_http_overflow_cannot_supply_a_finite_limit(self):
        lad = Ladder(self)
        lad.put(0, 1, report("a", routes={"project": 0.5}))
        lad.put(0, 2, report("b", routes={"project": 30, "auth": 10}))
        r = rows(lad.build()[0])
        self.assertIn("last bucket or overflow (`L0/t2/out/report.json`) | — |", r["CP API p99, `project`"])
        self.assertIn("| 20.000 s |", r["CP API p99, `auth`"])

    def test_invalid_or_ambiguous_route_evidence(self):
        for value in (0, -1, 31, float("nan"), True, "30"):
            with self.subTest(value=value), self.assertRaises(cp.ReceiptError):
                self.one(report("a", routes={"auth": value}))
        rep = report("a")
        rep["latencies"] *= 2
        with self.assertRaises(cp.ReceiptError):
            self.one(rep)
        with self.assertRaises(cp.ReceiptError):
            self.one(report("a", routes={"private-label": 0.5}))

    def test_control_plane_target_option(self):
        rep = report("a", routes={})
        rep["latencies"] = [{"target": "cp", "family": cp.HTTP_FAMILY, "labels": {"route_class": "admin"}, "p99_seconds": 1.0}]
        _, r = self.one(rep)
        self.assertEqual(r["CP API p99 per route class"],
                         "| CP API p99 per route class | L0: no `shapebox_http_request_duration_seconds` on target `control-plane` | — | × 2 | |")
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
        rep["trends"].append({"target": "control-plane", "metric": "shapebox_go_goroutines", "max": 9999.0})
        lad.put(0, 3, rep)
        r = rows(lad.build()[0])
        self.assertEqual(r["RSS, `control-plane`"],
                         "| RSS, `control-plane` | L0, peak 300 B (`L0/t2/out/report.json`) | alert at 450 B | 1.5 × peak | |")
        self.assertIn("peak 51 B (`L0/t1/out/report.json`) | alert at 77 B |", r["RSS, `node-1`"])

    def test_no_rss(self):
        _, r = self.one(report("a", rss={}))
        self.assertEqual(r["CP and node RSS at the proposed load"],
                         "| CP and node RSS at the proposed load | L0: no `shapebox_process_resident_memory_bytes` trend | — | alert at 1.5 × peak | |")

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
        for bad in ("yesterday", "", None, 1765360800, "2026-12-10T10:00:00"):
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

    def test_duplicate_tenant_numbers(self):
        lad = Ladder(self)
        lad.put(0, 1)
        lad.put(0, "01", report("other"))
        self.expect(lad, "duplicate tenant numbers")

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

    def test_finish_order_preserves_nanoseconds(self):
        ends = {1: "2026-12-10T11:30:00.123456789+01:00", 2: "2026-12-10T10:30:00.123456790Z"}
        self.assertTrue(self.ladder(ends, {1: ["reserved_machines"]})[1])
        self.assertFalse(self.ladder(ends, {2: ["reserved_machines"]})[1])
        ends[2] = "2026-12-10T10:30:00.123456789Z"
        self.assertFalse(self.ladder(ends, {1: ["reserved_machines"]})[1])

    def test_tied_last_harnesses_are_both_authoritative(self):
        text, have = self.ladder({1: "2026-12-10T10:31:00Z", 2: "2026-12-10T10:31:00Z"}, {1: ["open_fds"]})
        self.assertFalse(have)

    def test_per_harness_checks_count_for_every_tenant(self):
        for name in ("action_failure_ratio", "drain_complete", "run_complete", "phases_recorded",
                     "scrape_failure_ratio", "control_plane_accounting", "helper_oom_kills", "host_oom_kills",
                     "filesystem_evidence_state", "filesystem_evidence_runtime", "capacity_evidence", "hold_evidence"):
            text, have = self.ladder({1: "2026-12-10T10:30:00Z", 2: "2026-12-10T10:31:00Z"}, {1: [name]})
            self.assertFalse(have, name)

    def test_every_shared_name_is_recognised(self):
        # Every leak check of internal/soak/report.go Evaluate on a shared target.
        for name in ("leak_checks", "reserved_machines", "reserved_vcpu", "reserved_memory_mib", "reserved_disk_mib",
                     "holds_checkpoint", "holds_resume_copy", "holds_disk_mib_snapshot", "active_operations", "active_sessions", "open_streams",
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
