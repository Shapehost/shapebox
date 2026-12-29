"""Synthetic service-split evidence only. Run with python3 -I -B."""
from contextlib import redirect_stdout, redirect_stderr
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import checkpoint_disk_progress as observer  # noqa: E402
from checkpoint_exec_budget import HelperExecBudget  # noqa: E402
from checkpoint_exec_retirement_budget import DiskHelperExecBudget  # noqa: E402
from checkpoint_io_reliability_fixture import CheckpointIOCycles, expected_digest, RECORD_BYTES  # noqa: E402

RUN = 'service-split-abcdef012345'
SECRET = 'never-echo-this'
PRIMARY, PEER = 'a' * 32, 'b' * 32


def sample(n, writer):
    row = dict(pid=4 if writer else 2, start_ticks=1, boot_id='12345678-4321-1234-1234-123456789abc',
               unix_time=n, host_before=n, host_after=n + 0.1)
    if writer:
        digest = expected_digest(n)
        row.update(ack=n, root_sha256=digest, data_sha256=digest, acknowledged_bytes_per_disk=n * RECORD_BYTES)
    else:
        row.update(value=n)
    return row


class DiskProgressTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(observer, 'boot_token', return_value='b'*64))
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.path = self.base / RUN
        self.state = self.path / 'candidate-user-state'
        self.path.mkdir(mode=0o700)
        self.state.mkdir(mode=0o700)
        self.progress = self.path / 'checkpoint-io-progress.json'
        self.report = self.path / 'result.json'
        self.args = dict(work=self.base, reports=self.base, uid=os.geteuid())

    def fixture(self, n=2, *, legacy=False):
        workload, budget = {}, {}
        machines = [dict(id=PRIMARY, operation_id='c'*32), dict(id=PEER, operation_id='d'*32)]
        for machine in machines:
            (self.base / machine['operation_id'] / 'guest-exec').mkdir(parents=True, exist_ok=True)
        if legacy:
            HelperExecBudget(self.base, *machines, n, budget, uid=os.geteuid())
        else:
            DiskHelperExecBudget(self.base, *machines, n, budget, deadline=10**12, uid=os.geteuid())
            for key, issued in ((PRIMARY, 7*n + 5), (PEER, 4*n + 6)):
                row = budget['owners'][key]
                row.update(issued_requests=issued, cumulative_intents=issued, live_intents=issued,
                           remaining_helper=1024-issued, remaining_reserved=row['reserved_additional']-issued)
        strategy = CheckpointIOCycles(cycles=n, execute=None, progress=workload)
        workload.update(helper_exec_budget=budget, filesystem_devices=dict(root=10, data=11))
        rows, pins = [], []
        previous = dict(operation_id='c'*32, command_sha256='0'*64, pid=200, start_ticks=20,
                        cgroup_device=2, cgroup_inode=30, host_boot_id='12345678-4321-1234-1234-123456789ab0')
        for i in range(1, n+1):
            machine = dict(id=PRIMARY, assignment_id=f'{i + 100:032x}', generation=i+1,
                           operation_id='c'*32, current_operation_id=f'{i+200:032x}', node_id='lab',
                           node_generation_sha256='e'*64, observed_state='running')
            strategy.before = sample(2*i-1, True)
            strategy.observe = lambda: sample(2*i, True)
            strategy.after_resume(i-1, machine)
            cid = f'{i:032x}'
            timing = dict(suspend=2, resume=1, ready_and_verified=4)
            row = dict(machine=machine, checkpoint_id=cid, before=sample(i, False), after=sample(i+1, False),
                       timing_seconds=timing, free_bytes_before_collection=10, free_bytes_after_collection=20)
            runtime = dict(pid=200+i, start_ticks=20, cgroup_device=2, cgroup_inode=30+i,
                           host_boot_id=previous['host_boot_id'], operation_id=machine['current_operation_id'],
                           command_sha256=f'{i:064x}')
            row['source_exit'] = dict(runtime=previous.copy(), receipt_sha256=f'{i+300:064x}')
            previous = runtime
            file = dict(device=3, inode=200+i, bytes=42, mode=0o444)
            row.update(resume_runtime=runtime, runtime_memory=runtime | {'memory.current': 3, 'memory.peak': 4},
                       current_backing={'checkpoint-memory.bin': file, 'checkpoint-state.bin': file | {'inode': 400+i}},
                       suspend_timing=dict(available=False, reason='no_event'))
            if i > 1:
                timing['collection'] = 1
                cmd = dict(machine_id=PRIMARY, target=dict(manifest=dict(checkpoint_id=pins[-1]['checkpoint_id'])),
                           successor=dict(manifest=dict(checkpoint_id=cid)))
                row['previous_collection'] = dict(command=cmd, backing_removed=True, artifacts_removed=True)
            pins.append(dict(checkpoint_id=cid, manifest_sha256='e'*64))
            rows.append(row)
        cleanup = dict(artifacts_removed=True, command=dict(machine_id=PRIMARY, checkpoints=pins))
        self.managed = dict(machine_id=PRIMARY, peer_id=PEER, stage='complete', completed=True, cycles=rows,
                            reservations_released=True, artifacts_removed=True, cleanup_receipt=cleanup,
                            same_ram_process_all_resumes=True, source_and_successor_exited=True, peer_preserved=True)
        self.snapshot = dict(managed_checkpoint=self.managed, workload=workload, log=SECRET)
        candidate = dict(managed_checkpoint=self.managed, checkpoint_io_reliability=workload, first_generation=1,
                         helper_exec_budget=budget, completed=True, deleted=True, source_images_unchanged=True,
                         reservations_released=True)
        self.result = dict(id=RUN, passed=True, cleanup_verified=True, linux_product_candidate=candidate, log=SECRET)

    def read(self, terminal=False):
        file, data = (self.report, self.result) if terminal else (self.progress, self.snapshot)
        file.write_text(json.dumps(data))
        return observer.observe(RUN, terminal, **self.args)

    def test_terminal_100_and_diagnostic(self):
        for total, expected in [(2, 'diagnostic_only'), (100, 'cycle_evidence_complete')]:
            self.fixture(total)
            self.assertEqual(self.read()['status'], 'progress')
            result = self.read(True)
            self.assertEqual(result['status'], expected)
            self.assertEqual(result['verified_cycles'], total)
            self.assertNotIn(SECRET, json.dumps(result))

    def test_optional_probe_measurements_preserve_legacy_summary(self):
        self.fixture()
        legacy = self.read(True)
        for cycle in self.managed['cycles']:
            cycle['verification_seconds'] = dict(
                incarnation=0, guest_sleep=0.25, counter=0.125, primary_markers=0.125,
                peer_boot=0.125, peer_markers=0.125, receipt=0.125, bookkeeping=0,
                strategy_after_resume=0.125)
        current = self.read(True)
        for row in (legacy, current):
            del row['observed_monotonic_ns']
        self.assertEqual(current, legacy)

    def test_verification_interval_shape_and_tolerance(self):
        self.fixture()
        row = self.managed['cycles'][0]
        probes = dict(incarnation=0, guest_sleep=1, counter=0, primary_markers=0,
                      peer_boot=0, peer_markers=0, receipt=0, bookkeeping=0, strategy_after_resume=0)
        row['verification_seconds'] = dict(probes, counter=0.5e-6)
        observer.check_verification_intervals([row])
        for bad in (None, [], dict(probes, extra=0), {k:v for k,v in probes.items() if k != 'receipt'},
                    dict(probes, counter=-0.5e-6), dict(probes, counter=False), dict(probes, guest_sleep=True),
                    dict(probes, counter=float('nan')), dict(probes, counter=float('inf')),
                    dict(probes, counter=10**400), dict(probes, counter=1e308, peer_boot=1e308)):
            row['verification_seconds'] = bad
            with self.subTest(bad=bad), self.assertRaises(observer.Gap):
                observer.check_verification_intervals([row])

    def test_progress_count_and_redaction(self):
        self.fixture()
        for i in range(960):
            (self.state / f'request-{i}').touch()
        (self.state / 'request-ignore.pending').touch()
        (self.state / SECRET).write_text(SECRET)
        result = self.read()
        self.assertEqual(result['requests'], 960)
        self.assertTrue(result['near_limit'])
        self.assertFalse(result['at_limit'])
        self.assertEqual(result['helper']['primary']['remaining'], 1024-19)
        self.assertNotIn(SECRET, json.dumps(result))
        self.assertNotIn(PRIMARY, json.dumps(result))
        for i in range(960, 1024):
            (self.state / f'request-{i}').touch()
        self.assertTrue(self.read()['at_limit'])

    def test_pending_collection_and_cleanup(self):
        self.fixture()
        self.managed.update(completed=False, stage='stop_and_checkpoint_delete')
        self.assertEqual(self.read()['verified_cycles'], 2)
        last = self.managed['cycles'][-1]
        del last['previous_collection'], last['free_bytes_after_collection']
        for stage in ('resume_2', 'collect_1'):
            self.managed.update(stage=stage)
            summary = self.read()
            self.assertEqual((summary['writer_cycles'], summary['verified_cycles']), (2, 1))
        self.managed.update(stage='cycle_verified')
        with self.assertRaises((KeyError, observer.Gap)):
            self.read()

    def test_gaps_and_regressions(self):
        for kind in ('gap', 'duplicate', 'generation', 'writer', 'time', 'ack', 'digest', 'ram', 'budget', 'memory', 'backing', 'alias'):
            with self.subTest(kind=kind):
                self.fixture()
                workload = self.snapshot['workload']
                writer = workload['cycles'][-1]
                row = self.managed['cycles'][-1]
                if kind == 'gap':
                    self.managed['cycles'].pop(0)
                elif kind == 'duplicate':
                    writer['cycle'] = 1
                elif kind == 'generation':
                    row['machine']['generation'] += 1
                elif kind == 'writer':
                    writer['before']['pid'] += 1
                elif kind == 'time':
                    writer['after'].update(unix_time=1, host_before=1, host_after=1)
                elif kind == 'ack':
                    writer['before'] = sample(2, True)
                elif kind == 'digest':
                    writer['after']['data_sha256'] = '0'*64
                elif kind == 'ram':
                    row['before']['value'] += 1
                elif kind == 'memory':
                    row['runtime_memory']['pid'] += 1
                elif kind == 'alias':
                    pair = row['current_backing']
                    pair['checkpoint-state.bin']['inode'] = pair['checkpoint-memory.bin']['inode']
                elif kind == 'backing':
                    row['current_backing']['checkpoint-memory.bin']['mode'] = 0o666
                elif kind == 'budget':
                    workload['helper_exec_budget']['owners'][PRIMARY]['remaining_helper'] -= 1
                with self.assertRaises(observer.Gap):
                    self.read(True)

    def test_disk_resume_chain_across_one_hundred_cycles(self):
        for kind in ('source_pid', 'source_ticks', 'source_command', 'source_owner', 'resume_operation',
                     'runtime_reused', 'process_reused', 'earlier_start', 'wrong_boot', 'wrong_node', 'wrong_generation', 'not_running'):
            with self.subTest(kind=kind):
                self.fixture(100)
                cycles = self.managed['cycles']
                row = cycles[49]
                source = row['source_exit']['runtime']
                machine, resumed = row['machine'], row['resume_runtime']
                if kind == 'source_pid':
                    source['pid'] += 1
                elif kind == 'source_ticks':
                    source['start_ticks'] = float(source['start_ticks'])
                elif kind == 'source_command':
                    source['command_sha256'] = 'f' * 64
                elif kind == 'source_owner':
                    cycles[0]['source_exit']['runtime']['operation_id'] = 'd' * 32
                elif kind == 'resume_operation':
                    machine['current_operation_id'] = 'f' * 32
                elif kind == 'runtime_reused':
                    old = cycles[0]['resume_runtime']['operation_id']
                    machine['current_operation_id'] = resumed['operation_id'] = old
                    cycles[50]['source_exit']['runtime']['operation_id'] = old
                elif kind == 'process_reused':
                    for sample_row in (resumed, row['runtime_memory'], cycles[50]['source_exit']['runtime']):
                        sample_row['pid'] = cycles[0]['resume_runtime']['pid']
                elif kind == 'earlier_start':
                    # Keep both observations and the next source consistent.
                    for sample_row in (resumed, row['runtime_memory'], cycles[50]['source_exit']['runtime']):
                        sample_row['start_ticks'] = source['start_ticks'] - 1
                elif kind == 'wrong_boot':
                    resumed['host_boot_id'] = cycles[50]['source_exit']['runtime']['host_boot_id'] = row['after']['boot_id']
                elif kind == 'wrong_node':
                    machine['node_id'] = 'elsewhere'
                elif kind == 'wrong_generation':
                    machine['node_generation_sha256'] = 'f' * 64
                elif kind == 'not_running':
                    machine['observed_state'] = 'stopped'
                for terminal in (False, True):
                    with self.assertRaises(observer.Gap):
                        self.read(terminal)

    def test_cleanup_refusals(self):
        for kind in ('passed', 'retained_for_recovery', 'cleanup_verified', 'reservations_released',
                     'artifacts_removed', 'backing_removed', 'checkpoint_id'):
            with self.subTest(kind=kind):
                self.fixture()
                if kind in ('passed', 'cleanup_verified', 'retained_for_recovery'):
                    self.result[kind] = kind == 'retained_for_recovery'
                elif kind == 'reservations_released':
                    self.managed[kind] = 1
                elif kind == 'artifacts_removed':
                    self.managed['cleanup_receipt'][kind] = False
                elif kind == 'backing_removed':
                    self.managed['cycles'][1]['previous_collection'][kind] = False
                else:
                    self.managed['cleanup_receipt']['command']['checkpoints'][0][kind] = PRIMARY
                with self.assertRaises(observer.Gap):
                    self.read(True)

    def test_backing_history_cannot_mix_verification_modes(self):
        self.fixture()
        old = self.read()
        self.assertEqual(old.pop('backing_check'), 'metadata')
        self.managed['backing_check'] = 'sha256-v1'
        for cycle in self.managed['cycles']:
            cycle['backing_rehashed'] = True
            cycle['timing_seconds']['backing_rehash'] = 1.0
        new, final = self.read(), self.read(True)
        self.assertEqual(final['backing_check'], 'sha256-v1')
        self.assertEqual(self.inspect([new, final])['status'], 'sampled_only')
        with self.assertRaises(observer.Gap):
            self.inspect([old, final])

    def test_archived_v1_and_mixed_history(self):
        self.fixture(legacy=True)
        rows = [self.read(), self.read(True)]
        for row in rows:
            self.assertEqual(row.pop('budget_version'), 1)
        self.assertEqual(self.inspect(rows)['status'], 'sampled_only')
        self.fixture()
        with self.assertRaises(observer.Gap):
            self.inspect([rows[0], self.read(True)])

    @staticmethod
    def inspect(rows):
        return observer.history(io.BytesIO('\n'.join(map(json.dumps, rows)).encode()))

    def test_receipt_history_allows_live_decrease_only_with_evidence(self):
        self.fixture()
        first = self.read()
        row = self.snapshot['workload']['helper_exec_budget']['owners'][PRIMARY]
        row.update(sequence=1, retired_count=5, live_intents=14, remaining_helper=1010,
                   command_sha256='e'*64, receipt_sha256='f'*64)
        second = self.read()
        last = self.read(True)
        self.assertEqual(self.inspect([first, second, last])['status'], 'sampled_only')
        self.assertNotIn('e'*64, json.dumps(second))
        for change in (dict(binding='1'*64), dict(proof='2'*64), dict(sequence=2, proof='3'*64),
                       dict(cumulative=18, observed=13, remaining=1011),
                       dict(retired=0, sequence=0, proof=None, observed=19, remaining=1005)):
            with self.subTest(change=change), self.assertRaises(observer.Gap):
                end = self.read(True)
                end['helper']['primary'].update(change)
                self.inspect([second, end])

    def test_receipt_budget_refusals(self):
        self.fixture()
        row = self.snapshot['workload']['helper_exec_budget']['owners'][PRIMARY]
        original = row.copy()
        for change in (dict(live_intents=18), dict(sequence=True), dict(retired_count=1),
                       dict(command_sha256='e'*64), dict(initial_live=1), dict(issued_requests=0),
                       dict(remaining_reserved=0), dict(capacity_wait_seconds=-1),
                       dict(sequence=1, retired_count=1, live_intents=18, remaining_helper=1006),
                       dict(cumulative_intents=0, issued_requests=0, live_intents=0, remaining_helper=1024,
                            remaining_reserved=48)):
            with self.subTest(change=change), self.assertRaises(observer.Gap):
                row.update(original | change)
                self.read(True)

    def test_history_gaps_and_regressions(self):
        self.fixture()
        rows = [self.read(), self.read(), self.read(True)]
        for index, row in enumerate(rows):
            row['observed_monotonic_ns'] = index * 4 * 3600 * 10**9

        def inspect_samples(samples):
            return observer.history(io.BytesIO('\n'.join(map(json.dumps, samples)).encode()))

        self.assertEqual(inspect_samples(rows)['status'], 'sampled_only')
        with self.assertRaises(observer.Gap):
            inspect_samples([rows[0], rows[2]])
        for change in (dict(boot='c'*64), dict(run='service-split-000000000000'),
                       dict(observed_monotonic_ns=0), dict(verified_cycles=1), dict(requests=1024)):
            with self.subTest(change=change), self.assertRaises(observer.Gap):
                inspect_samples([rows[0], rows[1] | change, rows[2]])

    def test_missing_or_unsafe_inputs_are_redacted(self):
        self.progress.write_text('{"log":"'+SECRET+'","log":true}')
        with self.assertRaises(observer.Gap):
            observer.observe(RUN, **self.args)
        self.progress.unlink()
        self.progress.symlink_to(self.state / SECRET)
        with self.assertRaises(OSError):
            observer.observe(RUN, **self.args)
        output = io.StringIO()
        with patch.object(observer, 'observe', side_effect=OSError(SECRET)), redirect_stdout(output), redirect_stderr(output):
            self.assertEqual(observer.main([RUN]), 2)
        self.assertEqual(json.loads(output.getvalue()), {'status': 'invalid_or_missing_evidence'})


if __name__ == '__main__':
    unittest.main()
