import base64
import contextlib
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

import checkpoint_disk_cycle_launcher as launcher

VM = 'agents-cloud-m0-02'
ROOT = '/opt/agents-cloud-lab/disk-cycles-fixture'
CANDIDATE = '/var/lib/agents-cloud/linux-images/candidate-abc12345'
RUN = 'service-split-' + 'a' * 12
COMMIT = 'b' * 40


def report(count=100, *, legacy=False):
    from test_checkpoint_disk_progress import DiskProgressTests
    fixture = DiskProgressTests()
    with tempfile.TemporaryDirectory() as work:
        fixture.base = Path(work)
        fixture.fixture(count, legacy=legacy)
    fixture.managed['backing_check'] = 'sha256-v1'
    for cycle in fixture.managed['cycles']:
        cycle['backing_rehashed'] = True
        cycle['timing_seconds']['backing_rehash'] = 1.0
    return dict(fixture.result, id=RUN, binary_sha256={'shapebox': 'abc'})


class LauncherTests(unittest.TestCase):
    def test_disk_fixture_retries_only_explicit_lifecycle_rollback(self):
        import linux_product_fixture as fixture
        from checkpoint_retirement_admission import ENVELOPE

        # Stop the real disk-only configuration before any lab setup.
        progress = {}
        request = Mock(side_effect=[(409, ENVELOPE), (202, {}), (409, {'error': 'conflict'})])
        with patch.object(fixture, 'checkpoint_lifecycle_admission', side_effect=StopIteration) as setup:
            with self.assertRaises(StopIteration):
                fixture.run(managed_checkpoint=True, checkpoint_io_reliability=True,
                            checkpoint_io_cycles=100, request=request, progress=progress,
                            provenance=dict(shape=fixture.SHAPE, shape_sha256=fixture.SHAPE_SHA),
                            work=None, fixture=None, command=None, vmctl=None, origin=None,
                            password=None, ca_file=None, sql=None)
        wrapped, retry = fixture.checkpoint_lifecycle_admission(*setup.call_args.args, **setup.call_args.kwargs)
        path = '/v1/projects/' + 'a'*32 + '/machines/' + 'b'*32 + '/stop'
        pending = subprocess.CompletedProcess([], 75, b'', json.dumps(ENVELOPE).encode())
        success = subprocess.CompletedProcess([], 0, b'{}', b'')
        suspend = Mock(side_effect=[pending, success])
        with patch('checkpoint_retirement_admission.time.sleep'):
            self.assertIs(retry(suspend, 'suspend'), success)
            self.assertEqual(wrapped(path, {'key': 'same'})[0], 202)
            self.assertEqual(request.call_args_list[0], request.call_args_list[1])
            self.assertEqual(wrapped(path, {'key': 'other'})[0], 409)
            guest_exec = Mock(side_effect=[pending])
            self.assertIs(retry(guest_exec, 'exec'), pending)
            ambiguous = Mock(side_effect=[TimeoutError])
            with self.assertRaises(TimeoutError):
                retry(ambiguous, 'resume')
        self.assertEqual(progress['retirement_admission']['not_admitted_retries'], 2)

    def test_disposable_database(self):
        for suffix in ('', '?sslmode=disable'):
            url = 'postgres://127.0.0.1:5432/fixture' + suffix
            self.assertEqual(launcher.lab_database(('export URL=' + url).encode(), 'URL', '/fixture'), url)
        for suffix in ('other/fixture', 'localhost:5543/fixture', 'localhost/live',
                       'localhost/fixture?host=other', 'localhost/fixture?sslmode=disable&host=other'):
            with self.assertRaises(ValueError):
                launcher.lab_database(('URL=postgres://' + suffix).encode(), 'URL', '/fixture')

    def test_exact_arguments_and_lab(self):
        args = [ROOT, CANDIDATE, ROOT + '/initrd', 'a' * 64, COMMIT, 100, VM, launcher.LABS[VM]]
        payload = launcher.guest_command(*args)
        compile(payload['arguments']['arg'][3], '<disk guest>', 'exec')
        self.assertEqual(payload['arguments']['arg'][-1], '100')
        self.assertNotIn('--checkpoint-network', launcher.GUEST)
        for i, bad in [(0, '/tmp/x'), (1, '/var/../tmp'), (2, '/tmp/initrd'), (3, 'a' * 63),
                       (4, 'b' * 41), (5, True), (5, 3), (6, 'agents-cloud-m0-01'), (7, 'x')]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                launcher.guest_command(*args[:i], bad, *args[i + 1:])

    def test_missing_writer_proof(self):
        row = report(2)
        del row['linux_product_candidate']['checkpoint_io_reliability']
        with self.assertRaisesRegex(ValueError, 'writer evidence'):
            launcher.validate_result(row, row, 2, row['binary_sha256'])

    def test_new_launch_rejects_archived_budget(self):
        row = report(2, legacy=True)
        with self.assertRaisesRegex(ValueError, 'writer evidence'):
            launcher.validate_result(row, row, 2, row['binary_sha256'])

    def test_new_launch_requires_every_backing_check(self):
        for kind in ('old', 'partial', 'integer', 'negative'):
            row = report(2)
            managed = row['linux_product_candidate']['managed_checkpoint']
            if kind == 'old':
                del managed['backing_check']
                for cycle in managed['cycles']:
                    del cycle['backing_rehashed'], cycle['timing_seconds']['backing_rehash']
            elif kind == 'partial':
                del managed['cycles'][0]['backing_rehashed']
            elif kind == 'integer':
                managed['cycles'][1]['backing_rehashed'] = 1
            else:
                managed['cycles'][1]['timing_seconds']['backing_rehash'] = -1
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                launcher.validate_result(row, row, 2, row['binary_sha256'])

    def test_exact_outcome(self):
        for count in (2, 100):
            row = report(count)
            value = launcher.validate_result(row, row, count, row['binary_sha256'])
            self.assertEqual(value['checkpoint_disk_cycles'], count)
        for key in ('completed', 'reservations_released', 'same_ram_process_all_resumes',
                    'artifacts_removed', 'cycles', 'passed', 'cleanup_verified', 'binary_sha256', 'network'):
            row = report()
            if key == 'network':
                row['linux_product_candidate']['checkpoint_network'] = {}
            elif key in row:
                row[key] = 1
            else:
                row['linux_product_candidate']['managed_checkpoint'][key] = 1
            with self.subTest(key=key), self.assertRaises(ValueError):
                launcher.validate_result(report(), row, 100, report()['binary_sha256'])
        with self.assertRaises(ValueError):
            launcher.validate_result(report(), report(2), 100, report()['binary_sha256'])

    def test_observe_never_relays_guest_details(self):
        summary = launcher.validate_result(report(), report(), 100, report()['binary_sha256'])
        out = base64.b64encode(json.dumps(summary).encode()).decode()
        for change in ({}, {'exitcode': 1}, {'err-data': 'secret'}, {'out-truncated': True},
                       {'out-data': base64.b64encode(json.dumps(dict(summary, extra='secret')).encode())}):
            with tempfile.TemporaryDirectory() as d:
                row = dict(exited=True, exitcode=0, **{'out-data': out})
                row.update(change)
                rows = iter([{'exited': False}, row])
                with self.assertRaises(ValueError) if change else contextlib.nullcontext():
                    result = launcher.observe(lambda _: next(rows), {'pid': 1}, Path(d), 10, 100, sleep=lambda _: None)
                    self.assertEqual(result, summary)
                self.assertNotIn('secret', (Path(d) / 'terminal.json').read_text())

    def test_uncertain_launch_no_retry(self):
        with tempfile.TemporaryDirectory() as d:
            state = Path(d) / 'launch'
            args = ['launcher', '--parent-ssh-target', 'fake', '--lab-vm', VM, '--lab-vm-uuid', launcher.LABS[VM],
                    '--bundle', ROOT, '--candidate', CANDIDATE, '--snapshot-initrd', ROOT + '/initrd',
                    '--source-manifest-sha256', 'a' * 64, '--source-commit', COMMIT,
                    '--state-directory', str(state), '--cycles', '100']
            with patch.object(sys, 'argv', args), patch.object(launcher.SSHReader, 'warm',
                    return_value=contextlib.nullcontext()), patch.object(subprocess, 'check_output',
                    side_effect=TimeoutError) as send:
                with self.assertRaises(SystemExit):
                    launcher.main()
                with self.assertRaises(FileExistsError):
                    launcher.main()
                self.assertEqual(send.call_count, 1)
                self.assertTrue(json.loads((state / 'observation-failure.json').read_text())['may_be_live'])


@unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0, 'root-owned Linux bundle required')
class BundleTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir='/root')
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.root = self.base / 'bundle'
        self.root.mkdir(mode=0o700)
        (self.root / 'bin').mkdir()
        (self.root / 'initrd').write_bytes(b'initrd')
        self.lab = self.root / 'scripts/lab'
        self.lab.mkdir(parents=True)
        for name in ('desktop_fixture', 'browser_machine_fixture', 'managed_forwarding_reboot',
                     'lab_identity', 'network', 'boot_smoke', 'local_helper_smoke', 'runtime_ownership_fixture',
                     'runtime_install_fixture', 'paired_snapshot_fixture', 'checkpoint_io_reliability_fixture',
                     'checkpoint_exec_budget', 'cli_failure_evidence', 'failure_cp_summary', 'managed_smoke', 'managed_checkpoint_fixture', 'linux_product_fixture'):
            (self.lab / (name + '.py')).write_text('# fixture')
        for module in ('linux_product_fixture', 'checkpoint_exec_retirement_budget', 'checkpoint_retirement_admission'):
            source = Path(__file__).with_name(module + '.py')
            (self.lab / source.name).write_bytes(source.read_bytes())
        observer = Path(__file__).with_name('checkpoint_disk_progress.py')
        (self.lab / observer.name).write_bytes(observer.read_bytes())
        self.smoke = self.lab / 'service_split_smoke.py'
        self.smoke.write_text("""PATHS = ('shapebox', 'shapebox-node.service', 'shapebox-helper.service', '/opt/shapebox-services',
         '/etc/shapebox-services', '/var/lib/shapebox-node', '/run/shapebox-helper/helper.sock')
import json, os, sys
TEST_DATABASE_ENV = 'TEST_FIXTURE_URL'
TEST_DATABASE_PATH = '/fixture'
def main():
    os.write(2, b'secret stderr')
    print('private output')
    if sys.argv[1:] != ['--runtime-install-policy', '--linux-product-candidate', str(BIN.parent.parent),
                        '--managed-checkpoint', '--checkpoint-io-reliability', '--checkpoint-io-cycles',
                        '100', '--snapshot-initrd', str(BIN.parent / 'initrd')]:
        raise RuntimeError()
    (BIN.parent.parent / 'next').rename(BIN.parent.parent / 'service-split-aaaaaaaaaaaa')
    print(json.dumps(dict(id='service-split-aaaaaaaaaaaa', passed=True, cleanup_verified=True)))
""")
        entries = []
        result = report()
        result['binary_sha256'] = {}
        for name in ('shapebox', 'node-agent', 'control-plane', 'guest-agent'):
            path = self.root / 'bin' / name
            path.write_text(name)
            path.chmod(0o755)
            sha = hashlib.sha256(name.encode()).hexdigest()
            entries.append(dict(path='bin/' + name, size=len(name), sha256=sha, mode=0o755))
            if name != 'guest-agent':
                result['binary_sha256'][name] = sha
        (self.root / 'release-manifest.json').write_text(json.dumps(dict(
            format=4, product='shapebox', source_commit=COMMIT, os='linux', arch='amd64', files=entries)))
        (self.base / 'build-manifest.json').write_text('{}')
        (self.base / 'guest-agent').write_text('guest-agent')
        (self.base / 'SHA256SUMS').write_text('fixture')
        (self.root / 'candidate-sha256.json').write_text(json.dumps({
            name: hashlib.sha256((self.base / name).read_bytes()).hexdigest()
            for name in ('build-manifest.json', 'SHA256SUMS')}))
        (self.base / "next").mkdir()
        (self.base / "next" / 'result.json').write_text(json.dumps(result))

    def inventory(self):
        path = self.root / 'source-sha256.json'
        path.write_text(json.dumps({str(p.relative_to(self.root)): hashlib.sha256(p.read_bytes()).hexdigest()
                                    for p in self.root.rglob('*') if p.is_file() and p != path}))
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def test_legacy_fixture_or_missing_receipt_module(self):
        (self.lab / 'linux_product_fixture.py').write_text('budget = HelperExecBudget()')
        with self.assertRaisesRegex(ValueError, 'Receipt-aware'):
            launcher.verify_bundle(self.root, self.root / 'initrd', self.inventory(), COMMIT)
        (self.lab / 'checkpoint_exec_retirement_budget.py').unlink()
        with self.assertRaisesRegex(ValueError, 'Missing bundle input'):
            launcher.verify_bundle(self.root, self.root / 'initrd', self.inventory(), COMMIT)

    def test_missing_retirement_admission(self):
        (self.lab / 'linux_product_fixture.py').write_text('budget = DiskHelperExecBudget()')
        with self.assertRaisesRegex(ValueError, 'Retirement admission handling'):
            launcher.verify_bundle(self.root, self.root / 'initrd', self.inventory(), COMMIT)
        (self.lab / 'checkpoint_retirement_admission.py').unlink()
        with self.assertRaisesRegex(ValueError, 'Missing bundle input'):
            launcher.verify_bundle(self.root, self.root / 'initrd', self.inventory(), COMMIT)

    def test_candidate_pin(self):
        launcher.verify_candidate(self.root, self.base)
        (self.base / 'SHA256SUMS').write_text('different')
        with self.assertRaisesRegex(ValueError, 'pin mismatch'):
            launcher.verify_candidate(self.root, self.base)

    def test_changed_incomplete_or_legacy_bundle(self):
        def verify(pin, commit=COMMIT):
            launcher.verify_bundle(self.root, self.root / 'initrd', pin, commit)
        pin = self.inventory()
        verify(pin)
        original = self.smoke.read_bytes()
        self.smoke.write_bytes(Path(__file__).with_name('service_split_smoke.py').read_bytes())
        verify(self.inventory())
        self.smoke.write_bytes(original + b"\nlegacy='agents-cloud-node.service'\n")
        with self.assertRaisesRegex(ValueError, 'Legacy fixture'):
            verify(self.inventory())
        self.smoke.write_bytes(original)
        pin = self.inventory()
        with self.assertRaises(ValueError):
            verify(pin, 'c' * 40)
        other = self.root / 'unexpected'
        other.write_text('unlisted')
        with self.assertRaises(ValueError):
            verify(pin)
        other.unlink()
        (self.lab / 'managed_smoke.py').write_text("helper='agents-cloud-helper.service'")
        with self.assertRaises(ValueError):
            verify(pin)
        with self.assertRaisesRegex(ValueError, 'Legacy fixture'):
            verify(self.inventory())
        (self.lab / 'managed_smoke.py').write_text('# fixture')
        (self.root / 'bin/shapebox').write_text('legacy')
        with self.assertRaisesRegex(ValueError, 'Wrong binary'):
            verify(self.inventory())
        (self.root / 'initrd').unlink()
        (self.root / 'initrd').symlink_to(self.smoke)
        with self.assertRaises(ValueError):
            verify(self.inventory())

    def test_embedded_fixture_redaction_and_rehash(self):
        program = launcher.GUEST.split('\ntry:\n    guest()')[0] + """
output = os.dup(1)
root = Path(sys.argv[1])
real_read = read_owned
def read_owned(path, *args, **kwargs):
    if path.name == 'postgres-test.env':
        return b'TEST_FIXTURE_URL=postgres://localhost/fixture'
    return real_read(path, *args, **kwargs)
result = run_fixture(root, root.parent, root / 'initrd', 100, sys.argv[2], sys.argv[3], root.parent)
os.write(output, json.dumps(result).encode())
"""
        def run():
            return subprocess.run([sys.executable, '-I', '-B', '-c', program, str(self.root),
                                   self.inventory(), COMMIT], capture_output=True, timeout=10)
        value = run()
        self.assertEqual(value.returncode, 0, value.stderr)
        self.assertEqual(value.stderr, b'')
        self.assertEqual(json.loads(value.stdout)['checkpoint_disk_cycles'], 100)
        (self.base / RUN).rename(self.base / 'next')
        self.smoke.write_text(self.smoke.read_text() + "    (BIN.parent / 'initrd').write_text('changed')\n")
        value = run()
        self.assertNotEqual(value.returncode, 0)
        self.assertEqual(value.stdout + value.stderr, b'')


if __name__ == '__main__':
    unittest.main()
