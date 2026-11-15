import tempfile
from pathlib import Path
import unittest
from prelaunch_refusal_fixture import cpu_fault, microcode_rows, no_launch
from test_checkpoint_ack_fixture import ArgumentTests
from service_split_smoke import response_limit


class PrelaunchFixtureTests(unittest.TestCase):
    def test_larger_status_bound_is_limited_to_checkpoint_get(self):
        path = '/v1/projects/' + 'a' * 32 + '/checkpoints/' + 'b' * 32
        self.assertEqual(response_limit(path, None, True), 2 << 20)
        for route, body, managed in ((path, {}, True), (path, None, False), (path + '/extra', None, True), (path + '?q=1', None, True), ('/v1/projects/' + 'a' * 32 + '/machines', None, True)):
            self.assertEqual(response_limit(route, body, managed), 65536)

    def test_cold_status_bound_and_mode_isolation(self):
        path = '/v1/projects/' + 'a' * 32 + '/machines/' + 'b' * 32 + '/checkpoint-cold-recover'
        self.assertEqual(response_limit(path, None, True), 2 << 20)
        for route, body, managed in ((path, {}, True), (path, None, False), (path + '/extra', None, True)):
            self.assertEqual(response_limit(route, body, managed), 65536)
        runner = ArgumentTests()
        flags = ['--checkpoint-cold-recovery', '--checkpoint-prelaunch-refusal', '--managed-checkpoint', '--runtime-install-policy', '--linux-product-candidate=/unused', '--snapshot-initrd=/unused/initrd']
        with self.assertRaisesRegex(RuntimeError, 'Wrong host or user'): runner.invoke(flags)
        with self.assertRaises(SystemExit): runner.invoke([x for x in flags if x != '--checkpoint-prelaunch-refusal'])

    def test_cpu_view_changes_only_recognized_microcode_rows(self):
        original = b'processor : 0\nvendor_id : GenuineIntel\nmicrocode : 0x17\nflags : vmx sse\n\nprocessor : 1\nmicrocode : 0x17\n'
        changed, count = cpu_fault(original)
        self.assertEqual(count, 2)
        self.assertEqual(changed, original.replace(b'0x17', b'0xffffffff'))
        self.assertEqual(microcode_rows(changed), [b'0xffffffff', b'0xffffffff'])
        for raw in (b'processor : 0\n', changed):
            with self.assertRaises(RuntimeError): cpu_fault(raw)

    def test_prepared_or_partial_resume_evidence_refuses_no_launch(self):
        with tempfile.TemporaryDirectory() as root:
            workspace = Path(root)
            operation = 'a' * 32
            no_launch(workspace, operation)
            for directory, suffix in (('persistent-checkpoints', '.resume-intent.json'), ('persistent-ownership', '.prepared.json'), ('persistent-ownership', '.launched.json')):
                path = workspace / directory / (operation + suffix)
                path.parent.mkdir(exist_ok=True)
                path.write_text('{}')
                with self.assertRaises(RuntimeError): no_launch(workspace, operation)
                path.unlink()
            path.symlink_to('/missing-owned-fixture')
            with self.assertRaises(RuntimeError): no_launch(workspace, operation)

    def test_mode_requires_isolated_fresh_managed_candidate(self):
        runner = ArgumentTests()
        flags = ['--checkpoint-prelaunch-refusal', '--managed-checkpoint', '--runtime-install-policy', '--linux-product-candidate=/unused', '--snapshot-initrd=/unused/initrd']
        with self.assertRaisesRegex(RuntimeError, 'Wrong host or user'): runner.invoke(flags)
        for extra in ('--checkpoint-dead-resume', '--checkpoint-file-io', '--preview-idle', '--idle-wake', '--checkpoint-resume-ack', '--file-stream'):
            with self.subTest(extra=extra), self.assertRaises(SystemExit): runner.invoke(flags + [extra])
        with self.assertRaises(SystemExit): runner.invoke(['--checkpoint-prelaunch-refusal'])

if __name__ == '__main__': unittest.main()
