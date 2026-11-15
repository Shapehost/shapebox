import unittest
from cold_disposal_fault import mount_rows
from test_checkpoint_ack_fixture import ArgumentTests


class ColdDisposalFixtureTests(unittest.TestCase):
    def test_private_namespace_can_still_contain_shared_mount(self):
        raw = '91 22 8:16 / /var/lib/agents-cloud rw shared:9 master:2 - xfs /dev/vdb rw\n92 91 8:16 /fault /var/lib/agents-cloud/data.ext4 rw - xfs /dev/vdb rw\n'
        rows = mount_rows(raw)
        self.assertTrue(rows[0]['shared'])
        self.assertFalse(rows[1]['shared'])
        self.assertEqual(rows[1]['path'], '/var/lib/agents-cloud/data.ext4')
        self.assertEqual(rows[0]['id'], 91)
        with self.assertRaises(RuntimeError):
            mount_rows('91 22 invalid')

    def test_disposal_mode_requires_full_isolated_cold_chain(self):
        runner = ArgumentTests()
        flags = ['--checkpoint-cold-disposal', '--checkpoint-cold-recovery', '--checkpoint-prelaunch-refusal', '--managed-checkpoint', '--runtime-install-policy', '--linux-product-candidate=/unused', '--snapshot-initrd=/unused/initrd']
        with self.assertRaisesRegex(RuntimeError, 'Wrong host or user'):
            runner.invoke(flags)
        for required in ('--checkpoint-cold-recovery', '--checkpoint-prelaunch-refusal', '--managed-checkpoint', '--runtime-install-policy'):
            with self.subTest(required=required), self.assertRaises(SystemExit):
                runner.invoke([v for v in flags if v != required])
        for extra in ('--checkpoint-dead-resume', '--checkpoint-file-io', '--preview-idle', '--file-stream'):
            with self.subTest(extra=extra), self.assertRaises(SystemExit):
                runner.invoke(flags + [extra])

if __name__ == '__main__':
    unittest.main()
