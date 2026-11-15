import unittest
from cold_lifecycle_fixture import successor
from test_checkpoint_ack_fixture import ArgumentTests


class ColdLifecycleTests(unittest.TestCase):
    def test_successor_rejects_generation_reset_and_reused_assignment_or_operation(self):
        before = dict(generation=3, assignment_id='a', current_operation_id='b')
        after = dict(generation=4, assignment_id='c', current_operation_id='d')
        successor(before, after)
        for key, value in [('generation', 2), ('generation', 5), ('assignment_id', 'a'), ('current_operation_id', 'b')]:
            with self.subTest(key=key, value=value), self.assertRaises(RuntimeError):
                successor(before, dict(after, **{key: value}))

    def test_lifecycle_requires_isolated_chain_and_excludes_fault_modes(self):
        runner = ArgumentTests()
        flags = ['--checkpoint-cold-lifecycle', '--checkpoint-cold-recovery', '--checkpoint-prelaunch-refusal', '--managed-checkpoint', '--runtime-install-policy', '--linux-product-candidate=/unused', '--snapshot-initrd=/unused/initrd']
        with self.assertRaisesRegex(RuntimeError, 'Wrong host or user'):
            runner.invoke(flags)
        for omitted in flags[1:]:
            with self.subTest(omitted=omitted), self.assertRaises(SystemExit):
                runner.invoke([v for v in flags if v != omitted])
        for extra in ('--checkpoint-cold-launch-recovery', '--checkpoint-cold-disposal', '--checkpoint-dead-resume', '--checkpoint-file-io'):
            with self.subTest(extra=extra), self.assertRaises(SystemExit):
                runner.invoke(flags + [extra])


if __name__ == '__main__':
    unittest.main()
