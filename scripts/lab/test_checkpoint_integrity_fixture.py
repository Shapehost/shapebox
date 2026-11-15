import hashlib
import os
from pathlib import Path
import tempfile
import unittest

from checkpoint_integrity_fixture import corrupt_original, inode_record
from test_checkpoint_ack_fixture import ArgumentTests


class IntegrityFaultTests(unittest.TestCase):
    def test_exact_in_place_fault_and_other_files_preserved(self):
        for name in ('memory.bin', 'state.bin'):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / name
                original = b'original checkpoint execution bytes'
                path.write_bytes(original)
                path.chmod(0o600)
                other = Path(tmp) / 'data.ext4'
                other.write_bytes(b'paired disk marker')
                expected = inode_record(path.stat())
                evidence = corrupt_original(path, expected, hashlib.sha256(original).hexdigest())
                self.assertEqual(inode_record(path.stat()), expected)
                changed = path.read_bytes()
                self.assertEqual(sum(a != b for a, b in zip(original, changed)), 1)
                self.assertEqual(hashlib.sha256(changed).hexdigest(), evidence['observed_sha256'])
                self.assertEqual(other.read_bytes(), b'paired disk marker')

    def test_unproven_or_changed_original_refused_without_mutation(self):
        for kind in ('hash', 'inode', 'size', 'mode', 'hardlink', 'symlink', 'disk'):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / ('root.ext4' if kind == 'disk' else 'memory.bin')
                original = b'protected original'
                path.write_bytes(original)
                path.chmod(0o600)
                expected = inode_record(path.stat())
                digest = hashlib.sha256(original).hexdigest()
                if kind == 'hash': digest = '0' * 64
                if kind == 'inode': expected['inode'] += 1
                if kind == 'size': expected['bytes'] += 1
                if kind == 'mode': path.chmod(0o644)
                if kind == 'hardlink': os.link(path, Path(tmp) / 'other')
                target = path
                if kind == 'symlink':
                    target = Path(tmp) / 'target'
                    path.rename(target)
                    path.symlink_to(target)
                with self.assertRaises((RuntimeError, OSError)):
                    corrupt_original(path, expected, digest)
                self.assertEqual(target.read_bytes(), original)

    def test_isolated_mode_requires_full_chain(self):
        flags = ['--checkpoint-integrity-recovery=memory', '--checkpoint-cold-recovery',
                 '--checkpoint-prelaunch-refusal', '--managed-checkpoint', '--runtime-install-policy',
                 '--linux-product-candidate=/unused', '--snapshot-initrd=/unused/initrd']
        runner = ArgumentTests()
        with self.assertRaisesRegex(RuntimeError, 'Wrong host or user'):
            runner.invoke(flags)
        for omitted in flags[1:]:
            with self.subTest(omitted=omitted), self.assertRaises(SystemExit):
                runner.invoke([f for f in flags if f != omitted])
        for extra in ('--checkpoint-cold-lifecycle', '--checkpoint-cold-disposal', '--checkpoint-cold-launch-recovery'):
            with self.subTest(extra=extra), self.assertRaises(SystemExit):
                runner.invoke(flags + [extra])


if __name__ == '__main__':
    unittest.main()
