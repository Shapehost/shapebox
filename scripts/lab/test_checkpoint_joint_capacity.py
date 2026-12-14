import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import checkpoint_joint_capacity as joint
from checkpoint_io_reliability_fixture import WRITER_SCRIPT, record


class JointCapacity(unittest.TestCase):
    def test_client_bound_matches_stream_upload(self):
        repo = Path(__file__).resolve().parents[2]
        contract = (repo / 'internal/guestfilestream/contract.go').read_text()
        uploader = (repo / 'cmd/shapebox/user_file_stream_io.go').read_text()
        self.assertRegex(contract, r'(?m)^\s*MaxFileBytes\s+int64\s*=\s*64\s*<<\s*20\s*$')
        self.assertIn('before.Size() > guestfilestream.MaxFileBytes', uploader)
        observation = joint.parse_probe('1 524288 4096\n2 262144 4096')
        self.assertGreater(joint.joint_limit(observation, observation, 64 << 20), 0)
        with self.assertRaisesRegex(ValueError, 'client size'):
            joint.joint_limit(observation, observation, (64 << 20) + 1)

    def test_guest_probe_shell_and_device_identity(self):
        stub = """fixture_stat() {
            case "$*" in
                '-L -c %d root') echo 10;;
                '-L -c %d data') echo 11;;
                '-L -c %d data/workspace') echo "$workspace_device";;
                '-f -c %a %S root') echo '524288 4096';;
                '-f -c %a %S data') echo '1048576 1024';;
                *) return 17;;
            esac
        }
        """
        def run(script, ok, device=11):
            command = script.replace('/usr/bin/stat', 'fixture_stat').replace('/var/lib', 'root').replace('/data', 'data')
            result = subprocess.run(['/bin/sh', '-c', stub + f'workspace_device={device}\n' + command],
                                    cwd=root, text=True, capture_output=True, timeout=5)
            if not ok:
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(result.stdout)
                return
            self.assertEqual(result.returncode, 0)
            sample = joint.parse_probe(result.stdout)
            self.assertEqual(sample['root'], dict(device=10, available_bytes=2 << 30, block_bytes=4096))
            self.assertEqual(sample['data'], dict(device=11, available_bytes=1 << 30, block_bytes=1024))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'root').mkdir()
            (root / 'data').mkdir()
            work = root / 'data/workspace'
            run(joint.BEFORE_PROBE_SCRIPT, True)
            run(joint.PROBE_SCRIPT, False)
            for script in (joint.BEFORE_PROBE_SCRIPT, joint.PROBE_SCRIPT):
                work.touch()
                run(script, False)
                work.unlink()
                for target in ('missing', '../root'):
                    work.symlink_to(target)
                    run(script, False)
                    work.unlink()
                work.mkdir()
                run(script, False, 10)
                run(script, True)
                work.rmdir()

    def test_reject_malformed_probe(self):
        ok = '10 0 4096\n11 42 2048'
        self.assertEqual(joint.parse_probe(ok)['root']['available_bytes'], 0)
        for bad in (None, b'', ok + '\n\n', ok + ' ', ok + '\n12 3 1024', ok[1:], ok.splitlines()[1],
                    ok.replace('11', '10'), ok.replace(' 0 ', ' -1 '), ok.replace(' 0 ', ' +1 '),
                    ok.replace('11', str(1 << 64)), ok.replace('42', str(1 << 52)),
                    ok.replace('4096', '1234'), ok.replace('42', '４２'), '1' * 129):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                joint.parse_probe(bad)

    def test_limit_recomputed_from_each_sample(self):
        # Three writer blocks fit two records, and two blocks fit only one.
        before = joint.parse_probe('1 40965 4096\n2 40966 4096')
        after = joint.parse_probe('1 40968 4096\n2 40965 4096')
        self.assertEqual(joint.joint_limit(before, before, 4096), 3)
        self.assertEqual(joint.joint_limit(before, after, 4096), 2)
        self.assertEqual(joint.joint_limit(after, before, 4096), 2)
        with self.assertRaises(ValueError):
            joint.joint_limit(before, after, 4097)
        with self.assertRaises(ValueError):
            joint.joint_limit(before, after, True)

    def test_reject_rebound_or_untrusted_snapshots(self):
        base = joint.parse_probe('1 50000 4096\n2 50000 4096')
        for bad in ({}, None, True, dict(base, extra=True), dict(base, data=base['root']),
                    dict(base, root=None), dict(base, root=dict(base['root'], device=True)),
                    dict(base, root=dict(base['root'], available_bytes=1 << 63)),
                    dict(base, data=dict(base['data'], extra=True)),
                    dict(base, data=dict(base['data'], available_bytes=(1 << 30) + 1)),
                    joint.parse_probe('1 50000 4096\n3 50000 4096'),
                    joint.parse_probe('1 25000 8192\n2 50000 4096')):
            for first, last in ((bad, base), (base, bad)):
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    joint.joint_limit(first, last, 42)

    def test_writer_actual_record_length(self):
        for sequence in (1, 100000, joint.MAX_RECORDS):
            self.assertEqual(len(record(sequence)), 4115)
        self.assertEqual(joint.MAX_RECORDS * joint.RECORD_BYTES, 1078722560)
        # A two-record run intentionally exits nonzero when the limit is reached.
        # Substitute sync to avoid syncing the host filesystem or requiring GNU sync.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env = dict(os.environ, AC_IO_ROOT_LOG=str(root / 'root'), AC_IO_DATA_LOG=str(root / 'data'),
                       AC_IO_MAX_RECORDS='2', AC_IO_CONTROL=str(root / 'control'))
            result = subprocess.run(['/bin/sh', '-c', 'sync() { :; }\n' + WRITER_SCRIPT],
                                    env=env, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 1)
            self.assertEqual((root / 'control.ack').read_text(), '2\n')
            for name in ('root', 'data'):
                self.assertEqual((root / name).read_bytes(), record(1) + record(2))

    def test_raw_disk_upper_bound(self):
        result = joint.estimate(2 << 30, 1 << 30, 4096, 4096, 8 << 20)
        self.assertEqual(result['root']['full_writer_required_bytes'], 1246494720)
        self.assertEqual(result['data']['full_writer_margin_bytes'], -181145600)
        self.assertEqual(result['joint_record_ceiling'], 218123)
        self.assertEqual(result['max_ack_with_one_record_left'], 218122)

    def test_limit_on_either_disk_and_partial_blocks(self):
        for root_block, data_block in [(1024, 4096), (65536, 2048)]:
            for n in (1, 2, 123, 12345, joint.MAX_RECORDS):
                size = n * 4115
                root = (160 << 20) + size + (-size % root_block)
                data = (160 << 20) + 3 * data_block + size + (-size % data_block)
                for r, d in ((root, data), (root - 1, data), (root, data - 1)):
                    result = joint.estimate(r, d, root_block, data_block, data_block + 1)
                    self.assertEqual(result['data']['upload_bytes'], 3 * data_block)
                    for key, available, block, fixed in [('root', r, root_block, 160 << 20),
                                                          ('data', d, data_block, (160 << 20) + 3 * data_block)]:
                        limit = result[key]['record_ceiling']
                        self.assertLessEqual(fixed + joint.allocated(limit * 4115, block), available)
                        if limit < joint.MAX_RECORDS:
                            self.assertGreater(fixed + joint.allocated((limit + 1) * 4115, block), available)
                    self.assertEqual(result['joint_record_ceiling'],
                                     min(result[key]['record_ceiling'] for key in ('root', 'data')))

    def test_empty_and_malformed_inputs(self):
        self.assertEqual(joint.estimate(0, 0, 4096, 4096, 1)['joint_record_ceiling'], 0)
        for index, values in enumerate(([-1, True], [1 << 63, 1.0], [0, 4095], [1024.0, False],
                                        [0, True, (64 << 20) + 1])):
            for value in values:
                args = [1 << 30, 1 << 30, 4096, 4096, 42]
                args[index] = value
                with self.subTest(index=index, value=value), self.assertRaises(ValueError):
                    joint.estimate(*args)

    def test_cli_boundary(self):
        args = ['--root-bytes', '1246494720', '--root-block', '4096',
                '--data-block', '4096', '--client-bytes', '8388608']
        for size, status in [(1254887424, 0), (1254887423, 1)]:
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(joint.main(args + ['--data-bytes', str(size)]), status)
            self.assertEqual(json.loads(out.getvalue())['data']['full_writer_margin_bytes'], -status)


if __name__ == '__main__':
    unittest.main()
