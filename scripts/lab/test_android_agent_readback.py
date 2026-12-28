"""Offline agent readback tests with tiny files and simulated Linux tools."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import android_agent_readback as tool  # noqa: E402


ROOT = b'synthetic root bytes'
AGENT = b'synthetic guest agent\x00\xff\n'
ROOT_SHA = hashlib.sha256(ROOT).hexdigest()
AGENT_SHA = hashlib.sha256(AGENT).hexdigest()


class AgentReadback(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name).resolve()
        self.root = self.directory / 'root.ext4'
        self.root.write_bytes(ROOT)
        self.root.chmod(0o600)
        self.mock('ROOT_BYTES', len(ROOT))
        self.unmounted = self.mock('require_unmounted')
        self.reader = self.mock('read_agent', return_value=AGENT_SHA)

    def mock(self, name, *args, **kwargs):
        changed = patch.object(tool, name, *args, **kwargs)
        self.addCleanup(changed.stop)
        return changed.start()

    def check(self, root_sha=ROOT_SHA, agent_sha=AGENT_SHA):
        return tool.readback(self.root, root_sha, agent_sha)

    def invoke(self):
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
            code = tool.main(['--root', str(self.root), '--root-sha256', ROOT_SHA, '--agent-sha256', AGENT_SHA])
        self.assertNotIn(str(self.directory), out.getvalue() + err.getvalue())
        return code, out.getvalue(), err.getvalue()

    def test_hashes_are_not_qualification(self):
        def read(fd):
            self.assertEqual(self.unmounted.call_count, 1)
            self.assertTrue(os.path.samestat(os.fstat(fd), self.root.stat()))
            return AGENT_SHA

        self.reader.side_effect = read
        code, out, err = self.invoke()
        self.assertEqual((code, err), (0, ''))
        self.assertEqual(json.loads(out), dict(root_sha256=ROOT_SHA, guest_agent_sha256=AGENT_SHA, qualified=False))
        self.assertEqual(self.unmounted.call_count, 2)
        self.reader.assert_called_once()
        self.assertEqual(self.root.read_bytes(), ROOT)
        self.assertEqual(list(self.directory.iterdir()), [self.root])

    def test_wrong_pins(self):
        for root, agent in [('a' * 64, AGENT_SHA), (ROOT_SHA.upper(), AGENT_SHA), (ROOT_SHA, AGENT_SHA[:-1])]:
            with self.subTest(root=root, agent=agent), self.assertRaises(tool.Refused):
                self.check(root, agent)
        self.reader.assert_not_called()
        with self.assertRaises(tool.Refused):
            self.check(agent_sha='b' * 64)
        self.reader.assert_called_once()

    def test_reject_wrong_size_and_links_before_debugfs(self):
        for data in (ROOT[:-1], ROOT + b'x'):
            self.root.write_bytes(data)
            with self.assertRaises(tool.Refused):
                self.check(root_sha=hashlib.sha256(data).hexdigest())
        self.root.write_bytes(ROOT)
        target = self.root.rename(self.directory / 'original')
        self.root.symlink_to(target)
        with self.assertRaises((tool.Refused, OSError)):
            self.check()
        self.root.unlink()
        os.link(target, self.root)
        with self.assertRaises(tool.Refused):
            self.check()
        self.reader.assert_not_called()

    def test_refuse_group_writable_root(self):
        self.root.chmod(0o620)
        with self.assertRaises(tool.Refused):
            self.check()
        self.reader.assert_not_called()

    def test_attachment_before_or_during_read(self):
        for count in (0, 1):
            with self.subTest(count=count):
                self.reader.reset_mock()
                self.unmounted.side_effect = [None] * count + [tool.Refused('attached')]
                with self.assertRaises(tool.Refused):
                    self.check()
                self.assertEqual(self.reader.call_count, count)

    def test_root_changed_during_agent_read(self):
        def replace(fd):
            self.root.rename(self.directory / 'original')
            self.root.write_bytes(ROOT)
            self.root.chmod(0o600)
            return AGENT_SHA

        def mutate(fd):
            self.root.write_bytes(b'X' + ROOT[1:])
            os.utime(self.root, (1, 1))
            return AGENT_SHA

        for action in (replace, mutate):
            with self.subTest(action=action.__name__):
                self.reader.reset_mock()
                self.reader.side_effect = action
                with self.assertRaises(tool.Refused):
                    self.check()
                self.reader.assert_called_once()

    def test_command_error_is_redacted(self):
        self.reader.side_effect = OSError(str(self.directory))
        code, out, err = self.invoke()
        self.assertEqual((code, out), (2, ''))
        self.assertTrue(err)


class LoopDevices(unittest.TestCase):
    def test_check_aliases_and_unbound_devices(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp).resolve()
            disk = directory / 'image with spaces'
            disk.write_bytes(ROOT)
            alias = directory / 'alias'
            alias.symlink_to(disk)
            other = directory / 'unrelated'
            other.touch()
            devices = directory / 'block'
            backing = devices / 'loop12' / 'loop' / 'backing_file'
            backing.parent.mkdir(parents=True)
            with patch.object(tool, 'SYS_BLOCK', devices):
                tool.require_unmounted(disk)
                backing.write_text(str(other) + '\n')
                tool.require_unmounted(disk)
                for path in (disk, alias):
                    backing.write_text(str(path) + '\n')
                    with self.subTest(path=path), self.assertRaises(tool.Refused):
                        tool.require_unmounted(disk)


class AgentCommand(unittest.TestCase):
    def simulate(self, output=AGENT, diagnostic=b'debugfs 1.47.0 (5-Feb-2023)\n', status=0):
        # Give the selector real pipe ends but never run debugfs. Only the
        # tiny fixture and the synthetic response cross the process boundary.
        popen = subprocess.Popen
        with tempfile.TemporaryFile() as root:
            fd = root.fileno()

            def command(argv, **kwargs):
                self.assertEqual(argv, [tool.DEBUGFS, '-R', 'cat /usr/local/bin/guest-agent', f'/proc/self/fd/{fd}'])
                self.assertEqual(kwargs['pass_fds'], (fd,))
                self.assertEqual(kwargs['stdin'], subprocess.DEVNULL)
                self.assertEqual(kwargs['env'], {'LC_ALL': 'C'})
                self.assertFalse(kwargs.get('shell'))
                script = (f'import os\nos.fstat({fd})\nos.write(1, {output!r})\n'
                          f'os.write(2, {diagnostic!r})\nraise SystemExit({status})')
                return popen([sys.executable, '-IB', '-c', script], **kwargs)

            with patch.object(tool.subprocess, 'Popen', side_effect=command) as launch:
                digest = tool.read_agent(fd)
            launch.assert_called_once()
            return digest

    def test_hash_exact_binary_output(self):
        self.assertEqual(self.simulate(), AGENT_SHA)

    def test_bounded_streams(self):
        with patch.object(tool, 'MAX_AGENT_BYTES', len(AGENT)):
            self.assertEqual(self.simulate(), AGENT_SHA)
            with self.assertRaises(tool.Refused):
                self.simulate(output=AGENT + b'x')
        with self.assertRaises(tool.Refused):
            self.simulate(diagnostic=b'x' * 129)

    def test_no_result_on_empty_output_diagnostics_or_failure(self):
        for fault in ({'output': b''}, {'status': 1}, {'diagnostic': b''},
                      {'diagnostic': b'debugfs 1.47.0 (5-Feb-2023)\nread failed\n'}):
            with self.subTest(fault=fault), self.assertRaises(tool.Refused):
                self.simulate(**fault)


if __name__ == '__main__':
    unittest.main()
