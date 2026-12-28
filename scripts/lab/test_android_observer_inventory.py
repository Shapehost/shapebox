"""Offline observer packaging checks. No observer or staged module runs."""
import ast
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch


LAB = Path(__file__).resolve().parent
sys.path.insert(0, str(LAB))
import android_observer_inventory as tool  # noqa: E402


REV = 'a1' * 20


def digest(data):
    return hashlib.sha256(data).hexdigest()


class ObserverInventory(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.stage = Path(tmp.name).resolve() / 'observer'
        self.stage.mkdir()
        self.addCleanup(self.stage.chmod, 0o700)
        self.data = {name: ('raise RuntimeError(' + repr(name) + ')\n').encode() for name in tool.FILES}
        for name, data in self.data.items():
            path = self.stage / name
            path.write_bytes(data)
            path.chmod(0o400)
        self.stage.chmod(0o500)
        expected = dict(version=1, rev=REV, files={name: dict(bytes=len(data), sha256=digest(data))
                                                    for name, data in self.data.items()})
        self.raw = (json.dumps(expected, sort_keys=True, separators=(',', ':')) + '\n').encode()
        self.pin = digest(self.raw)
        self.args = ['--rev', REV, '--stage', str(self.stage), '--inventory-sha256', self.pin]

    def invoke(self, args, expected):
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(tool.main(args), expected)
        self.assertEqual(out.getvalue(), '')
        self.assertEqual(err.getvalue(), 'Android observer inventory refused\n' if expected else '')

    def test_committed_inventory_and_silent_replay(self):
        def read(cmd, **kwargs):
            if cmd[2] == 'ls-tree':
                self.assertEqual(cmd[3:6], ['-l', REV, '--'])
                n = len(self.data[cmd[6].split('/')[-1]])
                entry = f'100644 blob {REV} {n}\t{cmd[6]}\n'
                return tool.subprocess.CompletedProcess(cmd, 0, entry.encode())
            if cmd[3] == '-t':
                self.assertEqual(cmd[4], REV)
                return tool.subprocess.CompletedProcess(cmd, 0, b'commit\n')
            self.assertEqual(cmd[:4], ['git', '--no-replace-objects', 'cat-file', 'blob'])
            self.assertTrue(cmd[4].startswith(REV + ':scripts/lab/'))
            return tool.subprocess.CompletedProcess(cmd, 0, self.data[cmd[4].split('/')[-1]])

        with patch.object(tool.subprocess, 'run', side_effect=read):
            self.assertEqual(tool.source(REV), self.raw)
        with patch.object(tool.subprocess, 'run', return_value=tool.subprocess.CompletedProcess([], 0, b'tree\n')):
            with self.assertRaises(ValueError):
                tool.source(REV)
        self.invoke(self.args, 0)
        self.invoke(['--rev', 'b' * 40, *self.args[2:]], 2)
        self.invoke(self.args[:-1] + ['0' * 64], 2)
        self.invoke(self.args[:-2], 2)
        self.invoke(self.args[:2] + self.args[-2:], 2)

    def test_source_refuses_link_or_oversize_before_blob_read(self):
        for mode, size in [('120000', 16), ('100644', tool.LIMIT + 1)]:
            entry = f'{mode} blob {REV} {size}\tscripts/lab/{tool.FILES[0]}\n'
            responses = [tool.subprocess.CompletedProcess([], 0, body) for body in (b'commit\n', entry.encode())]
            with patch.object(tool.subprocess, 'run', side_effect=responses):
                with self.assertRaises(ValueError):
                    tool.source(REV)

    def test_observer_import_closure(self):
        # The observer imports inside runtime() and readiness(). For its
        # dependencies only module-level imports run on this read-only path.
        pending, seen = ['android_acceptance_observer.py'], set()
        while pending:
            name = pending.pop()
            if name in seen:
                continue
            seen.add(name)
            tree = ast.parse((LAB / name).read_bytes())
            nodes = ast.walk(tree) if name == 'android_acceptance_observer.py' else tree.body
            for node in nodes:
                if isinstance(node, ast.ImportFrom):
                    modules = [node.module]
                elif isinstance(node, ast.Import):
                    modules = [item.name for item in node.names]
                else:
                    continue
                for module in modules:
                    local = module + '.py'
                    if (LAB / local).is_file():
                        pending.append(local)
        self.assertIn('network.py', seen)
        self.assertEqual(seen, set(tool.FILES))

    def test_changed_or_extra_sources(self):
        target = self.stage / 'network.py'
        target.chmod(0o600)
        self.invoke(self.args, 2)
        target.write_bytes(b'changed')
        target.chmod(0o400)
        self.invoke(self.args, 2)
        self.stage.chmod(0o700)
        target.unlink()
        self.stage.chmod(0o500)
        self.invoke(self.args, 2)
        self.stage.chmod(0o700)
        target.write_bytes(self.data[target.name])
        target.chmod(0o400)
        self.invoke(self.args, 2)
        (self.stage / '__pycache__').mkdir()
        self.stage.chmod(0o500)
        self.invoke(self.args, 2)

    def test_links_and_oversize(self):
        alias = self.stage.parent / 'alias'
        alias.symlink_to(self.stage)
        with self.assertRaises(ValueError):
            tool.verify(alias, REV, self.pin)
        self.stage.chmod(0o700)
        path = self.stage / 'boot_smoke.py'
        saved = path.rename(self.stage.parent / 'saved')
        path.symlink_to(saved)
        self.stage.chmod(0o500)
        self.invoke(self.args, 2)
        self.stage.chmod(0o700)
        path.unlink()
        os.link(saved, path)
        self.stage.chmod(0o500)
        self.invoke(self.args, 2)
        with self.assertRaises(ValueError):
            tool.inventory(REV, lambda name: b'x' * (tool.LIMIT + 1))


if __name__ == '__main__':
    unittest.main()
