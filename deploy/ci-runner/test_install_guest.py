"""Fixture-only tests for the standalone lab installer. Never run the installer."""

import io
import os
import subprocess
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch


INSTALLER = Path(__file__).with_name("install-guest.sh")
TEXT = INSTALLER.read_text()
HOOK = TEXT.split("<<'HOOK'\n", 1)[1].split("\nHOOK\n", 1)[0]
SOURCE = TEXT.split("<<'PY'\n", 1)[1].split("\nPY\n", 1)[0] + "\n"
UID, GID = 42420, 42421


@unittest.skipUnless(os.environ.get("SHAPEBOX_RUNNER_FIXTURE") == "1" and os.geteuid() == 0,
                     "requires root inside a disposable Linux container")
class LabRunner(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.repo = self.root / "opt/actions-runner/_work/shapebox/shapebox"
        self.git = self.repo / ".git"
        self.git.mkdir(parents=True)
        self.file = self.git / "FETCH_HEAD"
        self.file.write_bytes(b"fixture")
        self.file.chmod(0o600)
        self.outside = self.repo.parent / "other"
        self.outside.write_bytes(b"untouched")
        self.hook = types.ModuleType("fixture")
        self.hook.__file__ = self.root / "restore-owner.py"
        self.hook.__file__.write_text(SOURCE)
        exec(SOURCE, vars(self.hook))
        # Map only the two absolute roots into private scratch. Descriptor
        # traversal, identity checks and ownership changes are real.
        original = self.hook.opened
        self.hook.opened = lambda path, *args: original(
            {"/": self.root, "/checkout": self.repo}.get(path, path), *args)
        self.identity = (self.repo.stat().st_dev, self.repo.stat().st_ino)
        self.docker = self.enterContext(patch.object(subprocess, "run"))

    def repair(self):
        self.hook.repair(UID, GID, *self.identity)

    def test_pre_and_post_repair(self):
        for directory in (self.repo, self.git):
            self.addCleanup(os.chown, directory, 0, 0)
        lock = self.git / "index.lock"
        lock.touch()
        (self.repo / "link").symlink_to(self.outside)
        (self.repo / "dangling").symlink_to("missing")
        other = self.repo / "other-owner"
        other.touch()
        os.chown(other, UID + 1, GID)
        for _ in range(2):
            os.chown(self.file, 0, 0)  # root job, possibly interrupted
            self.repair()
            self.repair()  # a clean checkout is also accepted
            for path in (self.repo, self.git, self.file, lock):
                self.assertEqual((path.stat().st_uid, path.stat().st_gid), (UID, GID))
            self.assertEqual(self.file.stat().st_mode & 0o777, 0o600)
            self.assertEqual(self.file.read_bytes(), b"fixture")
            self.assertEqual(other.stat().st_uid, UID + 1)
            self.assertEqual((self.repo / "link").lstat().st_uid, 0)
            self.assertEqual(self.outside.stat().st_uid, 0)
            self.assertEqual(self.repo.parent.stat().st_uid, 0)

    def test_wrong_checkout_identity(self):
        device, inode = self.identity
        for values in ((device, inode + 1), (device + 1, inode)):
            with self.assertRaises(ValueError):
                self.hook.repair(UID, GID, *values)
        self.assertEqual(self.file.stat().st_uid, 0)

    def test_hard_link_and_special_file_refused_before_repair(self):
        entry = self.repo / "bad"
        os.link(self.outside, entry)
        with self.assertRaises(ValueError):
            self.repair()
        self.assertEqual(self.outside.stat().st_uid, 0)
        entry.unlink()
        os.mkfifo(entry)
        with self.assertRaises(ValueError):
            self.repair()
        self.assertEqual(self.file.stat().st_uid, 0)

    def test_excessive_depth(self):
        (self.repo / ("d/" * 65)).mkdir(parents=True)
        with self.assertRaises(ValueError):
            self.repair()
        self.assertEqual(self.file.stat().st_uid, 0)

    def test_excessive_count(self):
        self.hook.MAX_ENTRIES = 2
        with self.assertRaises(ValueError):
            self.repair()
        self.assertEqual(self.file.stat().st_uid, 0)

    def test_submounts(self):
        mounts = b"1 0 1:1 / " + os.fsencode(self.hook.CHECKOUT) + b"/.git rw\n"
        real_open = open
        with patch("builtins.open", lambda path, mode: io.BytesIO(mounts)
                   if path == "/proc/self/mountinfo" else real_open(path, mode)):
            with self.assertRaises(ValueError):
                self.hook.launch(UID, GID)
        # Also refuse a different mount ID on the same filesystem in either pass.
        self.hook.mount_id = lambda fd: int(os.fstat(fd).st_ino == self.repo.stat().st_ino)
        with self.assertRaises(ValueError):
            self.hook.launch(UID, GID)
        self.hook.mount_id = lambda fd: int(os.fstat(fd).st_ino == self.git.stat().st_ino)
        with self.assertRaises(ValueError):
            self.repair()
        self.docker.assert_not_called()
        self.assertEqual(self.file.stat().st_uid, 0)

    def test_absent_then_symlinked_workspace(self):
        for path in (self.repo, self.repo.parent):
            moved = path.with_name("moved")
            path.rename(moved)
            self.hook.launch(UID, GID)
            path.symlink_to(moved)
            with self.assertRaises(OSError):
                self.hook.launch(UID, GID)
            path.unlink()
            moved.rename(path)
        self.docker.assert_not_called()

    def test_only_the_lab_runner_and_checkout(self):
        runner = types.SimpleNamespace(pw_uid=UID, pw_gid=GID)
        lab = types.SimpleNamespace(nodename="agents-cloud-lab-1")
        self.enterContext(patch.object(self.hook.pwd, "getpwnam", return_value=runner))
        self.enterContext(patch.object(os, "uname", return_value=lab))
        self.enterContext(patch.object(os, "geteuid", return_value=UID))
        self.enterContext(patch.object(os, "getegid", return_value=GID))
        self.enterContext(patch.dict(os.environ, GITHUB_REPOSITORY="Shapehost/shapebox",
                                    GITHUB_WORKSPACE="/other", DOCKER_HOST="tcp://other"))
        with patch.dict(os.environ, GITHUB_REPOSITORY="other/repo"), self.assertRaises(ValueError):
            self.hook.host()
        with patch.object(lab, "nodename", "other"), self.assertRaises(ValueError):
            self.hook.host()
        with patch.object(os, "geteuid", return_value=0), self.assertRaises(ValueError):
            self.hook.host()
        self.hook.host()
        self.docker.assert_called_once()
        args, kwargs = self.docker.call_args
        cmd, = args
        self.assertEqual(cmd[:3], ["/usr/bin/docker", "--host=unix:///var/run/docker.sock", "run"])
        self.assertEqual(cmd.count("--mount"), 1)
        self.assertIn("type=bind,src=/opt/actions-runner/_work/shapebox/shapebox,"
                      "dst=/checkout,bind-recursive=disabled", cmd)
        self.assertEqual(cmd[-4:], list(map(str, (UID, GID, *self.identity))))
        for option in ("--network=none", "--read-only", "--pull=never", "--cap-drop=ALL",
                       "--cpus=1", "--memory=64m", "--memory-swap=64m", "--pids-limit=64",
                       "--security-opt=no-new-privileges", "--rm", "--interactive"):
            self.assertIn(option, cmd)
        self.assertEqual([arg for arg in cmd if arg.startswith("--cap-add")],
                         ["--cap-add=CHOWN", "--cap-add=DAC_READ_SEARCH"])
        self.assertNotIn("DOCKER_HOST", kwargs["env"])
        self.assertEqual(kwargs["input"], SOURCE.encode())


class Installer(unittest.TestCase):
    def test_service_hooks(self):
        subprocess.run(["bash", "-n", INSTALLER], check=True)
        subprocess.run(["bash", "-n"], input=HOOK.encode(), check=True)
        self.assertIn("/usr/bin/timeout --kill-after=5s 115s ", HOOK)
        for phase in ("STARTED", "COMPLETED"):
            self.assertIn(f"Environment=ACTIONS_RUNNER_HOOK_JOB_{phase}="
                          "/usr/local/lib/shapebox-ci/restore-owner.sh", TEXT)


if __name__ == "__main__":
    unittest.main()
