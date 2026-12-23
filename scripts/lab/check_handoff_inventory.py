"""Offline check of the reviewed handoff's no_kvm method, without freezing a process."""

import runpy
import stat
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch


def check():
    tool = Path(__file__).with_name("checkpoint_transition_handoff.py")
    handoff = runpy.run_path(str(tool))["Handoff"]
    obj = handoff.__new__(handoff)
    obj.r = {"freeze": {"identity": {"pid": 123}}}
    obj.check_frozen = lambda: Path("/sys/fs/cgroup/fixture")
    obj.events = lambda path: {"frozen": "1"}

    def scan(path):
        manager = MagicMock()
        entries = {
            "/proc/123/task": ("123", "124"),
            "/proc/123/task/123/fd": (),
            "/proc/123/task/124/fd": ("4",),
        }
        manager.__enter__.return_value = [
            SimpleNamespace(name=name, path=path + "/" + name) for name in entries[path]
        ]
        return manager

    def read(path):
        return {"cgroup.type": "domain", "cgroup.procs": "123", "cgroup": "0::/fixture"}[path.name]

    device = SimpleNamespace(st_mode=stat.S_IFCHR, st_rdev=7)
    descriptor = SimpleNamespace(st_mode=stat.S_IFREG)
    missed = []
    with patch("os.walk", return_value=[]), patch.object(Path, "read_text", read), \
            patch.object(Path, "stat", return_value=device), patch("os.scandir", scan), \
            patch("os.stat", return_value=descriptor):
        with patch("os.readlink", return_value="anon_inode:[eventfd]"):
            if obj.no_kvm() != 1:
                raise RuntimeError("ordinary frozen inventory failed")
        for name in ("kvm-vm", "kvm-vcpu:0", "kvm-vfio", "kvm-arm-vgic-v3", "kvm-arm-vgic-its"):
            with patch("os.readlink", return_value="anon_inode:" + name):
                try:
                    obj.no_kvm()
                except RuntimeError as err:
                    if str(err) != "Active KVM workload prevents handoff":
                        raise
                else:
                    missed.append(name)
    return missed


if __name__ == "__main__":
    accepted = check()
    if accepted:
        raise SystemExit("Handoff refused. Unrecognized KVM handles: " + ", ".join(accepted))
    print("Synthetic worker descriptor checks passed")
