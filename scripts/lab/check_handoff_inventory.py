"""Offline check of the reviewed handoff's no_kvm method, without freezing a process."""

import runpy
import stat
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch


def check(tool=Path(__file__).with_name("checkpoint_transition_handoff.py")):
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
    # Stop at the first journal event. Never perform a kill or systemd action.
    class Intent(Exception):
        pass

    obj.record = Mock(side_effect=Intent)
    obj.command = Mock(side_effect=AssertionError("unexpected service action"))
    with patch("os.walk", return_value=[]), patch.object(Path, "read_text", read), \
            patch.object(Path, "stat", return_value=device), patch("os.scandir", scan), \
            patch("os.stat", return_value=descriptor), \
            patch.object(Path, "write_text", side_effect=AssertionError("unexpected write")):
        with patch("os.readlink", return_value="anon_inode:[eventfd]"):
            if obj.no_kvm() != 1:
                raise RuntimeError("ordinary frozen inventory failed")
            try:
                obj.kill_frozen_empty_workload()
            except Intent:
                obj.record.assert_called_once_with("kill_intent", no_kvm_process_count=1)
            else:
                raise RuntimeError("ordinary inventory never reached the journal boundary")
        names = ("kvm-vm", "kvm-vcpu:0", "kvm-vfio", "kvm-arm-vgic-v2",
                 "kvm-arm-vgic-v3", "kvm-arm-vgic-its", "kvm-device")
        for name in (*names, *("[" + label + "]" for label in names)):
            obj.record.reset_mock()
            with patch("os.readlink", return_value="anon_inode:" + name):
                try:
                    obj.kill_frozen_empty_workload()
                except Intent:
                    obj.record.assert_called_once_with("kill_intent", no_kvm_process_count=1)
                    missed.append(name)
                except RuntimeError as err:
                    if str(err) != "Active KVM workload prevents handoff":
                        raise
                else:
                    raise RuntimeError("missing inventory decision")
    return missed


if __name__ == "__main__":
    accepted = check()
    if accepted:
        raise SystemExit("Handoff refused. Unrecognized KVM handles: " + ", ".join(accepted))
    print("Synthetic worker descriptor checks passed")
