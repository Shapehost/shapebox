"""Tests for witness_d03_phase3_driver.py.

The full-sequence tests run the real driver, the real rendered bash payloads and
the real remote helper against three fake hosts in a temporary directory:

- the endpoint is reached through a fake `ssh` on PATH that runs `bash -s`;
- lab02 is reached through a fake QGA runner that runs `bash -c` and writes
  output.txt like the real runner;
- `systemctl`, /etc/machine-id, /proc/<pid>/stat, the boot ID and every pinned
  tool are fakes under per-host roots. Pins are recomputed for the fake bytes.

Nothing here contacts a lab host.
Run: python3 -m unittest discover -s scripts/lab -p test_witness_d03_phase3_driver.py
"""
import base64
import contextlib
import dataclasses
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from datetime import datetime, timedelta, timezone

import witness_d03_phase3_driver as d

REPO = Path(__file__).resolve().parents[2]
RUNBOOK = REPO / 'docs/runbooks/failed-d03-witness-retirement.md'
PKG_NAMES = [
    'activate_fresh_failed_witness.py', 'archive_failed_network_witness.py', 'archive_network_d03_witness.py',
    'checkpoint_network_terminal.py', 'collect_network_d03_terminal.py', 'network_d03_history_pins.json',
    'network_d03_nested_pins.json', 'network_endpoint_rotation.py', 'network_endpoint_transition.py',
    'observe_network_d03_absence.py', 'observe_network_d03_endpoint.py', 'plan_failed_network_witness_retirement.py',
    'plan_network741_witness_retirement.py', 'plan_network_d03_retirement.py']
ENTRY = {'observe_network_d03_absence.py': 'absence', 'collect_network_d03_terminal.py': 'collector',
         'observe_network_d03_endpoint.py': 'endpoint_observer', 'plan_network_d03_retirement.py': 'planner',
         'archive_network_d03_witness.py': 'archive'}
P = d.PRODUCTION_PINS
D = d.APPROVED_ENDPOINT_DIR

# The fake pinned tools. They read their behaviour from FAKE_CONTROL and log every call.
FAKELIB = r'''
import hashlib, json, os, sys
from datetime import datetime, timedelta, timezone
C = json.load(open(os.environ["FAKE_CONTROL"]))
ABS = ["controller_exited", "all_owned_lineages_absent", "owned_cgroups_absent", "owned_namespaces_absent",
       "services_absent", "install_paths_absent", "account_absent", "forwarding_removed"]

def now(off=0.0):
    return (datetime.now(timezone.utc) + timedelta(seconds=off)).isoformat()

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def jb(value):
    return (json.dumps(value, sort_keys=True) + "\n").encode()

def write_new(path, raw, mode):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    os.write(fd, raw)
    os.close(fd)

def arg(argv, name):
    return argv[argv.index(name) + 1]

def log(event, argv):
    with open(C["log"], "a") as f:
        f.write(json.dumps(dict(event=event, argv=argv, B=sys.flags.dont_write_bytecode)) + "\n")

def patch(value, key):
    for k, v in C.get(key, {}).items():
        value[k] = v
    return value

def hook(event):
    for path in C.get("hooks", {}).get(event, []):
        os.makedirs(path)

def say(value):
    print(json.dumps(value, sort_keys=True))

def parent(argv):
    log("parent", argv)
    p = argv[1]
    open(p, "w").write(json.dumps(dict(observed_at=now(C.get("parent_offset_s", 0)))) + "\n")
    os.chmod(p, 0o600)
    print("parent_observation_saved")

def cp(argv):
    log("cp", argv)
    out = arg(argv, "--output-dir")
    os.mkdir(out, 0o700)
    t = now(C.get("cp_offset_s", 0))
    obs = jb(dict(observed_at=t, read_only=True))
    write_new(out + "/cp-observation.json", obs, 0o400)
    if C.get("cp_reject"):
        say(dict(accepted=False, execution_allowed=False, observation_sha256=sha(obs)))
        sys.exit(1)
    acc = jb(dict(observation_sha256=sha(obs), primary_deleted=True, peer_deleted=True,
                  remaining_machine_holds=C.get("holds", 0), remaining_checkpoint_holds=0))
    write_new(out + "/cp-acceptance.json", acc, 0o400)
    # Like the real d03-cp-observe: the summary's observed_at is the snapshot's own.
    say(dict(accepted=True, execution_allowed=False, observed_at=C.get("cp_summary_observed_at", t), observation_sha256=sha(obs)))

def absence(argv):
    mode = argv[1]
    log(mode, argv)
    if mode == "operator":
        par = json.load(open(arg(argv, "--parent-observation")))
        pids = {p: True for p in C["pins"]["operator_pids"]}
        if C.get("operator_pid_present"):
            pids[C["pins"]["operator_pids"][0]] = False
        ok = C.get("operator_preserved", True)
        raw = jb(dict(parent_baseline_preserved=ok, operator_pids_absent=pids, observed_at=now(),
                      parent_baseline_sha256=arg(argv, "--parent-baseline-sha256"), parent_observed_at=par["observed_at"]))
        write_new(arg(argv, "--output"), raw, 0o600)
        ok = ok and all(pids.values())
        say(dict(observed=True, execution_allowed=False, operator_observation_sha256=sha(raw), preserved_and_absent=ok))
        sys.exit(0 if ok else 3)
    if mode == "observe":
        hook("observe")
        pins = C["pins"]
        res = sorted(pins["residue"])
        a = dict(vm_boot_id=pins["lab02_boot_id"], vm_uuid=pins["lab02_vm_uuid"], hostname=pins["lab02_hostname"],
                 derived={k: k not in C.get("false_fields", []) for k in ABS}, residual_dangling_gid_paths=res,
                 filesystem_61002=dict(residual=[dict(path=x, uid=0, gid=61002) for x in res], residual_count=len(res),
                                       violation_count=0, violations=[], unreadable=[],
                                       anchors={str(i): dict(gid=0, kind="dir", mode=448, uid=0) for i in range(4)}),
                 install_paths=dict(mounts=[], present=[]),
                 processes=dict(named_pids_present={"4268": False}, flagged_count=0),
                 account=dict(match_count=0, resolves=dict(user_name=False)),
                 namespaces=dict(links=["enp1s0", "lo"], netns_entries=[]),
                 services=dict(unit_paths_count=0, show={"agents-cloud-node": dict(LoadState="not-found", ActiveState="inactive", MainPID="0")}),
                 cgroups=dict(owned_present=[], owned_by_id_count=0, vmm_named_count=0), observed_at=now())
        if C.get("absence_at_cp"):
            a["observed_at"] = json.load(open(os.path.dirname(arg(argv, "--output")) + "/cp-window/cp-observation.json"))["observed_at"]
        for k, v in C.get("fs_patch", {}).items():
            a["filesystem_61002"][k] = v
        patch(a, "absence_patch")
        raw = jb(a)
        write_new(arg(argv, "--output"), raw, 0o600)
        ok = all(a["derived"].values())
        say(dict(observed=True, execution_allowed=False, observation_sha256=sha(raw), lab02_absent=ok,
                 false_fields=sorted(k for k, v in a["derived"].items() if not v),
                 residual_dangling_gid_paths=len(a["residual_dangling_gid_paths"])))
        sys.exit(0 if ok else 3)
    if mode == "observation":
        if C.get("observation_refuse"):
            say(dict(assembled=False, execution_allowed=False, false_fields=["account_absent"]))
            sys.exit(3)
        a_raw = open(arg(argv, "--absence-observation"), "rb").read()
        a, op = json.loads(a_raw), json.load(open(arg(argv, "--operator-observation")))
        cpa = json.load(open(arg(argv, "--cp-acceptance")))
        cpo = json.load(open(arg(argv, "--cp-observation")))
        # Like the real assembler: the earliest of all four observations, CP included.
        times = [op["parent_observed_at"], op["observed_at"], a["observed_at"], cpo["observed_at"]]
        first = min(times, key=lambda s: datetime.fromisoformat(s))
        if C.get("observation_shift_s"):
            first = (datetime.fromisoformat(first) + timedelta(seconds=C["observation_shift_s"])).isoformat()
        absn = {k: True for k in ABS + ["parent_baseline_preserved"]}
        absn.update(observation_sha256=sha(a_raw), installation_plan_sha256="b" * 64, controller_qga_pid=4268)
        raw = jb(dict(absence=absn, cp_acceptance=cpa, observed_at=first, vm_boot_id=C["pins"]["lab02_boot_id"],
                      vm_uuid=C["pins"]["lab02_vm_uuid"]))
        write_new(arg(argv, "--output"), raw, 0o600)
        say(dict(assembled=True, execution_allowed=False, observation_json_sha256=sha(raw), absence_observation_sha256=sha(a_raw)))

def collector(argv):
    log("collector", argv)
    if C.get("collector_fail"):
        sys.exit(1)
    o = json.load(open(arg(argv, "--observation")))
    t = dict(absence=o["absence"], cp_acceptance=o["cp_acceptance"], observed_at=o["observed_at"],
             validator_sha256=arg(argv, "--validator-sha256"), receipt_input_sha256=C["pins"]["receipts_sha256"],
             report_sha256=C["pins"]["report_sha256"])
    raw = jb(patch(t, "terminal_patch"))
    write_new(arg(argv, "--output"), raw, 0o400)
    print('{"assembled":true,"execution_allowed":false,"terminal_sha256":"' + sha(raw) + '"}')

def endpoint_observer(argv):
    log("endpoint_observer", argv)
    if C.get("endpoint_reject"):
        print('{"observed":false,"execution_allowed":false,"error":"d03_endpoint_observation_rejected"}')
        sys.exit(1)
    e = patch(dict(C["endpoint"], observed_at=now()), "endpoint_patch")
    raw = jb(e)
    write_new(arg(argv, "--output"), raw, 0o600)
    say(dict(observed=True, execution_allowed=False, endpoint_observation_sha256=sha(raw), sequence=e["sequence"]))

def planner(argv):
    log("planner", argv)
    if C.get("planner_fail"):
        print(json.dumps(dict(prepared_only=False, execution_allowed=False, error="planning_evidence_rejected")))
        sys.exit(1)
    t, e = open(arg(argv, "--terminal-evidence"), "rb").read(), open(arg(argv, "--endpoint-observation"), "rb").read()
    p = dict(execution_allowed=False, requires_separate_execution_review=True, credential_generated=False, new_run_id=None,
             terminal_evidence_sha256=sha(t), endpoint_evidence_sha256=sha(e), endpoint=json.loads(e),
             archive="/var/lib/agents-cloud-endpoint-transitions/failed-" + C["pins"]["run_id"])
    raw = jb(patch(p, "plan_patch"))
    write_new(arg(argv, "--output"), raw, 0o400)
    print(json.dumps(dict(prepared_only=True, execution_allowed=False, plan_sha256=sha(raw))))

def archive(argv):
    log("archive", argv)
    print('{"archived":true,"automatic_retry":false}', end="")
    sys.exit(C.get("archive_rc", 0))
'''

TOOL_STUB = '''import os, sys
sys.dont_write_bytecode = True
sys.path.insert(0, os.environ["FAKE_LIB"])
import fakelib
fakelib.{fn}(sys.argv)
'''

FAKE_SSH = '''import json, os, subprocess, sys
args = sys.argv[1:]
while args and args[0] == "-o":
    args = args[2:]
assert args[0] == os.environ["FAKE_SSH_ALIAS"] and args[1:] == ["bash -s"], args
data = sys.stdin.buffer.read()
with open(os.environ["FAKE_SSH_LOG"], "a") as f:
    f.write(json.dumps(dict(alias=args[0], sha256=__import__("hashlib").sha256(data).hexdigest(),
                            archive="ARCHIVE_STDOUT_BEGIN" in data.decode())) + "\\n")
hook = os.environ.get("FAKE_BEFORE_ARCHIVE")
if hook and "ARCHIVE_STDOUT_BEGIN" in data.decode():
    exec(open(hook).read())
sys.exit(subprocess.run(["bash", "-s"], input=data).returncode)
'''

FAKE_QGA = '''import os, pathlib, subprocess, sys
payload = sys.stdin.read()
p = pathlib.Path(sys.argv[1]); p.mkdir(mode=0o700, exist_ok=False)
(p / "payload.sh").write_text(payload)
r = subprocess.run(["bash", "-c", payload], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
(p / "output.txt").write_bytes(r.stdout); (p / "stderr.txt").write_bytes(r.stderr)
print("guest_pid=1")
sys.exit(r.returncode)
'''

FAKE_SYSTEMCTL = '''import json, os, sys
C = json.load(open(os.environ["FAKE_CONTROL"]))
assert sys.argv[1] == "show" and sys.argv[3].startswith("--property=")
unit = C["units"].get(sys.argv[2], dict(LoadState="not-found", ActiveState="inactive", SubState="dead", MainPID="0", NRestarts="0"))
for key in reversed(sys.argv[3][len("--property="):].split(",")):
    print(key + "=" + unit[key])
'''

FAKE_SHA256SUM = '''import hashlib, sys
args = sys.argv[1:]
assert args[0] == "--"
for name in args[1:]:
    print(hashlib.sha256(open(name, "rb").read()).hexdigest() + "  " + name)
'''


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def exe(path: Path, text: str):
    path.write_text('#!' + sys.executable + '\n' + text)
    path.chmod(0o755)


def stat_line(pid: int, ticks: int) -> str:
    # comm with spaces and ") " inside: `awk '{print $22}'` would read the wrong field.
    fields = ['S'] + [str(i) for i in range(4, 22)] + [str(ticks)] + ['0'] * 30
    return '%d (agents ) cloud x) %s\n' % (pid, ' '.join(fields))


class World:
    """Three fake hosts and an operator directory under one temporary root."""

    def __init__(self, tmp: Path):
        self.tmp = tmp
        self.ep, self.lab, self.op = tmp / 'endpoint', tmp / 'lab02', tmp / 'operator'
        self.bin, self.lib = tmp / 'bin', tmp / 'lib'
        for p in (self.ep, self.lab, self.op, self.bin, self.lib):
            p.mkdir()
        self.owner = (os.getuid(), os.stat(tmp).st_gid)
        self.layout = d.Layout(endpoint_root=str(self.ep), lab02_root=str(self.lab), owner=self.owner,
                               systemctl=str(self.bin / 'systemctl'), lab02_account='agents-cloud-no-such-account')
        L = self.layout
        (self.lib / 'fakelib.py').write_text(FAKELIB)
        exe(self.bin / 'ssh', FAKE_SSH)
        exe(self.bin / 'systemctl', FAKE_SYSTEMCTL)
        exe(self.bin / 'sha256sum', FAKE_SHA256SUM)
        os.symlink(sys.executable, self.bin / 'python3')

        # Package, identical on the three hosts.
        files = {n: (TOOL_STUB.format(fn=ENTRY[n]) if n in ENTRY else '# fake %s\n' % n).encode() for n in PKG_NAMES}
        self.manifest = ''.join('%s  %s\n' % (sha(files[n]), n) for n in sorted(files)).encode()
        self.tools = self.op / 'tools'
        for pkg in (self.tools / 'pkg', self.lab_path(L.lab02_workdir + '/pkg'), self.ep_path(D + '/pkg')):
            pkg.mkdir(parents=True)
            for n, raw in files.items():
                (pkg / n).write_bytes(raw)
        (self.tools / 'package-manifest.sha256').write_bytes(self.manifest)
        self.lab_path(L.lab02_workdir + '/package-manifest.sha256').write_bytes(self.manifest)

        # Operator: private pinned tools and the phase 2b window copies.
        exe(self.op / 'parent-observe.py', TOOL_STUB.format(fn='parent'))
        exe(self.op / 'qga.py', FAKE_QGA)
        self.report = b'{"fake":"failed report"}\n'
        self.baseline = b'{"fake":"parent baseline"}\n'
        self.phase2b = self.op / 'phase2b'
        self.phase2b.mkdir()
        (self.phase2b / 'result.json').write_bytes(self.report)
        (self.phase2b / 'parent-baseline.json').write_bytes(self.baseline)
        self.report_copy = self.op / 'report-copy.json'
        self.report_copy.write_bytes(self.report)

        # Lab02.
        w = self.lab_path(L.lab02_workdir)
        exe(w / 'd03-cp-observe', TOOL_STUB.format(fn='cp'))
        (w / 'failed-network-terminal').write_bytes(b'fake validator\n')
        (w / 'result.json').write_bytes(self.report)
        (w / 'typed-receipts.json').write_bytes(b'{"typed":1}\n')
        self.lab_path(L.lab02_receipts).parent.mkdir(parents=True)
        self.lab_path(L.lab02_receipts).write_bytes(b'{"receipts":1}\n')
        self.lab_path(L.lab02_dsn_file).parent.mkdir(parents=True)
        self.lab_path(L.lab02_dsn_file).write_bytes(b'not a real dsn\n')
        self.lab_path('/proc/sys/kernel/random').mkdir(parents=True)
        self.lab_path('/proc/sys/kernel/random/boot_id').write_text(P.lab02_boot_id + '\n')
        (w / 'archive-window-1').mkdir(mode=0o700)  # attempt 1 output, untouched

        # Endpoint.
        self.ep_path('/etc').mkdir()
        self.ep_path('/etc/machine-id').write_text(P.endpoint_machine_id + '\n')
        self.ep_path('/proc/%d' % P.endpoint_pid).mkdir(parents=True)
        self.ep_path('/proc/%d/stat' % P.endpoint_pid).write_text(stat_line(P.endpoint_pid, P.endpoint_start_ticks))
        for t in P.transitions:
            self.ep_path(L.transitions_dir + '/' + t).mkdir(parents=True)

        # Stale attempt-1 archive-window/.
        self.stale = {'result.json': (self.report, 0o400), 'terminal.json': (b'{"stale":"terminal"}\n', 0o400),
                      'endpoint.json': (b'{"stale":"endpoint"}\n', 0o600)}
        self.pins = dataclasses.replace(
            P, report_sha256=sha(self.report), manifest_sha256=sha(self.manifest),
            parent_observe_sha256=sha((self.op / 'parent-observe.py').read_bytes()),
            qga_runner_sha256=sha((self.op / 'qga.py').read_bytes()), parent_baseline_sha256=sha(self.baseline),
            cp_observe_sha256=sha((w / 'd03-cp-observe').read_bytes()),
            validator_sha256=sha((w / 'failed-network-terminal').read_bytes()),
            typed_receipts_sha256=sha((w / 'typed-receipts.json').read_bytes()),
            receipts_sha256=sha(self.lab_path(L.lab02_receipts).read_bytes()),
            attempt1=tuple((n, sha(raw), m) for n, (raw, m) in sorted(self.stale.items())))
        pins = self.pins
        self.control = dict(
            log=str(tmp / 'events.log'),
            pins=dict(operator_pids=list(pins.operator_pids), residue=list(pins.residue), lab02_boot_id=pins.lab02_boot_id,
                      lab02_vm_uuid=pins.lab02_vm_uuid, lab02_hostname=pins.lab02_hostname, receipts_sha256=pins.receipts_sha256,
                      report_sha256=pins.report_sha256, run_id=pins.run_id),
            units={pins.endpoint_unit: dict(LoadState='loaded', ActiveState='active', SubState='running',
                                            MainPID=str(pins.endpoint_pid), NRestarts='0')},
            endpoint=dict(binary_sha256=pins.endpoint_binary_sha256, journal_authenticated=True,
                          journal_sha256=pins.endpoint_journal_sha256, lock_binding_verified=True,
                          machine_id=pins.endpoint_machine_id, run_id=pins.run_id,
                          scope='failed_endpoint_readonly_observation', sequence=pins.endpoint_sequence,
                          service_active=True, service_pid=pins.endpoint_pid, service_start_ticks=pins.endpoint_start_ticks,
                          state_entries=['owner.lock', 'state.json'], unit_sha256=pins.endpoint_unit_sha256))
        self.runs = 0

    def ep_path(self, path: str) -> Path:
        return Path(str(self.ep) + path)

    def lab_path(self, path: str) -> Path:
        return Path(str(self.lab) + path)

    def make_stale_window(self):
        a = self.ep_path(self.layout.window)
        a.mkdir(mode=0o700)
        for n, (raw, mode) in self.stale.items():
            (a / n).write_bytes(raw)
            (a / n).chmod(mode)

    def make_staged(self, outdir='archive-window-2'):
        """The state restage leaves: a fresh archive-window/ with the report, and an empty lab02 outdir."""
        a = self.ep_path(self.layout.window)
        a.mkdir(mode=0o700)
        (a / 'result.json').write_bytes(self.report)
        (a / 'result.json').chmod(0o400)
        self.lab_path(self.layout.lab02_workdir + '/' + outdir).mkdir(mode=0o700)

    def argv(self, command, outdir='archive-window-2'):
        self.runs += 1
        argv = [command, '--record-dir', str(self.op / ('record-%d' % self.runs)), '--tools-dir', str(self.tools),
                '--parent-observe', str(self.op / 'parent-observe.py'), '--qga-runner', str(self.op / 'qga.py'),
                '--endpoint-ssh', 'fake-endpoint', '--operator-python', sys.executable, '--host-python', sys.executable,
                '--lab02-outdir', outdir]
        if command == 'restage':
            argv += ['--report-copy', str(self.report_copy)]
        if command == 'window':
            argv += ['--phase2b-window', str(self.phase2b)]
        return argv

    def run(self, command, outdir='archive-window-2', pins=None, before_archive=None):
        ctl = self.tmp / 'control.json'
        ctl.write_text(json.dumps(self.control))
        env = dict(PATH=str(self.bin) + os.pathsep + os.environ['PATH'], FAKE_CONTROL=str(ctl), FAKE_LIB=str(self.lib),
                   FAKE_SSH_ALIAS='fake-endpoint', FAKE_SSH_LOG=str(self.tmp / 'ssh.log'))
        if before_archive:
            hook = self.tmp / 'before_archive.py'
            hook.write_text(before_archive)
            env['FAKE_BEFORE_ARCHIVE'] = str(hook)
        out = io.StringIO()
        with mock.patch.dict(os.environ, env), contextlib.redirect_stdout(out):
            rc = d.main(self.argv(command, outdir), pins=pins or self.pins, layout=self.layout)
        return rc, out.getvalue()

    def events(self):
        p = self.tmp / 'events.log'
        return [json.loads(l) for l in p.read_text().splitlines()] if p.exists() else []

    def ssh_calls(self):
        p = self.tmp / 'ssh.log'
        return [json.loads(l) for l in p.read_text().splitlines()] if p.exists() else []

    def archive_calls(self):
        return [e for e in self.events() if e['event'] == 'archive']

    def record(self):
        return self.op / ('record-%d' % self.runs)

    def cleanup(self):
        for top, dirs, _ in os.walk(self.tmp):
            for n in dirs:
                p = os.path.join(top, n)
                if not os.path.islink(p):
                    os.chmod(p, 0o700)
        shutil.rmtree(self.tmp)


class WorldTest(unittest.TestCase):
    def setUp(self):
        self.w = World(Path(os.path.realpath(tempfile.mkdtemp(prefix='w3d'))))
        self.addCleanup(self.w.cleanup)

    def assertStopped(self, rc, out, code):
        self.assertEqual(rc, 1, out)
        stops = [l for l in out.splitlines() if l.startswith('STOP ')]
        self.assertEqual(len(stops), 1, out)
        self.assertTrue(stops[0].startswith('STOP ' + code), '%s\n---\n%s' % (stops[0], out))
        self.assertIn('(archive NOT run)', stops[0])
        self.assertEqual(self.w.archive_calls(), [], 'the archive must not run')


# --------------------------------------------------------------------------
# Regression: the grep defect and the line grammar.
# --------------------------------------------------------------------------

ENDPOINT_JSON = D + '/archive-window/endpoint.json'
HASH = '4c643819177b0bee831a7f5025552d6f4a0b807b60ec69a630cd790d4d236d46'
# The endpoint payload output from the first phase 3 window, as the old driver saw it:
# lines 1-5 of labop-witness-3-window-20261117-1/endpoint-call.out, verbatim. Line 6
# carried endpoint.json as base64; its content stays out of Git, so a stand-in is used.
OLD_ENDPOINT_OUTPUT = (
    't_endpoint_start 2026-11-17T19:24:54.038078156Z\n'
    '{"endpoint_observation_sha256": "%s", "execution_allowed": false, "observed": true, "sequence": 8249}\n'
    't_endpoint_done 2026-11-17T19:24:54.177957060Z\n'
    '%s  %s\n'
    '600 root:root 1 783 %s\n'
    'ENDPOINT_B64 e30K\n') % (HASH, HASH, ENDPOINT_JSON, ENDPOINT_JSON)
# What `grep 'archive-window/endpoint.json$' | cut -c1-64` produced in that window.
OLD_EXTRACTED = HASH + '\n' + '600 root:root 1 783 /opt/agents-cloud-witness-d03-f5db89f9088d/a'


class GrepRegressionTest(unittest.TestCase):
    def test_old_extraction_matched_two_lines(self):
        # window-driver.sh: ES=$(grep 'archive-window/endpoint.json$' out | cut -c1-64)
        old = '\n'.join(l[:64] for l in OLD_ENDPOINT_OUTPUT.splitlines() if re.search('archive-window/endpoint.json$', l))
        self.assertEqual(old, OLD_EXTRACTED)
        self.assertNotEqual(old, HASH)  # the false stop: endpoint_transfer_hash

    def test_new_extraction_takes_only_the_sha256sum_line(self):
        self.assertEqual(d.sha256sum_hash(OLD_ENDPOINT_OUTPUT.splitlines(), ENDPOINT_JSON), HASH)

    def test_two_sha256sum_lines_refused(self):
        lines = OLD_ENDPOINT_OUTPUT.splitlines() + ['%s  %s' % ('0' * 64, ENDPOINT_JSON)]
        with self.assertRaises(d.Stop) as cm:
            d.sha256sum_hash(lines, ENDPOINT_JSON)
        self.assertEqual(cm.exception.code, 'sha256sum_line')

    def test_identical_duplicate_line_refused(self):
        lines = ['%s  endpoint.json' % HASH] * 2
        with self.assertRaises(d.Stop):
            d.sha256sum_hash(lines, 'endpoint.json')

    def test_malformed_or_partial_lines_refused(self):
        for line in ['', HASH.upper() + '  endpoint.json', HASH[:63] + '  endpoint.json', HASH + '0  endpoint.json',
                     HASH + ' endpoint.json', HASH + '  endpoint.json ', '\\' + HASH + '  endpoint.json',
                     HASH + '  xendpoint.json', HASH + '  archive-window/endpoint.json', HASH + '  endpoint.jsonx',
                     HASH + '  endpoint-json', ' ' + HASH + '  endpoint.json', HASH + '  endpoint.json\r']:
            with self.subTest(line=line), self.assertRaises(d.Stop):
                d.sha256sum_hash([line, '600 root:root 1 2 endpoint.json'], 'endpoint.json')

    def test_lab02_suffix_names_do_not_collide(self):
        lines = ['%s  terminal.json' % ('a' * 64), '%s  cp-window/terminal.json' % ('b' * 64),
                 '600 root:root 1 9 archive-window-1/terminal.json']
        self.assertEqual(d.sha256sum_hash(lines, 'terminal.json'), 'a' * 64)
        self.assertEqual(d.sha256sum_hash(lines, 'cp-window/terminal.json'), 'b' * 64)

    def test_old_output_is_not_accepted_as_a_payload(self):
        with self.assertRaises(d.Stop) as cm:
            d.parse_payload(d.Result(0, OLD_ENDPOINT_OUTPUT), 'endpoint_window')
        self.assertEqual(cm.exception.code, 'endpoint_window_unexpected_output')

    def test_stat_line_in_new_output_is_refused(self):
        out = '%s  endpoint.json\n600 root:root 1 2215 endpoint.json\nPAYLOAD_OK k\n' % HASH
        with self.assertRaises(d.Stop):
            d.parse_payload(d.Result(0, out), 'k')


class ParseTest(unittest.TestCase):
    def ok(self, body, rc=0):
        return d.parse_payload(d.Result(rc, body + 'PAYLOAD_OK k\n'), 'k')

    def test_accepts_grammar(self):
        p = self.ok('MARK a 2026-11-17T19:24:48.845123+00:00\nCHECK_OK x\nSTATE s absent\n')
        self.assertEqual(p.items['state'], [('s', 'absent')])

    def test_refuses_nonzero_exit_even_with_ok(self):
        with self.assertRaises(d.Stop) as cm:
            self.ok('CHECK_OK x\n', rc=1)
        self.assertEqual(cm.exception.code, 'k_exit_status')

    def test_refuses_stop_even_with_rc_zero(self):
        with self.assertRaises(d.Stop) as cm:
            self.ok('STOP manifest\n')
        self.assertEqual(cm.exception.code, 'k_stop_manifest')

    def test_ok_must_be_last_and_unique(self):
        for out in ['PAYLOAD_OK k\nCHECK_OK x\n', 'PAYLOAD_OK k\nPAYLOAD_OK k\n', 'PAYLOAD_OK other\n', '', 'PAYLOAD_OK k']:
            with self.subTest(out=out), self.assertRaises(d.Stop):
                d.parse_payload(d.Result(0, out), 'k')

    def test_refuses_control_characters(self):
        with self.assertRaises(d.Stop):
            d.parse_payload(d.Result(0, 'CHECK_OK x\r\nPAYLOAD_OK k\n'), 'k')

    def test_tool_output_exactly_one_json_line(self):
        enc = lambda s: base64.b64encode(s.encode()).decode()
        good = self.ok('TOOL cp 0 %s\n' % enc('{"accepted":true}'))
        self.assertEqual(d.tool_output(good, 'cp'), (0, {'accepted': True}))
        for body in ['TOOL cp 0 %s\nTOOL cp 0 %s\n' % (enc('{}'), enc('{}')), 'TOOL cp 0 %s\n' % enc('{}\n{}'),
                     'TOOL cp 0 %s\n' % enc('accepted: true'), 'TOOL cp 0 %s\n' % enc('[1]'), '']:
            with self.subTest(body=body), self.assertRaises(d.Stop):
                d.tool_output(self.ok(body), 'cp')

    def test_report_transfer_checks(self):
        raw = b'{"x":1}\n'
        entry = dict(sha256=sha(raw), size=len(raw), mode=0o400, uid=0, gid=0, nlink=1, b64=base64.b64encode(raw).decode())
        rep = lambda v: self.ok('REPORT %s\n' % json.dumps(v))
        self.assertEqual(d.decode_report(rep({'a.json': entry}), ['a.json'], [])['a.json'][1], raw)
        bad = [{'a.json': dict(entry, b64=base64.b64encode(b'{"x":2}\n').decode())},  # corrupted transfer
               {'a.json': dict(entry, sha256=entry['sha256'].upper())},
               {'a.json': dict(entry, sha256=entry['sha256'] + '\n' + entry['sha256'])},
               {'a.json': entry, 'b.json': entry}, {}, {'a.json': dict(entry, extra=1)},
               {'a.json': dict(entry, b64='!!!!')}]
        for v in bad:
            with self.subTest(v=v), self.assertRaises(d.Stop):
                d.decode_report(rep(v), ['a.json'], [])
        with self.assertRaises(d.Stop):
            d.decode_report(self.ok('REPORT %s\nREPORT %s\n' % ((json.dumps({'a.json': entry}),) * 2)), ['a.json'], [])


class RenderTest(unittest.TestCase):
    def test_helper_has_no_single_quote(self):
        self.assertNotIn("'", d.render_helper('', (0, 0), 'systemctl'))

    def test_unsafe_paths_refused(self):
        for p in ['/a b', '/a"b', '/a$b', '/a`b', "/a'b", '/a\nb', 'relative', '/a/../b', '/a;b']:
            with self.subTest(p=p), self.assertRaises(d.Stop):
                d.safe(p)

    def test_archive_render_refuses_bad_hashes(self):
        good = 'a' * 64
        for bad in ['', 'a' * 63, 'A' * 64, good + '\n' + good, good + ' ']:
            with self.subTest(bad=bad), self.assertRaises(d.Stop):
                d.archive_payload(P, d.PRODUCTION_LAYOUT, b'', bad, good)
            with self.assertRaises(d.Stop):
                d.archive_payload(P, d.PRODUCTION_LAYOUT, b'', good, bad)

    def test_production_archive_payload_holds_approved_text_once(self):
        script = d.archive_payload(P, d.PRODUCTION_LAYOUT, b'x', 'a' * 64, 'b' * 64)
        self.assertEqual(script.count(d.APPROVED_ARCHIVE_COMMAND), 1)
        self.assertEqual(script.count('archive_network_d03_witness.py'), 1)
        before, after = script.split(d.APPROVED_ARCHIVE_COMMAND)
        self.assertTrue(before.endswith('echo ARCHIVE_STDOUT_BEGIN\n'))
        self.assertTrue(after.startswith('rc=$?\n'))
        self.assertNotIn('umask', script)  # the approved environment keeps the session umask

    def test_approved_command_equals_runbook(self):
        text = RUNBOOK.read_text()
        m = re.search(r'5\. \*\*Archive command\.\*\*.*?\n   ```sh\n(.*?)\n   ```\n', text, re.S)
        self.assertIsNotNone(m)
        block = '\n'.join(l[3:] for l in m.group(1).split('\n')) + '\n'
        self.assertEqual(block, d.APPROVED_ARCHIVE_COMMAND)

    def test_approved_argv_is_the_command(self):
        words = d.APPROVED_ARCHIVE_COMMAND.split('\n', 1)[1].replace('\\\n', ' ').replace('$D', D).split()
        self.assertEqual(words, d.approved_archive_argv())

    def test_production_pins_are_recorded_in_the_runbook(self):
        text = RUNBOOK.read_text()
        for f in dataclasses.fields(P):
            v = getattr(P, f.name)
            values = [v] if isinstance(v, str) else [x[1] for x in v] if f.name == 'attempt1' else []
            for value in values:
                if d.HEX64.fullmatch(value):
                    self.assertIn(value, text, f.name)

    def test_lab02_payload_fits_qga_argv(self):
        script = d.lab02_window_payload(P, d.PRODUCTION_LAYOUT, 'archive-window-2', b'{"x":1}\n' * 300)
        self.assertLess(len(script.encode()), d.LAB02_PAYLOAD_LIMIT)

    def test_lab02_outdir_names(self):
        for bad in ['archive-window', 'archive-window-2/..', '../x', 'archive-window-1 x', 'archive-window-1;']:
            with self.subTest(bad=bad), self.assertRaises(d.Stop):
                d.lab02_outdir(d.PRODUCTION_LAYOUT, bad)

    def test_start_ticks_parsing_survives_odd_comm(self):
        tmp = Path(os.path.realpath(tempfile.mkdtemp()))
        self.addCleanup(shutil.rmtree, tmp)
        (tmp / 'proc/77').mkdir(parents=True)
        (tmp / 'proc/77/stat').write_text(stat_line(77, 12345))
        # the old `awk '{print $22}'` reads the wrong field here
        self.assertNotEqual((tmp / 'proc/77/stat').read_text().split()[21], '12345')
        helper = d.render_helper(str(tmp), (os.getuid(), os.getgid()), 'systemctl')
        run = lambda want: subprocess.run([sys.executable, '-I', '-c', helper, 'check', d.b64json(
            {'label': 'x', 'checks': [{'t': 'start_ticks', 'id': 'ticks', 'pid': 77, 'want': want}]})],
            stdout=subprocess.PIPE).stdout.decode()
        self.assertEqual(run(12345), 'CHECK_OK x\n')
        self.assertEqual(run(1234), 'STOP ticks\n')


# --------------------------------------------------------------------------
# Full sequence against fakes.
# --------------------------------------------------------------------------

EXPECTED_EVENTS = ['parent', 'operator', 'cp', 'observe', 'observation', 'collector', 'endpoint_observer', 'planner', 'archive']


class WindowTest(WorldTest):
    def setUp(self):
        super().setUp()
        self.w.make_staged()

    def test_success_runs_archive_once_with_exact_argv(self):
        rc, out = self.w.run('window')
        self.assertEqual(rc, 0, out)
        self.assertIn('ARCHIVE_DONE', out)
        self.assertEqual([e['event'] for e in self.w.events()], EXPECTED_EVENTS)
        calls = self.w.archive_calls()
        self.assertEqual(len(calls), 1)
        argv = d.approved_archive_argv(str(self.w.ep) + D)
        self.assertEqual(calls[0]['argv'], argv[2:])
        self.assertTrue(calls[0]['B'])  # python3 -B
        ssh = self.w.ssh_calls()
        self.assertEqual([c['archive'] for c in ssh], [False, True])
        rec = self.w.record()
        self.assertTrue((rec / 'archive-dispatched').exists())
        self.assertEqual((rec / 'archive-endpoint.sh').read_text().count('archive_network_d03_witness.py'), 1)
        self.assertIn('{"archived":true,"automatic_retry":false}', out)
        # the operator's lab02 operator file and the transferred terminal.json landed exactly once
        a = self.w.ep_path(self.w.layout.window)
        self.assertEqual(sorted(os.listdir(a)), ['endpoint.json', 'result.json', 'terminal.json'])
        self.assertEqual(stat.S_IMODE(os.lstat(a / 'terminal.json').st_mode), 0o400)
        self.assertEqual((a / 'terminal.json').read_bytes(), (rec / 'lab02-raw/terminal.json').read_bytes())

    def test_window_order(self):
        rc, out = self.w.run('window')
        self.assertEqual(rc, 0, out)
        marks = [m.groups() for m in re.finditer(r'^(?:remote )?MARK (\S+) (\S+)$', out, re.M)]
        order = [name for name, when in sorted(marks, key=lambda m: m[1])]
        self.assertEqual(order, [
            'driver_start', 'parent', 'operator', 'lab02', 'lab02_start', 'cp', 'observe', 'observation', 'collector',
            'lab02_done', 'lab02_returned', 'endpoint', 'endpoint_start', 'endpoint_observer', 'endpoint_done',
            'endpoint_returned', 'planner', 'archive_dispatch', 'archive_start', 'archive_end', 'archive_returned'])
        gates = [l for l in out.splitlines() if l.startswith('GATE_OK')]
        self.assertEqual(gates, ['GATE_OK lab02', 'GATE_OK endpoint', 'GATE_OK plan', 'GATE_OK times'])
        self.assertLess(out.index('remote ELAPSED'), out.index('remote CHECK_OK archive_precheck'))
        self.assertLess(out.index('remote CHECK_OK archive_precheck'), out.index('ARCHIVE_STDOUT_BEGIN'))

    def test_archive_failure_is_not_retried(self):
        self.w.control['archive_rc'] = 1
        rc, out = self.w.run('window')
        self.assertEqual(rc, 4, out)
        self.assertIn('ARCHIVE_NOT_CONFIRMED', out)
        self.assertEqual(len(self.w.archive_calls()), 1)
        self.assertEqual(sum(c['archive'] for c in self.w.ssh_calls()), 1)

    def test_lost_connection_during_archive_is_unknown_not_retried(self):
        rc, out = self.w.run('window', before_archive='sys.exit(255)')
        self.assertEqual(rc, 4, out)
        self.assertIn('ARCHIVE_OUTCOME_UNKNOWN', out)
        self.assertNotIn('archive NOT run', out)
        self.assertEqual(sum(c['archive'] for c in self.w.ssh_calls()), 1)

    def interrupt_on(self, archive: bool):
        real = d.Transport.endpoint

        def endpoint(tx, script, timeout=900, archive_call=False, **kw):
            archive_call = kw.get('archive', archive_call)
            if archive_call == archive:
                if archive_call:
                    tx.archive_dispatched = True
                raise KeyboardInterrupt()
            return real(tx, script, timeout=timeout, archive=archive_call)
        return mock.patch.object(d.Transport, 'endpoint', endpoint)

    def test_interrupt_after_dispatch_is_unknown_not_retried(self):
        with self.interrupt_on(archive=True):
            rc, out = self.w.run('window')
        self.assertEqual(rc, 4, out)
        self.assertIn('ARCHIVE_OUTCOME_UNKNOWN: interrupted after dispatch. Do not rerun.', out)
        self.assertNotIn('archive NOT run', out)
        self.assertTrue((self.w.record() / 'archive-dispatched').exists())

    def test_interrupt_before_dispatch_fails_closed(self):
        with self.interrupt_on(archive=False):
            rc, out = self.w.run('window')
        self.assertStopped(rc, out, 'interrupted')
        self.assertFalse((self.w.record() / 'archive-dispatched').exists())

    def test_rerun_after_unconfirmed_archive_never_dispatches_again(self):
        self.w.control['archive_rc'] = 1
        rc, out = self.w.run('window')
        self.assertEqual(rc, 4, out)
        rc, out = self.w.run('window')  # a new record dir, the same lab02 outdir
        self.assertEqual(rc, 1, out)
        self.assertIn('STOP lab02_window_stop_outdir_not_empty', out)
        self.assertIn('(archive NOT run)', out)
        self.assertEqual(len(self.w.archive_calls()), 1)
        self.assertEqual(sum(c['archive'] for c in self.w.ssh_calls()), 1)

    def test_local_check_needs_the_helper_check_ok(self):
        with mock.patch.object(d, 'render_helper', return_value='pass'):
            rc, out = self.w.run('window')
        self.assertStopped(rc, out, 'local_check_ok')
        self.assertEqual(self.w.ssh_calls(), [])

    def test_unexpected_error_before_dispatch_fails_closed(self):
        with mock.patch.object(d, 'gate_plan', side_effect=RuntimeError('boom')):
            rc, out = self.w.run('window')
        self.assertStopped(rc, out, 'internal_runtimeerror')
        self.assertEqual(sum(c['archive'] for c in self.w.ssh_calls()), 0)

    def test_rerun_with_same_record_dir_refused(self):
        rc, _ = self.w.run('window')
        self.assertEqual(rc, 0)
        self.w.runs -= 1
        rc, out = self.w.run('window')
        self.assertEqual(rc, 1, out)
        self.assertIn('STOP record_dir_exists', out)
        self.assertEqual(len(self.w.archive_calls()), 1)

    # 270 s budget.
    def test_local_budget_stops_before_dispatch(self):
        self.w.control['parent_offset_s'] = -(P.local_budget_s + 5)
        rc, out = self.w.run('window')
        self.assertStopped(rc, out, 'gate_times')
        self.assertFalse((self.w.record() / 'archive-dispatched').exists())
        self.assertEqual(sum(c['archive'] for c in self.w.ssh_calls()), 0)

    def test_remote_270_budget_stops_archive(self):
        self.w.control['parent_offset_s'] = -275
        pins = dataclasses.replace(self.w.pins, local_budget_s=1000)
        rc, out = self.w.run('window', pins=pins)
        self.assertStopped(rc, out, 'archive_precheck')
        self.assertIn('timing_270', out)
        self.assertTrue((self.w.record() / 'archive-dispatched').exists())

    def test_inside_budget_runs(self):
        self.w.control['parent_offset_s'] = -200
        rc, out = self.w.run('window')
        self.assertEqual(rc, 0, out)
        elapsed = float(re.search(r'^remote ELAPSED (\S+)$', out, re.M).group(1))
        self.assertTrue(200 <= elapsed <= 270, elapsed)

    def test_times_gate_refuses_future_and_out_of_order(self):
        now = datetime(2026, 11, 17, 19, 30, tzinfo=timezone.utc)
        iso = lambda s: (now + timedelta(seconds=s)).isoformat()
        op = {'parent_observed_at': iso(-10), 'observed_at': iso(-9)}
        cp = {'observed_at': iso(-7)}
        with contextlib.redirect_stdout(io.StringIO()):
            d.gate_times(P, {'observed_at': iso(-10)}, {'observed_at': iso(-5)}, op, {'observed_at': iso(-8)}, cp, now)
            for t0, e in [(iso(5), iso(6)), (iso(-10), iso(-11)), (iso(-241), iso(-5))]:
                with self.subTest(t0=t0, e=e), self.assertRaises(d.Stop):
                    d.gate_times(P, {'observed_at': t0}, {'observed_at': e}, dict(op, parent_observed_at=t0), {'observed_at': iso(-8)}, cp, now)

    def test_times_gate_includes_cp_observation(self):
        # LAB-11: the CP observation is one of the four the assembler takes the earliest of.
        now = datetime(2026, 11, 17, 19, 30, tzinfo=timezone.utc)
        iso = lambda s: (now + timedelta(seconds=s)).isoformat()
        op = {'parent_observed_at': iso(-10), 'observed_at': iso(-9)}
        t, e, a = {'observed_at': iso(-12)}, {'observed_at': iso(-5)}, {'observed_at': iso(-8)}
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            d.gate_times(P, t, e, op, a, {'observed_at': iso(-12)}, now)
        self.assertIn('offset_cp 0.000', out.getvalue())
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(d.Stop) as c:
            d.gate_times(P, t, e, op, a, {'observed_at': iso(-13)}, now)
        self.assertEqual((c.exception.code, c.exception.detail), ('gate_times', 'earliest'))

    def test_cp_observation_earliest_runs(self):
        # LAB-11: CP's database clock is behind the operator's, so the CP snapshot is the earliest.
        self.w.control['cp_offset_s'] = -30
        rc, out = self.w.run('window')
        self.assertEqual(rc, 0, out)
        self.assertIn('GATE_OK lab02', out)
        self.assertIn('offset_cp 0.000', out)
        self.assertEqual(len(self.w.archive_calls()), 1)

    def test_cp_observation_earliest_counts_for_budget(self):
        # The budget runs from the CP observation when it is the earliest.
        self.w.control['cp_offset_s'] = -(P.local_budget_s + 5)
        rc, out = self.w.run('window')
        self.assertStopped(rc, out, 'gate_times')
        self.assertIn('elapsed_over_local_budget', out)
        self.assertEqual(sum(c['archive'] for c in self.w.ssh_calls()), 0)

    # Changes between the window and the archive: the archive payload re-checks on the endpoint.
    def before_archive(self, code, expect):
        rc, out = self.w.run('window', before_archive=code)
        self.assertStopped(rc, out, 'archive_precheck')
        self.assertIn(expect, out)

    def test_eighth_transition_before_archive(self):
        self.before_archive('os.mkdir(%r)' % str(self.w.ep_path(self.w.layout.transitions_dir + '/unexpected')), 'transitions')

    def test_target_appears_before_archive(self):
        self.before_archive('os.symlink("/nowhere", %r)' % str(self.w.ep_path(self.w.layout.transitions_dir + '/' + P.archive_target)), 'transitions')

    def test_start_ticks_change_before_archive(self):
        path = self.w.ep_path('/proc/%d/stat' % P.endpoint_pid)
        self.before_archive('open(%r, "w").write(%r)' % (str(path), stat_line(P.endpoint_pid, 1)), 'start_ticks')

    def test_pid_change_before_archive(self):
        ctl = self.w.tmp / 'control.json'
        code = ('import json\nc = json.load(open(%r))\nc["units"][%r]["MainPID"] = "1"\njson.dump(c, open(%r, "w"))'
                % (str(ctl), P.endpoint_unit, str(ctl)))
        self.before_archive(code, 'service')

    def test_terminal_replaced_before_archive(self):
        a = self.w.ep_path(self.w.layout.window)
        code = 'os.chmod(%r, 0o700)\nos.unlink(%r)\nopen(%r, "w").write("{}")\nos.chmod(%r, 0o400)' % (
            str(a), str(a / 'terminal.json'), str(a / 'terminal.json'), str(a / 'terminal.json'))
        self.before_archive(code, 'archive_window_terminal')

    def test_pycache_before_archive(self):
        self.before_archive('os.mkdir(%r)' % str(self.w.ep_path(D + '/__pycache__')), 'pycache')

    def test_extra_file_in_archive_window_before_archive(self):
        self.before_archive('open(%r, "w").write("x")' % str(self.w.ep_path(self.w.layout.window + '/extra')), 'archive_window_entries')


class StopConditionTest(WorldTest):
    """Every stop condition stops before the archive and names itself."""

    def setUp(self):
        super().setUp()
        self.w.make_staged()

    def stop(self, code, **control):
        self.w.control.update(control)
        rc, out = self.w.run('window')
        self.assertStopped(rc, out, code)
        return out

    # Local tools.
    def test_local_package_tampered(self):
        (self.w.tools / 'pkg/network_d03_history_pins.json').write_text('changed')
        self.stop('local_stop_local_manifest')

    def test_local_pycache(self):
        (self.w.tools / 'pkg/__pycache__').mkdir()
        self.stop('local_stop_local_')

    def test_parent_observe_tampered(self):
        with open(self.w.op / 'parent-observe.py', 'a') as f:
            f.write('#\n')
        self.stop('local_stop_parent_observe_hash')

    def test_qga_runner_tampered(self):
        with open(self.w.op / 'qga.py', 'a') as f:
            f.write('#\n')
        self.stop('local_stop_qga_runner_hash')

    def test_phase2b_report_copy_tampered(self):
        (self.w.phase2b / 'result.json').write_bytes(b'{}')
        self.stop('result_hash')

    def test_parent_baseline_tampered(self):
        (self.w.phase2b / 'parent-baseline.json').write_bytes(b'{}')
        self.stop('parent-baseline_hash')

    # Operator check.
    def test_parent_not_preserved(self):
        self.stop('operator', operator_preserved=False)

    def test_operator_pid_present(self):
        self.stop('operator', operator_pid_present=True)

    # Lab02 pins and host.
    def test_boot_id_differs(self):
        self.w.lab_path('/proc/sys/kernel/random/boot_id').write_text('other\n')
        self.stop('lab02_window_stop_boot')

    def test_lab02_package_tampered(self):
        self.w.lab_path(self.w.layout.lab02_workdir + '/pkg/network_d03_nested_pins.json').write_text('x')
        self.stop('lab02_window_stop_manifest')

    def test_lab02_extra_package_entry(self):
        self.w.lab_path(self.w.layout.lab02_workdir + '/pkg/extra.py').write_text('x')
        self.stop('lab02_window_stop_manifest_entries')

    def test_lab02_pycache(self):
        self.w.lab_path(self.w.layout.lab02_workdir + '/__pycache__').mkdir()
        self.stop('lab02_window_stop_pycache')

    def test_pycache_appears_during_window(self):
        self.w.control['hooks'] = {'observe': [str(self.w.lab_path(self.w.layout.lab02_workdir + '/pkg/__pycache__'))]}
        self.stop('lab02_window_stop_manifest_entries')

    def test_pycache_appears_in_workdir_during_window(self):
        self.w.control['hooks'] = {'observe': [str(self.w.lab_path(self.w.layout.lab02_workdir + '/__pycache__'))]}
        self.stop('lab02_window_stop_pycache')

    def test_validator_hash(self):
        self.w.lab_path(self.w.layout.lab02_workdir + '/failed-network-terminal').write_text('x')
        self.stop('lab02_window_stop_validator_hash')

    def test_cp_observer_hash(self):
        with open(self.w.lab_path(self.w.layout.lab02_workdir + '/d03-cp-observe'), 'a') as f:
            f.write('#\n')
        self.stop('lab02_window_stop_cp_observe_hash')

    def test_report_copy_on_lab02(self):
        self.w.lab_path(self.w.layout.lab02_workdir + '/result.json').write_text('{}')
        self.stop('lab02_window_stop_report_hash')

    def test_receipts_hash(self):
        self.w.lab_path(self.w.layout.lab02_receipts).write_text('{}')
        self.stop('lab02_window_stop_receipts_hash')

    def test_typed_receipts_hash(self):
        self.w.lab_path(self.w.layout.lab02_workdir + '/typed-receipts.json').write_text('{}')
        self.stop('lab02_window_stop_typed_receipts_hash')

    def test_lab02_outdir_not_empty(self):
        self.w.lab_path(self.w.layout.lab02_workdir + '/archive-window-2/x').write_text('x')
        self.stop('lab02_window_stop_outdir_not_empty')

    def test_lab02_outdir_missing(self):
        os.rmdir(self.w.lab_path(self.w.layout.lab02_workdir + '/archive-window-2'))
        self.stop('lab02_window_stop_outdir')

    # Lab02 tools.
    def test_cp_not_accepted(self):
        self.stop('lab02_window_stop_cp', cp_reject=True)

    def test_cp_holds_remaining(self):
        self.stop('gate_lab02', holds=1)

    def test_false_field(self):
        self.stop('lab02_window_stop_observe', false_fields=['account_absent'])

    def test_residue_extra_path(self):
        pins = list(P.residue) + ['/run/extra']
        self.stop('observe_summary', absence_patch={'residual_dangling_gid_paths': pins})

    def test_residue_other_path(self):
        out = self.stop('gate_lab02', absence_patch={'residual_dangling_gid_paths': ['/run/a', '/run/b', '/run/c']})
        self.assertIn('residue', out)

    def test_scan_violation(self):
        out = self.stop('gate_lab02', fs_patch={'violation_count': 1, 'violations': [{'path': '/x'}]})
        self.assertIn('scan_violation_or_unreadable', out)

    def test_unreadable(self):
        out = self.stop('gate_lab02', fs_patch={'unreadable': ['/x']})
        self.assertIn('scan_violation_or_unreadable', out)

    def test_absence_wrong_boot(self):
        out = self.stop('gate_lab02', absence_patch={'vm_boot_id': 'other'})
        self.assertIn('absence_host', out)

    def test_observation_refused(self):
        self.stop('lab02_window_stop_observation', observation_refuse=True)

    def test_collector_fails(self):
        self.stop('lab02_window_stop_collector', collector_fail=True)

    def test_cp_summary_earlier_than_terminal(self):
        # LAB-11: the terminal's observed_at must not be later than the CP observation.
        out = self.stop('gate_lab02', cp_summary_observed_at='2000-01-01T00:00:00Z')
        self.assertIn('terminal_observed_at_is_earliest', out)

    def test_terminal_earlier_than_every_observation(self):
        # The terminal time must be the earliest observation, not merely no later than it.
        out = self.stop('gate_lab02', observation_shift_s=-1)
        self.assertIn('terminal_observed_at_is_earliest', out)

    def test_cp_summary_observed_at_malformed(self):
        for bad in ['not a time', None, 5, '2026-11-17T19:30:00']:
            with self.subTest(bad=bad):
                self.setUp()
                out = self.stop('gate_lab02', cp_summary_observed_at=bad)
                self.assertIn('[cp_observed_at', out)

    def test_cp_observed_at_equal_to_absence_runs(self):
        # Both on lab02's clock: a CP snapshot stamped the same microsecond as the absence observation is valid.
        self.w.control['absence_at_cp'] = True
        rc, out = self.w.run('window')
        self.assertEqual(rc, 0, out)
        self.assertIn('GATE_OK lab02', out)

    def test_cp_observed_at_in_the_future(self):
        # The CP snapshot runs on lab02 before the absence observer, on the same clock.
        for control in [dict(cp_summary_observed_at='2099-01-01T00:00:00Z'), dict(cp_offset_s=5)]:
            with self.subTest(control=control):
                self.setUp()
                out = self.stop('gate_lab02', **control)
                self.assertIn('[cp_observed_at]', out)

    def test_terminal_wrong_report(self):
        out = self.stop('gate_lab02', terminal_patch={'report_sha256': '0' * 64})
        self.assertIn('terminal_report', out)

    # Endpoint host.
    def test_machine_id_differs(self):
        self.w.ep_path('/etc/machine-id').write_text('0' * 32 + '\n')
        self.stop('endpoint_window_stop_machine')

    def test_endpoint_pid_differs(self):
        self.w.control['units'][P.endpoint_unit]['MainPID'] = '1'
        self.stop('endpoint_window_stop_service')

    def test_endpoint_restarted(self):
        self.w.control['units'][P.endpoint_unit]['NRestarts'] = '1'
        self.stop('endpoint_window_stop_service')

    def test_endpoint_inactive(self):
        self.w.control['units'][P.endpoint_unit]['ActiveState'] = 'inactive'
        self.stop('endpoint_window_stop_service')

    def test_start_ticks_differ(self):
        self.w.ep_path('/proc/%d/stat' % P.endpoint_pid).write_text(stat_line(P.endpoint_pid, 1))
        self.stop('endpoint_window_stop_start_ticks')

    def test_eighth_transition(self):
        self.w.ep_path(self.w.layout.transitions_dir + '/extra').mkdir()
        self.stop('endpoint_window_stop_transitions')

    def test_target_exists(self):
        self.w.ep_path(self.w.layout.transitions_dir + '/' + P.archive_target).mkdir()
        self.stop('endpoint_window_stop_transitions')

    def test_endpoint_package_tampered(self):
        self.w.ep_path(D + '/pkg/network_endpoint_rotation.py').write_text('x')
        self.stop('endpoint_window_stop_manifest')

    def test_endpoint_pycache(self):
        self.w.ep_path(D + '/__pycache__').mkdir()
        self.stop('endpoint_window_stop_pycache')

    def test_endpoint_report_copy_tampered(self):
        p = self.w.ep_path(self.w.layout.window + '/result.json')
        p.chmod(0o600)
        p.write_text('{}')
        p.chmod(0o400)
        self.stop('endpoint_window_stop_staged_result')

    def test_endpoint_window_not_staged(self):
        a = self.w.ep_path(self.w.layout.window)
        (a / 'result.json').unlink()
        self.stop('endpoint_window_stop_staged_entries')

    def test_endpoint_observer_refused(self):
        self.stop('endpoint_window_stop_endpoint_observer', endpoint_reject=True)

    def test_sequence_below_8249(self):
        self.stop('endpoint_observer_summary', endpoint_patch={'sequence': P.endpoint_sequence - 1})

    def test_journal_not_authenticated(self):
        out = self.stop('gate_endpoint', endpoint_patch={'journal_authenticated': False})
        self.assertIn('endpoint_journal_authenticated', out)

    def test_endpoint_pid_in_observation(self):
        self.stop('gate_endpoint', endpoint_patch={'service_pid': 1})

    # Planner.
    def test_planner_fails(self):
        self.stop('planner', planner_fail=True)

    def test_plan_allows_execution(self):
        out = self.stop('gate_plan', plan_patch={'execution_allowed': True})
        self.assertIn('plan_flags', out)

    def test_plan_binds_other_terminal(self):
        self.stop('gate_plan', plan_patch={'terminal_evidence_sha256': '0' * 64})


class RestageTest(WorldTest):
    def test_restage_then_precheck_then_window(self):
        self.w.make_stale_window()
        rc, out = self.w.run('precheck')
        self.assertEqual(rc, 0, out)
        self.assertIn('STATE endpoint archive_window attempt1_stale', out)
        self.assertIn('STATE endpoint attempt1 absent', out)
        self.assertIn('STATE lab02 lab02_outdir absent', out)

        rc, out = self.w.run('restage')
        self.assertEqual(rc, 0, out)
        self.assertIn('RESTAGE_OK', out)
        old = self.w.ep_path(self.w.layout.attempt1)
        self.assertEqual(stat.S_IMODE(os.lstat(old).st_mode), 0o500)
        for n, (raw, _) in self.w.stale.items():
            self.assertEqual((old / n).read_bytes(), raw)
            self.assertEqual(stat.S_IMODE(os.lstat(old / n).st_mode), 0o400)
        a = self.w.ep_path(self.w.layout.window)
        self.assertEqual(os.listdir(a), ['result.json'])
        self.assertEqual((a / 'result.json').read_bytes(), self.w.report)
        self.assertEqual(stat.S_IMODE(os.lstat(a).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.lstat(a / 'result.json').st_mode), 0o400)
        o = self.w.lab_path(self.w.layout.lab02_workdir + '/archive-window-2')
        self.assertEqual((os.listdir(o), stat.S_IMODE(os.lstat(o).st_mode)), ([], 0o700))
        self.assertEqual(os.listdir(self.w.lab_path(self.w.layout.lab02_workdir + '/archive-window-1')), [])

        rc, out = self.w.run('precheck')
        self.assertEqual(rc, 0, out)
        self.assertIn('STATE endpoint archive_window staged', out)
        self.assertIn('STATE endpoint attempt1 preserved', out)
        self.assertIn('STATE lab02 lab02_outdir empty', out)

        rc, out = self.w.run('window')
        self.assertEqual(rc, 0, out)
        self.assertEqual(len(self.w.archive_calls()), 1)

    def test_restage_refuses_existing_attempt1(self):
        self.w.make_stale_window()
        self.w.ep_path(self.w.layout.attempt1).mkdir()
        rc, out = self.w.run('restage')
        self.assertStopped(rc, out, 'restage_endpoint_stop_attempt1_exists')
        self.assertEqual(sorted(os.listdir(self.w.ep_path(self.w.layout.window))), sorted(self.w.stale))
        self.assertFalse(self.w.lab_path(self.w.layout.lab02_workdir + '/archive-window-2').exists())

    def test_restage_refuses_existing_lab02_outdir(self):
        self.w.make_stale_window()
        self.w.lab_path(self.w.layout.lab02_workdir + '/archive-window-2').mkdir()
        rc, out = self.w.run('restage')
        self.assertStopped(rc, out, 'restage_lab02_pre_stop_lab02_outdir_exists')
        self.assertFalse(self.w.ep_path(self.w.layout.attempt1).exists())
        self.assertEqual(self.w.ssh_calls(), [])

    def test_restage_refuses_reusing_attempt1_outdir(self):
        self.w.make_stale_window()
        rc, out = self.w.run('restage', outdir='archive-window-1')
        self.assertStopped(rc, out, 'restage_lab02_pre_stop_lab02_outdir_exists')

    def test_restage_refuses_unexpected_stale_contents(self):
        self.w.make_stale_window()
        p = self.w.ep_path(self.w.layout.window + '/endpoint.json')
        p.write_text('{}')
        rc, out = self.w.run('restage')
        self.assertStopped(rc, out, 'restage_endpoint_stop_stale_endpoint')
        self.assertFalse(self.w.ep_path(self.w.layout.attempt1).exists())

    def test_restage_refuses_when_already_restaged(self):
        self.w.make_stale_window()
        rc, out = self.w.run('restage')
        self.assertEqual(rc, 0, out)
        rc, out = self.w.run('restage', outdir='archive-window-3')
        self.assertStopped(rc, out, 'restage_endpoint_stop_attempt1_exists')
        self.assertFalse(self.w.lab_path(self.w.layout.lab02_workdir + '/archive-window-3').exists())

    def test_restage_refuses_bad_report_copy(self):
        self.w.make_stale_window()
        self.w.report_copy.write_bytes(b'{}')
        rc, out = self.w.run('restage')
        self.assertStopped(rc, out, 'local_stop_report_copy_hash')
        self.assertEqual(self.w.ssh_calls(), [])

    def test_restage_refuses_changed_endpoint(self):
        self.w.make_stale_window()
        self.w.control['units'][P.endpoint_unit]['MainPID'] = '7'
        rc, out = self.w.run('restage')
        self.assertStopped(rc, out, 'restage_endpoint_stop_service')
        self.assertFalse(self.w.ep_path(self.w.layout.attempt1).exists())

    def test_rename_never_replaces(self):
        tmp = Path(os.path.realpath(tempfile.mkdtemp()))
        self.addCleanup(shutil.rmtree, tmp)
        (tmp / 'a').mkdir()
        (tmp / 'b').mkdir()  # an empty directory: plain rename(2) would replace it
        helper = d.render_helper(str(tmp), self.w.owner, 'systemctl')
        r = subprocess.run([sys.executable, '-I', '-c', helper, 'rename', d.b64json({'src': '/a', 'dst': '/b'})], stdout=subprocess.PIPE)
        self.assertEqual((r.returncode, r.stdout), (1, b'STOP rename_target_exists\n'))
        self.assertTrue((tmp / 'a').is_dir())

    def test_window_refuses_unrestaged_endpoint(self):
        self.w.make_stale_window()
        self.w.lab_path(self.w.layout.lab02_workdir + '/archive-window-2').mkdir(mode=0o700)
        rc, out = self.w.run('window')
        self.assertStopped(rc, out, 'endpoint_window_stop_staged_entries')


class PrecheckTest(WorldTest):
    def test_precheck_fresh(self):
        rc, out = self.w.run('precheck')
        self.assertEqual(rc, 0, out)
        self.assertIn('STATE endpoint archive_window absent', out)
        self.assertIn('PRECHECK_OK', out)
        self.assertEqual(self.w.events(), [])

    def test_precheck_unit_installed_on_lab02(self):
        self.w.control['units']['agents-cloud-node'] = dict(LoadState='loaded', ActiveState='inactive')
        rc, out = self.w.run('precheck')
        self.assertStopped(rc, out, 'lab02_precheck_stop_unit_agents_cloud_node')

    def test_precheck_install_path_present(self):
        self.w.lab_path('/etc/agents-cloud').mkdir(parents=True)
        rc, out = self.w.run('precheck')
        self.assertStopped(rc, out, 'lab02_precheck_stop_install_path_1')

    def test_precheck_account_present(self):
        import pwd
        self.w.layout = dataclasses.replace(self.w.layout, lab02_account=pwd.getpwuid(os.getuid()).pw_name)
        rc, out = self.w.run('precheck')
        self.assertStopped(rc, out, 'lab02_precheck_stop_account')

    def test_precheck_unexpected_archive_window(self):
        self.w.ep_path(self.w.layout.window).mkdir(mode=0o700)
        (self.w.ep_path(self.w.layout.window) / 'x').write_text('x')
        rc, out = self.w.run('precheck')
        self.assertStopped(rc, out, 'endpoint_precheck_stop_archive_window')

    def test_precheck_writes_nothing_remote(self):
        before = sorted(str(p) for p in self.w.tmp.rglob('*') if 'operator' not in p.parts and p.name not in ('ssh.log', 'control.json'))
        rc, out = self.w.run('precheck')
        self.assertEqual(rc, 0, out)
        after = sorted(str(p) for p in self.w.tmp.rglob('*') if 'operator' not in p.parts and p.name not in ('ssh.log', 'control.json'))
        self.assertEqual(before, after)


if __name__ == '__main__':
    unittest.main()
