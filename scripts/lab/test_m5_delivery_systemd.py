"""Real-systemd qualification of the M5 delivery and handoff payloads (G7).

Runs only inside the disposable privileged container that
scripts/lab/run_m5_delivery_systemd.sh creates (systemd as PID 1, private
cgroup namespace, tmpfs /run, hostname agents-cloud-m0-02, no host mounts).
Never run it on a lab or production host: it installs, stops and deletes the
agents-cloud units, configs and release directories of the container.

What is real: systemd (257 in debian:trixie, or 255 in ubuntu:24.04 as on lab02,
selected by AGENTS_M5_SYSTEMD_MAJOR) and its unit semantics, the
credential and bind mounts, the cgroup freezer and kill, and the exact committed
payloads (scripts/lab/m5_lab02/*.sh) and wrappers, run as `python3 -I`. The
units are the installer's own output (scripts/lab/testdata/m5_delivery_units,
kept equal to internal/serviceinstall by TestM5DeliveryUnitGoldensAreInstallerOutput)
with only the placeholder agent digest replaced. What is fake: the node-agent
(scripts/lab/testdata/m5_fake_node_agent, two builds A and B), every config's
contents, and /dev/kvm (a synthetic character device with /dev/full's numbers).
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import sys
import time
import unittest

LAB = Path(__file__).resolve().parent
PAYLOADS = LAB / 'm5_lab02'
GOLDENS = LAB / 'testdata' / 'm5_delivery_units'
FAKE = Path('/opt/m5-fake')
NODE, HELPER, NETWORK = 'agents-cloud-node.service', 'agents-cloud-helper.service', 'agents-cloud-network.service'
UNITS = (NETWORK, HELPER, NODE)
PLACEHOLDER = 'a' * 64
DAY, REL_T, DAY_T = '20261120', '0123abcd', '20261120'
LAB_ROOT = Path('/opt/agents-cloud-lab')
CONFIGS = Path('/etc/agents-cloud-services')
RELEASES = Path('/opt/agents-cloud-services/releases')
UUID = 'cb9d447f-5fc1-4e42-9358-4db0d7925d83'
H32 = lambda c: c * 32
H64 = lambda c: c * 64


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run(*args, check=True, timeout=60):
    return subprocess.run(args, check=check, capture_output=True, text=True, timeout=timeout)


def ctl(*args, check=True):
    return run('/usr/bin/systemctl', *args, check=check)


def show(unit, *props):
    out = ctl('show', unit, *('--property=' + p for p in props)).stdout
    return dict(line.split('=', 1) for line in out.splitlines() if '=' in line)


def send(name, values, timeout=900):
    """As the QGA runner does: assignment lines prepended to the committed payload."""
    header = ''.join("%s='%s'\n" % kv for kv in values.items())
    env = {'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'}
    return subprocess.run(['/bin/bash', '-c', header + (PAYLOADS / name).read_text()], capture_output=True,
                          text=True, timeout=timeout, env=env)


def fields(stdout):
    return dict(line.split('=', 1) for line in stdout.splitlines() if re.match(r'^[a-z_0-9]+=', line))


def write(path, raw, mode=0o600, owner=(0, 0)):
    path = Path(path)
    path.write_bytes(raw if isinstance(raw, bytes) else raw.encode())
    os.chown(path, *owner)
    path.chmod(mode)
    return path


def wait(predicate, what, seconds=30):
    end = time.monotonic() + seconds
    while not predicate():
        if time.monotonic() > end:
            raise AssertionError('timed out waiting for ' + what)
        time.sleep(.1)


@unittest.skipUnless(os.environ.get('AGENTS_M5_DELIVERY_SYSTEMD') == 'isolated-local-systemd',
                     'requires the disposable systemd container of run_m5_delivery_systemd.sh')
class M5DeliverySystemd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        assert Path('/.dockerenv').exists() and Path('/proc/1/comm').read_text().strip() == 'systemd'
        version = run('/usr/bin/systemctl', '--version').stdout.split('\n')[0]
        print('systemd_version=' + version, flush=True)
        major = os.environ.get('AGENTS_M5_SYSTEMD_MAJOR', '257')
        assert major in ('255', '257') and version.startswith('systemd %s ' % major), version
        assert Path('/etc/hostname').read_text().strip() == 'agents-cloud-m0-02'
        assert not Path('/dev/kvm').exists(), 'refuse a real KVM device'
        assert not any((Path('/etc/systemd/system') / u).exists() for u in UNITS)
        # Docker mounts the container's /run tmpfs private. On a host, / and /run are
        # shared, which systemd needs to propagate credential mounts into a unit's
        # namespace (as test_ordinary_recovery_delivery_systemd.py also does).
        assert run('findmnt', '-n', '-o', 'FSTYPE', '/run').stdout.strip() == 'tmpfs'
        run('mount', '--make-shared', '/run')
        cls.a, cls.b = sha(FAKE / 'node-agent-A'), sha(FAKE / 'node-agent-B')
        assert cls.a != cls.b
        # Synthetic lab02 identity: the payloads read the SMBIOS UUID.
        uuid = write('/opt/m5-fake/product_uuid', UUID + '\n', 0o444)
        run('mount', '--bind', str(uuid), '/sys/class/dmi/id/product_uuid')
        os.mknod('/dev/kvm', stat.S_IFCHR | 0o600, os.makedev(1, 7))
        run('groupadd', '-g', '61002', 'agents-cloud')
        run('useradd', '-u', '61002', '-g', '61002', '-M', '-d', '/nonexistent', '-s', '/usr/sbin/nologin', 'agents-cloud')
        cls.delivery_tool = LAB / 'checkpoint_transition_delivery.py'
        cls.handoff_tool = LAB / 'checkpoint_transition_handoff.py'
        cls.delivery_sha, cls.handoff_sha = sha(cls.delivery_tool), sha(cls.handoff_tool)

    @classmethod
    def tearDownClass(cls):
        cls.remove_installation()
        Path('/dev/kvm').unlink()
        run('umount', '/sys/class/dmi/id/product_uuid')
        run('userdel', 'agents-cloud')
        run('groupdel', 'agents-cloud', check=False)

    # -- the fake installation, rebuilt for every test --------------------------------

    @staticmethod
    def remove_installation():
        for u in reversed(UNITS):
            ctl('stop', u, check=False)
        for d in ('/etc/systemd/system', '/run/systemd/system', '/etc/systemd/system/multi-user.target.wants'):
            for u in UNITS:
                for p in (Path(d) / u, Path(d) / (u + '.d')):
                    if p.is_dir() and not p.is_symlink():
                        shutil.rmtree(p)
                    elif p.exists() or p.is_symlink():
                        p.unlink()
        ctl('daemon-reload')
        ctl('reset-failed', check=False)
        for p in ('/opt/agents-cloud-services', '/etc/agents-cloud-services', '/var/lib/agents-cloud',
                  '/var/lib/agents-cloud-node', str(LAB_ROOT), '/run/m5-fake'):
            if Path(p).exists():
                shutil.rmtree(p)
        for p in ('/run/agents-cloud-transition-delivery.lock', '/run/agents-cloud-handoff.lock'):
            Path(p).unlink(missing_ok=True)

    def setUp(self):
        self.remove_installation()
        self.addCleanup(self.remove_installation)
        a = self.a
        self.src = RELEASES / a / 'node-agent'
        self.src.parent.mkdir(parents=True, mode=0o755)
        for p in (RELEASES.parent, RELEASES, self.src.parent):
            p.chmod(0o755)
        shutil.copyfile(FAKE / 'node-agent-A', self.src)
        self.src.chmod(0o555)
        CONFIGS.mkdir(mode=0o700)
        helper = {'socket_path': '/run/agents-cloud-helper/helper.sock', 'allowed_uid': 61002, 'socket_gid': 61002,
                  'preflight_config_file': str(CONFIGS / 'preflight.json'),
                  'smoke_profile_file': str(CONFIGS / 'smoke-profile.json'),
                  'runtime_trust_file': str(CONFIGS / 'runtime-trust.json'),
                  'resource_policy': {'version': 1}, 'runtime_capacity': {'memory_bytes': 1}}
        write(CONFIGS / 'helper.json', json.dumps(helper))
        write(CONFIGS / 'node.json', json.dumps({'fixture': True}, indent=2))
        preflight = {'data_dir': '/var/lib/agents-cloud', 'artifacts': [
            {'kind': 'guest-agent', 'path': '/opt/agents-cloud-lab/guest-agent', 'sha256': H64('c')},
            {'kind': 'node-agent', 'path': str(self.src), 'sha256': a}], 'node_config_file': str(CONFIGS / 'node.json')}
        write(CONFIGS / 'preflight.json', json.dumps(preflight, indent=2))
        write(CONFIGS / 'smoke-profile.json', json.dumps({'cgroup_root': '/sys/fs/cgroup/system.slice/' + HELPER}))
        for name in ('runtime-trust.json', 'network.json'):
            write(CONFIGS / name, '{}')
        for name in ('server-ca.pem', 'node-ca.pem'):
            write(CONFIGS / name, '-----BEGIN CERTIFICATE-----\nZmFrZQ==\n-----END CERTIFICATE-----\n')
        write(CONFIGS / 'ticket', 'synthetic-ticket-never-pinned')
        data = Path('/var/lib/agents-cloud'); data.mkdir(mode=0o755)
        state = data / 'service-agent'; state.mkdir(mode=0o700); os.chown(state, 61002, 61002)
        write(state / 'marker', 'installed-state', 0o644, (61002, 61002))
        # The G3 installer journal lives on the lab filesystem at m5_lab02_install.py DATA.
        runtime = data / 'm5-desktop-runtime'; runtime.mkdir(mode=0o755)
        journal = runtime / 'service-install'; journal.mkdir(mode=0o700)
        self.journal = journal / 'complete.json'
        write(journal / 'complete.json', json.dumps({'status': 'Complete'}))
        Path('/var/lib/agents-cloud-node').mkdir(mode=0o700)
        for u in UNITS:
            raw = (GOLDENS / u).read_text().replace(PLACEHOLDER, a)
            write(Path('/etc/systemd/system') / u, raw, 0o644)
        self.node_unit_sha = sha('/etc/systemd/system/' + NODE)
        ctl('daemon-reload')
        ctl('start', NODE)
        self.assert_running(NODE, self.src)
        self.assert_running(HELPER, self.src)
        self.assertEqual(show(NETWORK, 'ActiveState', 'SubState'), {'ActiveState': 'active', 'SubState': 'exited'})
        # Release B, as release-verify.sh leaves it.
        LAB_ROOT.mkdir(mode=0o755)
        rel = LAB_ROOT / ('release-m3-%s-%s' % (REL_T, DAY_T)); rel.mkdir(mode=0o700)
        (rel / 'extracted' / 'bin').mkdir(parents=True, mode=0o755)
        (rel / 'extracted').chmod(0o755)
        self.target = rel / 'extracted' / 'bin' / 'node-agent'
        shutil.copyfile(FAKE / 'node-agent-B', self.target); self.target.chmod(0o755)

    def assert_running(self, unit, exe):
        s = show(unit, 'ActiveState', 'SubState', 'MainPID')
        self.assertEqual((s['ActiveState'], s['SubState']), ('active', 'running'), unit)
        # A Type=simple start returns after fork; the executor execs the binary next.
        def executed():
            try:
                return os.readlink('/proc/%s/exe' % s['MainPID']) == str(exe)
            except FileNotFoundError:
                return False
        wait(executed, unit + ' executable ' + str(exe), 10)
        self.assertEqual(show(unit, 'MainPID')['MainPID'], s['MainPID'], unit)
        return int(s['MainPID'])

    # -- payload steps -------------------------------------------------------------------

    def upload(self, source, destination):
        """upload.py leaves a file owned by root with an ordinary mode; the payload seals it."""
        shutil.copyfile(source, destination)
        Path(destination).chmod(0o644)

    def stage_delivery(self):
        base = dict(TOOL8=self.delivery_sha[:8], DAY=DAY)
        r = send('delivery-stage.sh', dict(base, WHAT='dir'))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.stage = LAB_ROOT / ('m5-delivery-%s-%s' % (self.delivery_sha[:8], DAY))
        self.upload(self.delivery_tool, self.stage / 'checkpoint_transition_delivery.py')
        r = send('delivery-stage.sh', dict(base, WHAT='seal', TOOL_SHA=self.delivery_sha))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        f = fields(r.stdout)
        self.assertIn('delivery_wrapper_imports_isolated', r.stdout)
        self.assertEqual(f['node_unit_sha256'], self.node_unit_sha)
        self.assertEqual(f['node_main_exe_sha256'], self.a)
        rerun = send('delivery-stage.sh', dict(base, WHAT='seal', TOOL_SHA=self.delivery_sha))
        self.assertEqual(rerun.returncode, 2, rerun.stdout)
        self.assertIn('already sealed', rerun.stdout)
        return base

    def deliver(self, work, node_sha=None, unit_sha=None, **values):
        v = dict(TOOL8=self.delivery_sha[:8], DAY=DAY, TOOL_SHA=self.delivery_sha, WORK=work, MODE='deliver',
                 NODE_SHA=node_sha or self.a, NODE_UNIT_SHA=unit_sha or self.node_unit_sha)
        v.update(values)
        r = send('deliver.sh', v)
        out = {}
        w = self.stage / 'runs' / work
        if (w / 'output.json').exists() and (w / 'output.json').stat().st_size:
            out = json.loads((w / 'output.json').read_text())
        return r, fields(r.stdout), out

    def assert_delivered(self, r, f, out, helper_pid, exe):
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual((f['tool_exit'], f['command_exit'], f['command_result'], f['daemon_restored'], f['receipt_stage'],
                          f['node_receipt'], f['delivery_pass']),
                         ('0', '0', 'success', 'true', 'restored', 'typed', 'true'), r.stdout)
        self.assertTrue(out['credential_read'] and out['state_binding_read'] and out['delivery_completed'], out)
        self.assertEqual((out['uid'], out['gid']), (61002, 61002))
        self.assertGreater(int(f['delivery_wall_ms']), 0)
        self.assertEqual(self.assert_running(HELPER, exe), helper_pid, 'delivery must never restart the helper')
        self.assert_running(NODE, exe)
        self.assertFalse(Path('/run/systemd/system/' + NODE + '.d').exists())
        self.assertEqual(show(NODE, 'DropInPaths', 'Type'), {'DropInPaths': '', 'Type': 'simple'})

    # -- tests ---------------------------------------------------------------------------

    def test_retirement_and_disposal_deliveries_on_installer_units(self):
        """F.4/F.5: same-unit delivery keeps credentials, state binding and helper."""
        self.stage_delivery()
        helper_pid = self.assert_running(HELPER, self.src)
        node_pid = self.assert_running(NODE, self.src)
        r, f, out = self.deliver('retire', COMMAND='checkpoint-recovery-deliver', PHASE='resume-retirement',
                                 OPERATION=H32('b'), COMMAND_SHA=H64('c'), GATE='h6b')
        self.assert_delivered(r, f, out, helper_pid, self.src)
        self.assertEqual(out['command'], 'checkpoint-recovery-deliver')
        self.assertEqual(out['flags'], {'--config': '/run/credentials/%s/node.json' % NODE, '--phase': 'resume-retirement',
                                        '--operation': H32('b'), '--command-sha256': H64('c')})
        self.assertNotEqual(self.assert_running(NODE, self.src), node_pid)
        print('retire delivery_wall_ms=' + f['delivery_wall_ms'], flush=True)
        # Refuse-on-rerun: the same WORK never delivers twice, and nothing changes.
        pid = self.assert_running(NODE, self.src)
        again, f2, _ = self.deliver('retire', COMMAND='checkpoint-recovery-deliver', PHASE='resume-retirement',
                                    OPERATION=H32('b'), COMMAND_SHA=H64('c'), GATE='h6b')
        self.assertEqual(again.returncode, 2, again.stdout)
        self.assertIn('never deliver twice', again.stdout)
        self.assertEqual(self.assert_running(NODE, self.src), pid)
        # A go-ahead token for another step is refused before anything is written.
        wrong, _, _ = self.deliver('dispose', COMMAND='checkpoint-recovery-deliver', PHASE='resume-disposal',
                                   OPERATION=H32('d'), COMMAND_SHA=H64('e'), GATE='h6b')
        self.assertEqual(wrong.returncode, 2, wrong.stdout)
        self.assertFalse((self.stage / 'runs' / 'dispose.delivery.json').exists())
        r, f, out = self.deliver('dispose', COMMAND='checkpoint-recovery-deliver', PHASE='resume-disposal',
                                 OPERATION=H32('d'), COMMAND_SHA=H64('e'), GATE='h6c')
        self.assert_delivered(r, f, out, helper_pid, self.src)
        print('dispose delivery_wall_ms=' + f['delivery_wall_ms'], flush=True)

    def test_exit_77_is_a_failed_command_not_success(self):
        """#472: the node unit's SuccessExitStatus=77 must not make a refused CLI succeed."""
        self.stage_delivery()
        helper_pid = self.assert_running(HELPER, self.src)
        r, f, out = self.deliver('revoked', COMMAND='checkpoint-transition-deliver', PHASE='transition-collect',
                                 OPERATION='77' + 'b' * 30, COMMAND_SHA=H64('c'), GATE='h6f')
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertEqual((f['command_exit'], f['command_result'], f['daemon_restored']), ('77', 'exit-code', 'true'), r.stdout)
        self.assertFalse(out['delivery_completed'])
        self.assertIn('CLI failed', r.stdout)
        self.assertEqual(self.assert_running(HELPER, self.src), helper_pid)
        self.assert_running(NODE, self.src)
        # Control: under the installed unit's own lists, exit 77 reads as success.
        probe = run('systemd-run', '--wait', '--collect', '-p', 'Type=oneshot', '-p', 'SuccessExitStatus=77',
                    '/bin/sh', '-c', 'exit 77', check=False)
        self.assertEqual(probe.returncode, 0, probe.stderr)

    def test_zero_exit_without_the_typed_receipt_is_not_a_pass(self):
        """A CLI that exits 0 but prints no typed receipt (or another request's) is exit 4, never a pass."""
        self.stage_delivery()
        helper_pid = self.assert_running(HELPER, self.src)
        r, f, out = self.deliver('silent', COMMAND='checkpoint-transition-deliver', PHASE='transition-cleanup',
                                 OPERATION='0e' + 'b' * 30, COMMAND_SHA=H64('c'), GATE='h6g')
        self.assertEqual(r.returncode, 4, r.stdout)
        self.assertEqual((f['tool_exit'], f['command_exit'], f['command_result'], f['daemon_restored'], f['node_receipt'],
                          f['delivery_pass']), ('4', '0', 'success', 'true', 'absent', 'false'), r.stdout)
        self.assertEqual(out, {})
        self.assertEqual(self.assert_running(HELPER, self.src), helper_pid)
        self.assert_running(NODE, self.src)

    def test_daemon_crash_after_restore_is_a_typed_stop_not_hidden_by_the_reset(self):
        """reset-failed clears only the start counter: a restored daemon that dies is a stop, and
        the next delivery refuses the automatically restarted daemon before changing anything."""
        ctl('enable', NODE)
        self.stage_delivery()
        helper_pid = self.assert_running(HELPER, self.src)
        write('/var/lib/agents-cloud/service-agent/crash-once', '', 0o600, (61002, 61002))
        r, f, out = self.deliver('crash', COMMAND='checkpoint-recovery-deliver', PHASE='resume-retirement',
                                 OPERATION=H32('b'), COMMAND_SHA=H64('c'), GATE='h6b')
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertEqual((f['command_exit'], f['daemon_restored'], f['receipt_stage'], f['node_receipt'], f['delivery_pass']),
                         ('0', 'false', 'daemon_start_intent', 'typed', 'false'), r.stdout)
        self.assertRegex(r.stdout, 'Service is not running|Service main process exited|did not stay running')
        self.assertTrue(out['delivery_completed'])
        # systemd restarts the daemon on its own (Restart=on-failure, RestartSec=10s).
        wait(lambda: show(NODE, 'ActiveState', 'SubState', 'NRestarts') ==
             {'ActiveState': 'active', 'SubState': 'running', 'NRestarts': '1'}, 'automatic restart', 30)
        pid = self.assert_running(NODE, self.src)
        again, f2, _ = self.deliver('after-crash', COMMAND='checkpoint-recovery-deliver', PHASE='resume-disposal',
                                    OPERATION=H32('d'), COMMAND_SHA=H64('e'), GATE='h6c')
        self.assertEqual(again.returncode, 1, again.stdout)
        self.assertIn('restarted automatically since its last start', again.stdout)
        self.assertEqual(f2['delivery_pass'], 'false')
        self.assertFalse((self.stage / 'runs' / 'after-crash' / 'receipt.json').exists())
        self.assertFalse(Path('/run/systemd/system/' + NODE + '.d').exists())
        self.assertEqual(self.assert_running(NODE, self.src), pid, 'a refused delivery changes nothing')
        self.assertEqual(self.assert_running(HELPER, self.src), helper_pid)
        # After an inspected, explicit restart (NRestarts back to 0) deliveries proceed.
        ctl('restart', NODE)
        self.assertEqual(show(NODE, 'NRestarts')['NRestarts'], '0')
        r, f, out = self.deliver('after-restart', COMMAND='checkpoint-recovery-deliver', PHASE='resume-disposal',
                                 OPERATION=H32('d'), COMMAND_SHA=H64('e'), GATE='h6c')
        self.assert_delivered(r, f, out, helper_pid, self.src)

    def test_transition_chain_three_deliveries_back_to_back(self):
        """I.2, I.3, I.5 and K.2 within one 300 s start-limit interval (StartLimitBurst=5).

        The node unit is enabled, so systemd keeps it loaded and its start counter
        survives daemon-reload: 4 deliveries are 8 starts. The control at the end
        shows the counter is live (a plain start/stop loop is refused)."""
        ctl('enable', NODE)
        self.stage_delivery()
        helper_pid = self.assert_running(HELPER, self.src)
        selectors = json.dumps({'version': 1, 'node_id': H32('1')}).encode()
        self.upload_bytes(selectors, self.stage / 'inputs' / 'selectors.json')
        walls = []
        r, f, out = self.deliver('evidence', COMMAND='checkpoint-transition-evidence', INPUT='selectors.json', GATE='h6e')
        self.assert_delivered(r, f, out, helper_pid, self.src)
        self.assertEqual(out['input_sha256'], hashlib.sha256(selectors).hexdigest())
        self.assertEqual(out['flags']['--input-file'], '/run/credentials/%s/transition-input.json' % NODE)
        self.assertEqual(f['input_sha256'], hashlib.sha256(selectors).hexdigest())
        walls.append(int(f['delivery_wall_ms']))
        r, f, out = self.deliver('accept', COMMAND='checkpoint-transition-accept', PREPARATION=H32('2'),
                                 EVIDENCE_SHA=H64('3'), GATE='h6e')
        self.assert_delivered(r, f, out, helper_pid, self.src)
        walls.append(int(f['delivery_wall_ms']))
        r, f, out = self.deliver('launch', COMMAND='checkpoint-transition-resume', CHECKPOINT=H32('4'),
                                 COMMAND_SHA=H64('5'), GATE='h6e')
        self.assert_delivered(r, f, out, helper_pid, self.src)
        walls.append(int(f['delivery_wall_ms']))
        r, f, out = self.deliver('collect', COMMAND='checkpoint-transition-deliver', PHASE='transition-collect',
                                 OPERATION=H32('6'), COMMAND_SHA=H64('7'), GATE='h6f')
        self.assert_delivered(r, f, out, helper_pid, self.src)
        walls.append(int(f['delivery_wall_ms']))
        print('chain delivery_wall_ms=' + ','.join(map(str, walls)), flush=True)
        self.assertEqual(show(NODE, 'NRestarts')['NRestarts'], '0')
        # Control: without the wrapper's reset, starts inside 300 s are refused.
        refused = False
        for _ in range(6):
            ctl('stop', NODE)
            if run('/usr/bin/systemctl', 'start', NODE, check=False).returncode != 0:
                refused = True
                break
        self.assertTrue(refused, 'start limit not observed on the enabled node unit')
        self.assertEqual(show(NODE, 'Result')['Result'], 'start-limit-hit')
        print('control start-limit-hit observed', flush=True)
        ctl('reset-failed', NODE)

    def upload_bytes(self, raw, destination):
        Path(destination).write_bytes(raw)
        Path(destination).chmod(0o644)

    def test_interrupted_wrapper_recovers_once_without_redelivery(self):
        self.stage_delivery()
        helper_pid = self.assert_running(HELPER, self.src)
        values = dict(TOOL8=self.delivery_sha[:8], DAY=DAY, TOOL_SHA=self.delivery_sha, WORK='slow', MODE='deliver',
                      NODE_SHA=self.a, NODE_UNIT_SHA=self.node_unit_sha, COMMAND='checkpoint-transition-deliver',
                      PHASE='transition-cleanup', OPERATION='55' + 'b' * 30, COMMAND_SHA=H64('c'), GATE='h6g')
        header = ''.join("%s='%s'\n" % kv for kv in values.items())
        child = subprocess.Popen(['/bin/bash', '-c', header + (PAYLOADS / 'deliver.sh').read_text()],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        receipt = self.stage / 'runs' / 'slow' / 'receipt.json'
        wait(lambda: receipt.exists() and json.loads(receipt.read_text())['stage'] == 'cli_start_intent', 'CLI start')
        wrapper = run('pgrep', '-f', 'checkpoint_transition_delivery.py --config').stdout.split()
        self.assertEqual(len(wrapper), 1)
        os.kill(int(wrapper[0]), signal.SIGKILL)
        out, _ = child.communicate(timeout=60)
        self.assertNotEqual(child.returncode, 0, out)
        self.assertTrue(Path('/run/systemd/system/' + NODE + '.d/95-m5-delivery.conf').exists(), 'override retained')
        # RemainAfterExit=yes: the completed command stays active/exited until recovery stops it.
        wait(lambda: show(NODE, 'ActiveState', 'SubState') == {'ActiveState': 'active', 'SubState': 'exited'}, 'CLI exit', 20)
        rec = send('deliver.sh', dict(TOOL8=self.delivery_sha[:8], DAY=DAY, TOOL_SHA=self.delivery_sha, WORK='slow',
                                      MODE='recover', GATE='recover'))
        f = fields(rec.stdout)
        self.assertEqual(rec.returncode, 0, rec.stdout + rec.stderr)
        self.assertEqual((f['command_exit'], f['daemon_restored'], f['receipt_stage'], f['node_receipt'], f['delivery_pass']),
                         ('0', 'true', 'restored', 'typed', 'true'))
        self.assertEqual(self.assert_running(HELPER, self.src), helper_pid)
        self.assert_running(NODE, self.src)
        self.assertEqual(len(json.loads((self.stage / 'runs' / 'slow' / 'output.json').read_text().splitlines()[0])['flags']), 4)
        again = send('deliver.sh', dict(TOOL8=self.delivery_sha[:8], DAY=DAY, TOOL_SHA=self.delivery_sha, WORK='slow',
                                        MODE='recover', GATE='recover'))
        self.assertEqual(again.returncode, 2, again.stdout)
        self.assertIn('already sent', again.stdout)

    def stage_handoff(self):
        base = dict(TOOL8=self.handoff_sha[:8], DAY=DAY)
        r = send('handoff-stage.sh', dict(base, WHAT='dir'))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.hstage = LAB_ROOT / ('m5-handoff-%s-%s' % (self.handoff_sha[:8], DAY))
        self.upload(self.handoff_tool, self.hstage / 'checkpoint_transition_handoff.py')
        r = send('handoff-stage.sh', dict(base, WHAT='seal', TOOL_SHA=self.handoff_sha, HELPER_A=self.a,
                                          HELPER_B=self.b, REL_T=REL_T, DAY_T=DAY_T))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('handoff_tool_imports_isolated', r.stdout)
        self.assertIn('"config_valid": true', r.stdout)
        f = fields(r.stdout)
        self.assertEqual(f['validate_exit'], '0')
        config = json.loads((self.hstage / 'handoff.json').read_text())
        self.assertEqual(f['handoff_config_sha256'], sha(self.hstage / 'handoff.json'))
        self.assertNotIn(str(CONFIGS / 'ticket'), json.dumps(config))
        self.assertEqual(len(config['configs']), 8)
        self.assertEqual(config['installer_journal'], {'path': str(self.journal), 'sha256': sha(self.journal)})
        expected_unit = Path('/etc/systemd/system/' + NODE).read_text().replace(str(self.src), str(RELEASES / self.b / 'node-agent'))
        self.assertEqual(f['target_node_unit_sha256'], hashlib.sha256(expected_unit.encode()).hexdigest())
        return f

    def handoff(self, staged, work, mode='run', gate='h6d'):
        return send('handoff-run.sh', dict(TOOL8=self.handoff_sha[:8], DAY=DAY, TOOL_SHA=self.handoff_sha,
                                           CONFIG_SHA=staged['handoff_config_sha256'], WORK=work, MODE=mode, GATE=gate))

    def test_handoff_then_delivery_on_target(self):
        """H.1/H.2 on the installer units (helper Requires= the network unit), then a W5 delivery on B."""
        staged = self.stage_handoff()
        network = show(NETWORK, 'InvocationID', 'ActiveState')
        cgroup = Path('/sys/fs/cgroup/system.slice/' + HELPER).stat().st_ino
        wrong = self.handoff(staged, 'handoff', gate='h6e')
        self.assertEqual(wrong.returncode, 2, wrong.stdout)
        r = self.handoff(staged, 'handoff')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        f = fields(r.stdout)
        self.assertEqual((f['receipt_stage'], f['receipt_completed'], f['receipt_fresh_target_qualification_required'],
                          f['receipt_runtime_acceptance'], f['receipt_admission_reopened']),
                         ('completed', 'true', 'true', 'false', 'true'), r.stdout)
        print('handoff_wall_ms=' + f['handoff_wall_ms'], flush=True)
        target = RELEASES / self.b / 'node-agent'
        self.assert_running(HELPER, target)
        self.assert_running(NODE, target)
        self.assertNotEqual(int(f['helper_cgroup_inode_after']), cgroup)
        self.assertEqual(int(f['helper_cgroup_inode_before']), cgroup)
        self.assertEqual(show(NETWORK, 'InvocationID', 'ActiveState'), network, 'network unit must not restart')
        self.assertIn(str(self.src), Path('/etc/systemd/system/' + NETWORK).read_text())
        self.assertEqual(f['node_unit_sha256'], staged['target_node_unit_sha256'])
        self.assertTrue(self.src.exists(), 'release A stays')
        again = self.handoff(staged, 'handoff-2')
        self.assertEqual(again.returncode, 2, again.stdout)
        self.assertIn('never hand off twice', again.stdout)
        # The delivery wrapper staged in W3 keeps working on B (W5).
        self.stage_delivery_after_handoff()
        helper_pid = self.assert_running(HELPER, target)
        r, f, out = self.deliver('launch', node_sha=self.b, unit_sha=staged['target_node_unit_sha256'],
                                 COMMAND='checkpoint-transition-resume', CHECKPOINT=H32('4'), COMMAND_SHA=H64('5'), GATE='h6e')
        self.assert_delivered(r, f, out, helper_pid, target)
        self.assertEqual(out['revision'], 'B')

    def stage_delivery_after_handoff(self):
        base = dict(TOOL8=self.delivery_sha[:8], DAY=DAY)
        self.assertEqual(send('delivery-stage.sh', dict(base, WHAT='dir')).returncode, 0)
        self.stage = LAB_ROOT / ('m5-delivery-%s-%s' % (self.delivery_sha[:8], DAY))
        self.upload(self.delivery_tool, self.stage / 'checkpoint_transition_delivery.py')
        r = send('delivery-stage.sh', dict(base, WHAT='seal', TOOL_SHA=self.delivery_sha))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_handoff_refuses_kvm_holder_after_freeze_and_restores_source(self):
        """A renewal smoke VM in the helper cgroup: refused after freezing, source thawed and reopened."""
        Path('/run/m5-fake').mkdir(mode=0o700)
        Path('/run/m5-fake/kvm-hold').touch()
        ctl('restart', HELPER)
        ctl('start', NODE)
        helper_pid = self.assert_running(HELPER, self.src)
        staged = self.stage_handoff()
        r = self.handoff(staged, 'handoff')
        self.assertNotIn(r.returncode, (0, 2), r.stdout)
        self.assertIn('Active KVM device prevents handoff', r.stdout)
        f = fields(r.stdout)
        self.assertEqual((f['receipt_stage'], f['receipt_rollback_completed'], f['receipt_completed']),
                         ('recovered', 'true', 'false'), r.stdout)
        self.assertEqual(self.assert_running(HELPER, self.src), helper_pid, 'the frozen source helper is thawed, not killed')
        self.assertEqual(Path('/sys/fs/cgroup/system.slice/%s/cgroup.freeze' % HELPER).read_text().strip(), '0')
        self.assert_running(NODE, self.src)
        self.assertEqual(sha('/etc/systemd/system/' + NODE), self.node_unit_sha)

    def test_interrupted_handoff_recovers_through_payload(self):
        """A handoff interrupted while the source helper is frozen; handoff-run.sh MODE=recover."""
        staged = self.stage_handoff()
        helper_pid = self.assert_running(HELPER, self.src)
        crash = Path('/opt/m5-fake/crash_handoff.py')
        crash.write_text(CRASH_CHILD)
        work = self.hstage / 'runs' / 'interrupted'
        child = run(sys.executable, '-I', '-B', str(crash), str(self.hstage / 'checkpoint_transition_handoff.py'),
                    str(self.hstage / 'handoff.json'), str(work), 'frozen', check=False, timeout=120)
        self.assertEqual(child.returncode, 77, child.stdout + child.stderr)
        self.assertEqual(Path('/sys/fs/cgroup/system.slice/%s/cgroup.freeze' % HELPER).read_text().strip(), '1')
        self.assertEqual(show(NODE, 'ActiveState')['ActiveState'], 'inactive')
        r = self.handoff(staged, 'interrupted', mode='recover', gate='recover')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        f = fields(r.stdout)
        self.assertEqual((f['receipt_stage'], f['receipt_rollback_completed']), ('recovered', 'true'), r.stdout)
        self.assertEqual(self.assert_running(HELPER, self.src), helper_pid)
        self.assert_running(NODE, self.src)
        again = self.handoff(staged, 'interrupted', mode='recover', gate='recover')
        self.assertEqual(again.returncode, 2, again.stdout)


# Loads the staged tool by path (it is run with -I, so it is not importable by
# name) and stops the process right after the named durable stage.
CRASH_CHILD = '''
import importlib.util, os, sys
from pathlib import Path
spec = importlib.util.spec_from_file_location("handoff_under_test", sys.argv[1])
h = importlib.util.module_from_spec(spec); spec.loader.exec_module(h)
class Crash(h.Handoff):
    def record(self, stage, **fields):
        super().record(stage, **fields)
        if stage == sys.argv[4]:
            os._exit(77)
c = h.load_config(sys.argv[2])
work = Path(sys.argv[3]); work.mkdir(mode=0o700)
Crash(work).run(c)
'''


if __name__ == '__main__':
    unittest.main()
