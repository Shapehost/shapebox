"""Tests for scripts/lab/release_n_lab02_install.py (LW1, gap G-N1) and its QGA payloads.

The tool needs Python 3.11+ (hashlib.file_digest), as G3. Run from anywhere:
  python3.11 -I -B scripts/lab/test_release_n_lab02_install.py
Nothing here touches the host: every path the tool writes is patched into a
temporary directory and every host command goes to a recording fake.

Covered here, beside what G3's own test covers for the shared code: the release-N
pins (unfilled until the C pin PR; G3's releases and candidates refused), the
control-plane-recovery install and the upgrade-check step (argv, user, phases), and
the three H-N2 flags (defaults equal G3; each opt-in reaches the plan, the inputs
and the apply checks; a mixed shape across steps refuses).
"""
import base64
import contextlib
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

LAB = Path(__file__).resolve().parent
sys.path.insert(0, str(LAB))   # python3 -I leaves the script directory off sys.path

import release_n_lab02_install as tool  # noqa: E402
import m5_lab02_install as g3  # noqa: E402
import release_n_build  # noqa: E402

ROOT = LAB.parents[1]
PAYLOADS = LAB / 'release_n_lab02_install'
# M5 runbook pins table: G3 re-pinned for release A5 by REV_S5 step 6b (#909, merged 160d0404).
G3_TOOL_SHA = 'bcc52486d0fa7ba18a6b620abfaa9adee539b753e4931f0b00df1a3fb132269e'
KEY = 'ssh-ed25519 ' + base64.b64encode(b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20' + bytes(range(32))).decode()
_any_python = mock.patch.object(tool, 'MIN_PYTHON', (0,))


def setUpModule():
    _any_python.start()


def tearDownModule():
    _any_python.stop()


def sha(data):
    return hashlib.sha256(data).hexdigest()


MIGRATIONS = [{'version': v, 'name': 'm%d' % v, 'sha256': sha(b'%d' % v)} for v in range(1, 81)]
MIGRATIONS[-1]['name'] = 'operation_scan_indexes'
FILLED = {
    'RELEASE_VERSION': 'v0.0.0-lab+m5.0123abcd',
    'RELEASE_DIR_NAME': 'release-m3-0123abcd-20261127',
    'RELEASE_ARCHIVE_SHA': 'a' * 64,
    'RELEASE_MANIFEST_SHA': 'c' * 64,
    'RELEASE_COMPANION_SHA': 'd' * 64,
    'RELEASE_KEY_ID': 'e' * 64,
    'GUEST_AGENT_SHA': 'b' * 64,
    'MIGRATION_COUNT': 80,
    'MIGRATION_LIST_SHA256': tool.migration_list_sha256(MIGRATIONS),
    'CANDIDATE_NAME': 'candidate-ReLn1234',
    'RELEASE_PINS': dict(tool.RELEASE_PINS, **{'bin/control-plane': '1' * 64, 'bin/control-plane-recovery': '0' * 64,
                                              'bin/vmctl': '2' * 64, 'bin/node-agent': '3' * 64}),
    'CANDIDATE_PINS': {'root.ext4': '6' * 64, 'data.ext4': '7' * 64, 'build-manifest.json': '8' * 64, 'SHA256SUMS': '9' * 64},
}
UNFILLED = {name: (dict(tool.RELEASE_PINS) if name == 'RELEASE_PINS' else dict.fromkeys(value, tool.PLACEHOLDER)
                   if isinstance(value, dict) else tool.PLACEHOLDER) for name, value in FILLED.items()}
XFS = tool.shape_from(True, 'data-xfs', True)


@contextlib.contextmanager
def filled(**override):
    with contextlib.ExitStack() as stack:
        for name, value in dict(FILLED, **override).items():
            stack.enter_context(mock.patch.object(tool, name, value))
        yield


class FakeHost:
    """Records every command (with its runuser user); nothing touches the real host."""

    def __init__(self, responses=None, returncode=0, stderr=''):
        self.calls, self.users = [], []
        self.responses, self.returncode, self.stderr = responses or {}, returncode, stderr

    def __call__(self, *args, user=None, check=True, **kwargs):
        command = [str(a) for a in args]
        self.calls.append(command)
        self.users.append(user)
        for prefix, out in self.responses.items():
            if command[:len(prefix)] == list(prefix):
                return mock.Mock(stdout=out, returncode=self.returncode, stderr=self.stderr)
        return mock.Mock(stdout='', returncode=0, stderr='')

    def ran(self, name):
        return [c for c in self.calls if c[0] == name]


def shared_line(shared):
    dev = os.stat(shared).st_dev
    return '30 22 %d:%d / %s rw,relatime shared:5 - xfs /dev/vdb rw,attr2,inode64,prjquota\n' % (os.major(dev), os.minor(dev), shared)


FSTAB = 'UUID=1234 / ext4 defaults 0 1\n/dev/vdb  {shared}  xfs  defaults,prjquota  0 2\n'


@contextlib.contextmanager
def sandbox(shape=None):
    """Temporary roots for every path; the shape's paths re-bound inside them."""
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        os.chmod(root, 0o755)
        shared = root / 'shared'
        paths = dict(STATE=root / 'state', FWD_HOME=root / 'fwd', SSHD_FRAGMENT=root / 'sshd' / '40.conf', RUN_SSHD=root / 'run-sshd',
                     ETC=root / 'etc', CP_BIN=root / 'opt' / 'bin', CP_UNIT=root / 'unit.service', CA_DIR=root / 'ca',
                     INPUT=root / 'input', INPUT_BIN=root / 'input-bin', SERVICES_ETC=root / 'services-etc',
                     SERVICES_OPT=root / 'services-opt', SHARED=shared, LINUX_IMAGES=shared / 'linux-images',
                     KERNEL=shared / 'kernel', LAB_IMAGE_DIR=shared / 'lab-m5-workspace-fs',
                     LAB_IMAGE=shared / 'lab-m5-workspace-fs' / 'workspace.xfs', LAB_LINUX_IMAGES=shared / 'm5-desktop-runtime' / 'linux-images',
                     MOUNTINFO=root / 'mountinfo', SYS_BLOCK=root / 'sys-block', FIRECRACKER_DIR=root / 'firecracker',
                     FSTAB=root / 'fstab', RECOVERY_STATE=root / 'recovery-registry', ROOT_UID=os.getuid(), TRUST_ROOT=root)
        shared.mkdir(mode=0o755)
        (root / 'sshd').mkdir()
        (root / 'run-sshd').mkdir()
        (root / 'mountinfo').write_text('22 1 8:1 / / rw - ext4 /dev/vda1 rw\n' + shared_line(shared))
        (root / 'fstab').write_text(FSTAB.format(shared=shared))
        paths['PRIV'] = paths['ETC'] / 'private'
        paths['CP_CONFIG'] = paths['ETC'] / 'control-plane.json'
        paths['CP_PATHS'] = (paths['ETC'], paths['CP_BIN'].parent, paths['CP_UNIT'], paths['CA_DIR'])
        paths['ROUTE_PATHS'] = (paths['FWD_HOME'], paths['SSHD_FRAGMENT'])
        with contextlib.ExitStack() as stack:
            for name, value in paths.items():
                stack.enter_context(mock.patch.object(tool, name, value))
            for name in ('DATA', 'RUNTIME', 'WORKSPACE', 'NODE_PATHS', 'LAB_PATHS', 'INSTALL_SHAPE'):
                stack.enter_context(mock.patch.object(tool, name, getattr(tool, name)))
            stack.enter_context(mock.patch.object(tool, 'check_host'))
            stack.enter_context(mock.patch('os.fchown'))
            stack.enter_context(mock.patch('os.chown'))
            tool.apply_shape(shape or tool.M5_SHAPE)
            yield root


def quiet():
    return contextlib.redirect_stdout(io.StringIO())


def main(argv, host=None):
    err = io.StringIO()
    with mock.patch.object(tool, 'run', host or FakeHost()), contextlib.redirect_stderr(err), quiet():
        rc = tool.main(argv)
    return rc, err.getvalue()


# ---- pins -------------------------------------------------------------------------

class PinTests(unittest.TestCase):
    def test_release_n_pins_await_the_c_pin_pr(self):
        missing = tool.missing_pins()
        for name in ('RELEASE_VERSION', 'RELEASE_DIR_NAME', 'RELEASE_ARCHIVE_SHA', 'RELEASE_MANIFEST_SHA', 'RELEASE_COMPANION_SHA',
                     'RELEASE_KEY_ID', 'GUEST_AGENT_SHA', 'MIGRATION_COUNT', 'MIGRATION_LIST_SHA256', 'CANDIDATE_NAME',
                     'RELEASE_PINS[bin/control-plane]', 'RELEASE_PINS[bin/control-plane-recovery]', 'RELEASE_PINS[bin/vmctl]',
                     'RELEASE_PINS[bin/node-agent]', 'CANDIDATE_PINS[root.ext4]', 'CANDIDATE_PINS[SHA256SUMS]'):
            self.assertIn(name, missing)
        self.assertNotIn('RELEASE_PINS[share/systemd/agents-cloud-control-plane.service]', missing)

    def test_filled_pins_pass_and_each_malformed_value_is_named(self):
        with filled():
            self.assertEqual(tool.missing_pins(), [])
        cases = {'RELEASE_VERSION': 'v0.0.0-lab+m3.0123abcd', 'RELEASE_DIR_NAME': 'release-m3-ffffffff-20261127',
                 'RELEASE_ARCHIVE_SHA': 'A' * 64, 'MIGRATION_COUNT': 79, 'MIGRATION_LIST_SHA256': 'x',
                 'CANDIDATE_NAME': 'candidate-x'}
        for name, value in cases.items():
            with filled(**{name: value}):
                self.assertIn(name, tool.missing_pins(), name)
        with filled(MIGRATION_COUNT='80'):
            self.assertIn('MIGRATION_COUNT', tool.missing_pins())

    def test_g3_releases_and_every_earlier_candidate_are_refused(self):
        self.assertIn(g3.RELEASE_VERSION, tool.FORBIDDEN_RELEASE_VERSIONS)
        with filled(RELEASE_VERSION=g3.RELEASE_VERSION, RELEASE_DIR_NAME=g3.RELEASE_DIR_NAME):
            self.assertIn('RELEASE_VERSION', tool.missing_pins())
        for name in (g3.CANDIDATE_NAME,) + g3.FORBIDDEN_CANDIDATES:
            self.assertIn(name, tool.FORBIDDEN_CANDIDATES)
            with filled(CANDIDATE_NAME=name):
                self.assertIn('CANDIDATE_NAME', tool.missing_pins(), name)

    def test_release_pins_add_control_plane_recovery_and_keep_the_unit_pins(self):
        self.assertEqual(set(tool.RELEASE_PINS), set(g3.RELEASE_PINS) | {'bin/control-plane-recovery'})
        for name, pin in release_n_build.UNIT_PINS.items():
            self.assertEqual(tool.RELEASE_PINS[name], pin)
            self.assertEqual(g3.RELEASE_PINS[name], pin)
        without = {k: v for k, v in FILLED['RELEASE_PINS'].items() if k != 'bin/control-plane-recovery'}
        with filled(RELEASE_PINS=without):
            self.assertIn('RELEASE_PINS', tool.missing_pins())
        self.assertIn('bin/control-plane-recovery', release_n_build.BINARIES)

    def test_every_mutating_or_reviewing_command_refuses_unfilled_pins_before_any_host_change(self):
        argvs = (['data-fs'], ['route-account', '--public-key-file', '/nonexistent'], ['cp-prepare'], ['upgrade-check'], ['cp-start'],
                 ['node-prepare', '--reserved-node-id', 'a' * 32, '--ticket-file', '/nonexistent'], ['plan-review'],
                 ['gate', '--before', 'plan'], ['gate', '--before', 'apply'],
                 ['apply-verify', '--attempt', 'apply', '--result-file', '/nonexistent'])
        for flags in ([], ['--enable-service', '--data-shape', 'data-xfs', '--reboot-recovery']):
            for argv in argvs:
                with sandbox():
                    host = FakeHost()
                    with filled(**UNFILLED):
                        rc, err = main(flags + argv, host)
                    self.assertEqual(rc, 2, argv)
                    self.assertIn('pins not filled', json.loads(err)['refused'])
                    self.assertEqual(host.calls, [])
                    self.assertFalse(tool.STATE.exists())

    def test_g3_and_m3_tools_are_unchanged(self):
        self.assertEqual(sha((LAB / 'm5_lab02_install.py').read_bytes()), G3_TOOL_SHA)
        runbook = (ROOT / 'docs/runbooks/m5-lab02-installed-transition.md').read_text()
        self.assertIn('| `scripts/lab/m5_lab02_install.py` (G3) | `%s` |' % G3_TOOL_SHA, runbook)
        for name in os.listdir(LAB / 'm5_lab02_install'):
            row = re.search(r'\| `scripts/lab/m5_lab02_install/%s` \(G3\) \| `([0-9a-f]{64})` \|' % re.escape(name), runbook)
            self.assertEqual(sha((LAB / 'm5_lab02_install' / name).read_bytes()), row.group(1), name)


# ---- install shape ---------------------------------------------------------------

class ShapeTests(unittest.TestCase):
    def test_defaults_are_g3s_m5_behaviour_and_paths(self):
        self.assertEqual(tool.M5_SHAPE, {'version': 1, 'enable_service': False, 'data_shape': 'lab-image', 'reboot_recovery': False})
        self.assertEqual(tool.shape_from(), tool.M5_SHAPE)
        tool.apply_shape(tool.M5_SHAPE)
        for name in ('DATA', 'RUNTIME', 'WORKSPACE', 'LAB_PATHS'):
            self.assertEqual(getattr(tool, name), getattr(g3, name), name)
        self.assertEqual(tool.NODE_PATHS, g3.NODE_PATHS)
        with filled():
            self.assertIs(tool.installer_config('3' * 64)['enable_service'], g3.ENABLE_SERVICE)
            self.assertNotIn('reboot_recovery', tool.services_config('3' * 64))
        self.assertEqual(tool.shape_from(False, 'lab-image', False), tool.INSTALL_SHAPE)

    def test_enable_service_requires_the_persistent_data_xfs(self):
        with self.assertRaisesRegex(tool.Refused, 'requires --data-shape data-xfs'):
            tool.shape_from(True, 'lab-image', False)
        with self.assertRaises(tool.Refused):
            tool.shape_from(False, 'loop', False)
        with sandbox():
            rc, err = main(['--enable-service', 'preflight'])
            self.assertEqual(rc, 2)
            self.assertIn('requires --data-shape data-xfs', err)

    def test_data_xfs_paths_are_the_m3_shape_with_a_fixed_workspace(self):
        with sandbox(XFS) as root:
            self.assertEqual(tool.DATA, tool.SHARED)
            self.assertEqual(tool.RUNTIME, tool.SHARED / 'release-n-runtime')
            self.assertEqual(tool.WORKSPACE, tool.RUNTIME / 'workspace')
            self.assertIn(tool.RECOVERY_STATE, tool.NODE_PATHS)
            self.assertIn(tool.SHARED / 'service-agent', tool.NODE_PATHS)
            self.assertEqual(tool.reboot_recovery_config(), {'state_directory': str(root / 'recovery-registry'),
                                                             'allowed_parents': [str(tool.RUNTIME)]})
        tool.apply_shape(tool.M5_SHAPE)

    def test_first_mutating_step_records_the_shape_and_later_steps_must_match(self):
        with sandbox(XFS):
            with mock.patch.object(tool, '_journal', {'command': 'route-account'}):
                tool.bind_shape(True)
            path = tool.STATE / 'shape.json'
            self.assertEqual(json.loads(path.read_text()), XFS)
            self.assertEqual(oct(path.stat().st_mode & 0o777), '0o400')
            tool.bind_shape(False)
            tool.bind_shape(True)
            for other in (tool.shape_from(False, 'data-xfs', True), tool.shape_from(True, 'data-xfs', False), tool.M5_SHAPE):
                tool.apply_shape(other)
                with self.assertRaisesRegex(tool.Refused, 'install shape differs'):
                    tool.bind_shape(False)
        with sandbox():
            with self.assertRaisesRegex(tool.Refused, 'no install shape recorded'):
                tool.bind_shape(False)

    def test_a_later_step_with_other_flags_refuses_through_main(self):
        with sandbox(XFS):
            tool.STATE.mkdir(mode=0o700)
            (tool.STATE / 'shape.json').write_text(json.dumps(XFS))
            (tool.STATE / 'shape.json').chmod(0o400)
            host = FakeHost()
            with filled():
                rc, err = main(['cp-prepare'], host)
            self.assertEqual(rc, 2)
            self.assertIn('install shape differs', err)
            self.assertEqual(host.calls, [])

    def test_fstab_persistence(self):
        with sandbox(XFS) as root:
            shared = str(tool.SHARED)
            self.assertEqual(tool.fstab_persistent()['fstype'], 'xfs')
            self.assertEqual(tool.fstab_persistent('UUID=ab %s xfs defaults 0 2\n' % shared)['source'], 'UUID=ab')
            for bad in ('', '/dev/vdb %s ext4 defaults 0 2\n' % shared, '/dev/vdb %s xfs noauto 0 2\n' % shared,
                        '/dev/vdb %s xfs ro 0 2\n' % shared, '#/dev/vdb %s xfs defaults 0 2\n' % shared,
                        '/dev/vdc %s xfs defaults 0 2\n' % shared, '/dev/vdb %s xfs defaults 0 2\n' % shared * 2,
                        '/dev/vdb %s/x xfs defaults 0 2\n' % shared):
                with self.assertRaises(tool.Refused, msg=bad):
                    tool.fstab_persistent(bad)

    def test_data_xfs_verification(self):
        with sandbox(XFS):
            host = FakeHost({('xfs_info',): 'meta-data=/dev/vdb\n  =  reflink=1 bigtime=1\n'})
            with mock.patch.object(tool, 'run', host):
                fs = tool.verify_data_fs()
            self.assertEqual((fs['data_shape'], fs['mount_id'], fs['persistent']), ('data-xfs', '30', True))
            self.assertEqual(host.ran('xfs_info'), [['xfs_info', str(tool.SHARED)]])
            with mock.patch.object(tool, 'run', FakeHost({('xfs_info',): 'reflink=0'})):
                with self.assertRaisesRegex(tool.Refused, 'reflink'):
                    tool.verify_data_fs()
            tool.FSTAB.write_text('')
            with mock.patch.object(tool, 'run', host):
                with self.assertRaisesRegex(tool.Refused, 'not persistent'):
                    tool.verify_data_fs()

    def test_data_fs_is_refused_with_data_xfs(self):
        with sandbox(XFS):
            host = FakeHost()
            with filled():
                rc, err = main(['--data-shape', 'data-xfs', 'data-fs'], host)
            self.assertEqual(rc, 2)
            self.assertIn('lab-image shape', err)
            self.assertEqual(host.calls, [])
            self.assertFalse(tool.STATE.exists())


# ---- control plane: recovery binary and upgrade-check -----------------------------

class CpPrepareTests(unittest.TestCase):
    def test_cp_prepare_installs_control_plane_recovery_pinned(self):
        with sandbox() as root, mock.patch.object(tool, '_journal', {'command': 'cp-prepare'}):
            release = root / 'release'
            pins = dict(FILLED['RELEASE_PINS'])
            for name in ('bin/control-plane', 'bin/vmctl', 'bin/control-plane-recovery', 'bin/node-agent'):
                (release / name).parent.mkdir(parents=True, exist_ok=True)
                (release / name).write_bytes(name.encode())
                pins[name] = sha(name.encode())
            unit = release / 'share/systemd/agents-cloud-control-plane.service'
            unit.parent.mkdir(parents=True)
            unit.write_bytes(b'unit')
            pins['share/systemd/agents-cloud-control-plane.service'] = sha(b'unit')
            cp = mock.Mock(pw_uid=os.getuid(), pw_gid=os.getgid(), pw_dir='/nonexistent', pw_shell='/usr/sbin/nologin')

            def node_ca(*a, **k):
                (tool.PRIV / 'node-ca').mkdir()
                (tool.PRIV / 'node-ca' / 'ca.pem').write_text('node-ca')
                return mock.Mock(stdout='')

            def tls():
                tool.CA_DIR.mkdir()
                for n in ('ca.pem', 'server.pem', 'server-key.pem'):
                    (tool.CA_DIR / n).write_text(n)

            host = FakeHost({('psql', '-XAtc'): 'postgres\n', (str(tool.CP_BIN / 'vmctl'), 'execution-key-init'):
                             json.dumps({'public_key': 'A' * 43, 'key_id': 'f' * 64}), ('ss',): ''})
            real = host.__call__

            def run(*args, **kwargs):
                if args[:2] == (tool.CP_BIN / 'vmctl', 'node-ca-init'):
                    real(*args, **kwargs)
                    return node_ca()
                return real(*args, **kwargs)
            with filled(RELEASE_PINS=pins), mock.patch.object(tool, 'run', run), mock.patch.object(tool, 'release_dir', return_value=release), \
                    mock.patch.object(tool, 'check_release'), mock.patch.object(tool, 'account', side_effect=[None, cp]), \
                    mock.patch.object(tool, 'server_tls', tls), mock.patch('grp.getgrall', return_value=[]), quiet():
                out = tool.cp_prepare(mock.Mock())
            installed = tool.CP_BIN / 'control-plane-recovery'
            self.assertEqual(sha(installed.read_bytes()), pins['bin/control-plane-recovery'])
            self.assertEqual(oct(installed.stat().st_mode & 0o777), '0o755')
            self.assertEqual(out['binaries'][str(installed)], pins['bin/control-plane-recovery'])
            journal = [json.loads(l) for l in (tool.STATE / 'journal.jsonl').read_text().splitlines()]
            self.assertIn(str(installed), [j['target'] for j in journal])
            self.assertTrue(out['database']['role'].startswith('ac_rn_') and out['database']['name'].startswith('ac_rn_'))


def report(applied=0, slow=None, **change):
    pending = [dict(m) for m in MIGRATIONS[applied:]]
    value = {'schema': 'public', 'applied_version': applied, 'embedded_version': 80, 'pending_migrations': pending,
             'slow_migrations': [] if slow is None else slow, 'prebuild_recommended': False}
    value.update(change)
    return value


SCAN = dict(version=80, name='operation_scan_indexes', prebuild_recommended=False,
            doc='docs/operator/upgrade.md#control-plane (migration 0080)',
            advice='tables are below the threshold; migration 0080 is expected to fit its transaction ceiling',
            tables=[dict(name=name, estimated_rows=0, row_threshold=n, over_threshold=False)
                    for name, n in [('operations', 2_000_000), ('operation_transitions', 10_000_000)]],
            indexes=[dict(name=name, state='absent') for name in
                     ('operations_action_status', 'operations_created', 'operation_transitions_created')])
AGE = dict(version=101, name='outbox_runtime_age', prebuild_recommended=False,
           doc='docs/operator/upgrade.md#runtime-event-age-index-0101 (migration 0101)',
           advice='tables are below the threshold; migration 0101 is expected to fit its transaction ceiling',
           tables=[dict(name='outbox_events', estimated_rows=0, row_threshold=1_000_000, over_threshold=False)],
           indexes=[dict(name='outbox_runtime_age', state='absent')])

FRESH_SLOW = [SCAN]


class UpgradeCheckTests(unittest.TestCase):
    def test_reports_before_and_after_the_first_start(self):
        with filled():
            self.assertEqual(tool.check_upgrade_report(report(slow=FRESH_SLOW), 'before-start'), [])
            self.assertEqual(tool.check_upgrade_report(report(applied=80), 'after-start'), [])

    def test_registry_matches_mac_check_before_and_after_0101(self):
        mac = release_n_build.migrations
        source = mac.identities(mac.source_list(ROOT), 'source')
        for n, expected in ((80, [SCAN]), (100, [SCAN]), (101, [SCAN, AGE])):
            entries = source[:n]
            with self.subTest(count=n), filled(MIGRATION_COUNT=n, MIGRATION_LIST_SHA256=mac.list_sha256(entries)):
                before = report(embedded_version=n, pending_migrations=entries, slow=expected)
                after = report(embedded_version=n, applied=n)
                for phase, value in (('before-start', before), ('after-start', after)):
                    self.assertEqual(mac.check_report(entries, value, phase)['check'], 'pass')
                    self.assertEqual(tool.check_upgrade_report(value, phase), [])
                bad = [[], [SCAN, AGE] if n < 101 else [SCAN], [AGE, SCAN], [SCAN, SCAN]]
                for i, item in enumerate(expected):
                    for change in (dict(version=float(item['version'])), dict(prebuild_recommended=True),
                                   dict(doc='other'), dict(advice='other'), dict(statements=[]),
                                   dict(tables=[]), dict(indexes=[]),
                                   dict(indexes=[dict(item['indexes'][0], state='valid'), *item['indexes'][1:]]),
                                   *(dict(tables=[dict(item['tables'][0], **fields), *item['tables'][1:]])
                                     for fields in (dict(row_threshold=1), dict(estimated_rows=False),
                                                    dict(over_threshold=True), dict(estimated_rows=1)))):
                        bad.append([*expected[:i], dict(item, **change), *expected[i+1:]])
                for items in bad:
                    with self.subTest(items=items):
                        value = dict(before, slow_migrations=items)
                        with self.assertRaises(mac.Refused):
                            mac.check_report(entries, value, 'before-start')
                        self.assertIn('slow_migrations fresh', tool.check_upgrade_report(value, 'before-start'))

    def test_malformed_report_refuses_even_if_list_digest_matches(self):
        with filled():
            for change in (dict(applied_version=False), dict(embedded_version=80.0), dict(schema=''),
                           dict(error='refused'), dict(refused=False)):
                self.assertTrue(tool.check_upgrade_report(report(slow=FRESH_SLOW, **change), 'before-start'))
            for change in (dict(version=[]), dict(version=1.0), dict(extra=True)):
                value = report(slow=FRESH_SLOW)
                value['pending_migrations'][0].update(change)
                self.assertTrue(tool.check_upgrade_report(value, 'before-start'))
            self.assertTrue(tool.check_upgrade_report(report(applied=80), 'unknown'))
        renamed = [*MIGRATIONS[:-1], dict(MIGRATIONS[-1], name='other')]
        with filled(MIGRATION_LIST_SHA256=tool.migration_list_sha256(renamed)):
            self.assertTrue(tool.check_upgrade_report(report(slow=FRESH_SLOW, pending_migrations=renamed), 'before-start'))

    def test_each_stop_is_named(self):
        drift = report()
        drift['pending_migrations'][25]['sha256'] = '0' * 64
        dup = report()
        dup['pending_migrations'][1]['version'] = 1
        busy = [dict(FRESH_SLOW[0], tables=[{'name': 'operations', 'estimated_rows': 10}])]
        prebuilt = [dict(FRESH_SLOW[0], indexes=[{'name': 'operations_created', 'state': 'prebuilt'}])]
        cases = [(report(embedded_version=81), 'before-start', 'embedded_version'),
                 (report(prebuild_recommended=True), 'before-start', 'prebuild_recommended'),
                 (report(applied=1), 'before-start', 'applied_version'),
                 (drift, 'before-start', 'pending_migrations list_sha256'),
                 (dup, 'before-start', 'pending_migrations duplicate numbers'),
                 (report(slow=busy), 'before-start', 'slow_migrations fresh'),
                 (report(slow=prebuilt), 'before-start', 'slow_migrations fresh'),
                 (report(applied=79), 'after-start', 'applied_version'),
                 (report(applied=80, slow=FRESH_SLOW), 'after-start', 'pending or slow migrations remain'),
                 (report(pending_migrations=None), 'before-start', 'lists'),
                 ([], 'before-start', 'report')]
        with filled():
            for value, phase, name in cases:
                self.assertIn(name, tool.check_upgrade_report(value, phase), (phase, name))

    def setup(self, root, started=False, binary=b'recovery'):
        tool.STATE.mkdir(mode=0o700)
        (tool.STATE / 'cp-prepare.json').write_text('{}')
        (tool.STATE / 'shape.json').write_text(json.dumps(tool.M5_SHAPE))
        (tool.STATE / 'shape.json').chmod(0o400)
        if started:
            (tool.STATE / 'cp-start.json').write_text('{}')
        tool.CP_BIN.mkdir(parents=True)
        (tool.CP_BIN / 'control-plane-recovery').write_bytes(binary)
        return dict(FILLED['RELEASE_PINS'], **{'bin/control-plane-recovery': sha(b'recovery')})

    def run_check(self, pins, host):
        out = io.StringIO()
        with filled(RELEASE_PINS=pins), mock.patch.object(tool, 'run', host), mock.patch.object(tool, 'account', return_value=mock.Mock()), \
                contextlib.redirect_stdout(out):
            result = tool.upgrade_check(mock.Mock())
        return result, out.getvalue()

    def test_runs_the_release_tool_as_the_cp_account_read_only_in_both_phases(self):
        for started, value in ((False, report(slow=FRESH_SLOW)), (True, report(applied=80))):
            with sandbox() as root:
                pins = self.setup(root, started)
                host = FakeHost({(str(tool.CP_BIN / 'control-plane-recovery'),): json.dumps(value)})
                with mock.patch.object(tool, '_journal', {'command': None}):
                    result, printed = self.run_check(pins, host)
                self.assertEqual(host.calls, [[str(tool.CP_BIN / 'control-plane-recovery'), 'upgrade-check', '--config',
                                               str(tool.CP_CONFIG), '--timeout', '30s']])
                self.assertEqual(host.users, ['agents-cloud-cp'])
                self.assertEqual(result['phase'], 'after-start' if started else 'before-start')
                self.assertEqual(result['upgrade_check'], 'pass')
                self.assertEqual(json.loads(printed)['report'], value)
                self.assertFalse((tool.STATE / 'journal.jsonl').exists())
        self.assertIn('upgrade-check', tool.READ_ONLY)

    def test_refusal_wrong_binary_missing_prepare_and_differences_stop(self):
        with sandbox() as root:
            pins = self.setup(root, binary=b'other')
            with self.assertRaisesRegex(tool.Refused, 'control-plane-recovery differs'):
                self.run_check(pins, FakeHost())
        with sandbox() as root:
            pins = self.setup(root)
            (tool.STATE / 'cp-prepare.json').unlink()
            with self.assertRaisesRegex(tool.Refused, 'cp-prepare has not completed'):
                self.run_check(pins, FakeHost())
        with sandbox() as root:
            pins = self.setup(root)
            host = FakeHost({(str(tool.CP_BIN / 'control-plane-recovery'),): ''}, returncode=1,
                            stderr='control-plane-recovery: migrations: recorded migration name or checksum differs from this release\n')
            with self.assertRaisesRegex(tool.Refused, 'upgrade-check refused .*differs from this release'):
                self.run_check(pins, host)
        with sandbox() as root:
            pins = self.setup(root)
            host = FakeHost({(str(tool.CP_BIN / 'control-plane-recovery'),): json.dumps(report(prebuild_recommended=True))})
            with self.assertRaisesRegex(tool.Refused, 'prebuild_recommended'):
                self.run_check(pins, host)

    def test_upgrade_check_refuses_duplicate_json_members(self):
        with sandbox() as root:
            pins = self.setup(root)
            output = '{"applied_version":1,' + json.dumps(report(slow=FRESH_SLOW))[1:]
            host = FakeHost({(str(tool.CP_BIN / 'control-plane-recovery'),): output})
            with self.assertRaisesRegex(tool.Refused, 'duplicate JSON member'):
                self.run_check(pins, host)

    def test_payload_runs_upgrade_check_with_no_arguments(self):
        text = (PAYLOADS / 'install-tool.sh').read_text()
        self.assertIn('  preflight|data-fs|cp-prepare|upgrade-check) set -- ;;', text)


# ---- plan and apply checks per shape --------------------------------------------------

def good_plan(mount_id='212'):
    with filled():
        actions = ['Require pre-provisioned agents-cloud UID/GID61002 ...', tool.boot_action() + ' Service health is not enrollment or Ready proof.',
                   'Enable automatic qualification: ...', 'Opt in to owned per-boot IPv4 forwarding: ...',
                   'Install pinned root-private runtime trust ...']
        plan = {'config': {'resource_envelope': True, 'resume_retirement_policy': tool.retirement_policy(), 'resource_policy': tool.MEMORY_POLICY,
                           'runtime': tool.runtime_config(), 'managed_ipv4_forwarding': True,
                           'installer': {'data_dir': str(tool.DATA), 'enable_service': tool.INSTALL_SHAPE['enable_service'], 'artifacts': []}},
                'forwarding': {'unit': 'x'}, 'agent': {'kind': 'node-agent', 'path': str(tool.INPUT_BIN / 'node-agent'), 'sha256': '3' * 64},
                'automatic_qualification': True, 'runtime_trust': {'path': 'a'}, 'smoke_profile': {'path': 'c'},
                'snapshot': {'status': 'PreflightPassed', 'data_dir': str(tool.DATA), 'filesystem': 'xfs', 'mount_id': mount_id},
                'plan_sha256': 'e' * 64}
        if tool.INSTALL_SHAPE['reboot_recovery']:
            plan['config']['reboot_recovery'] = tool.reboot_recovery_config()
            plan['reboot_recovery'] = {'state': {'path': str(tool.RECOVERY_STATE)}, 'parents': [{'path': str(tool.RUNTIME)}]}
            actions.append(tool.RECOVERY_ACTION_PREFIX + ' using the pinned pre-provisioned root:61002 ...')
        plan['proposed_actions'] = actions + ['Enforce explicit node process MemoryMax ...', tool.ENVELOPE_ACTION, tool.retirement_action()]
        return json.loads(json.dumps(plan))


class PlanTests(unittest.TestCase):
    def test_good_plans_pass_for_both_shapes(self):
        for shape in (tool.M5_SHAPE, XFS, tool.shape_from(False, 'data-xfs', False)):
            with sandbox(shape), filled():
                self.assertEqual(tool.check_plan(good_plan(), '212'), [], shape)

    def test_shape_mismatches_are_named(self):
        with sandbox(XFS):
            plan = good_plan()
        with sandbox():
            with filled():
                wrong = tool.check_plan(plan, '212')
            for name in ('reboot_recovery', 'installer.data_dir', 'installer.enable_service', 'boot enablement action', 'unexpected actions'):
                self.assertIn(name, wrong)
        with sandbox(XFS):
            cases = {'reboot_recovery': lambda p: p['config'].pop('reboot_recovery'),
                     'reboot_recovery plan': lambda p: p['reboot_recovery']['parents'].append({'path': '/'}),
                     'reboot_recovery action': lambda p: p['proposed_actions'].pop(5),
                     'installer.enable_service': lambda p: p['config']['installer'].update(enable_service=False),
                     'boot enablement action': lambda p: p['proposed_actions'].pop(1)}
            for name, change in cases.items():
                plan = good_plan()
                change(plan)
                with filled():
                    self.assertIn(name, tool.check_plan(plan, '212'), name)


class ApplyVerifyTests(unittest.TestCase):
    PINS = dict(FILLED['RELEASE_PINS'], **{'bin/node-agent': sha(b'node-agent'), 'bin/vmctl': sha(b'vmctl')})

    def verify(self, root, shape, change=None):
        tool.STATE.mkdir(mode=0o700)
        (tool.STATE / 'shape.json').write_text(json.dumps(shape))
        (tool.STATE / 'shape.json').chmod(0o400)
        with filled(RELEASE_PINS=self.PINS):
            policy = tool.retirement_policy()
            plan = good_plan()
        boot = 'enabled' if shape['enable_service'] else 'disabled'
        result = {'status': 'SplitServicesRunning', 'plan_sha256': plan['plan_sha256'], 'journal_path': str(tool.DATA / 'service-install'),
                  'node': {'active_state': 'active', 'unit_file_state': boot}, 'helper': {'active_state': 'active', 'unit_file_state': boot},
                  'replayed': False, 'resume_retirement_policy': policy}
        complete = {'plan_sha256': plan['plan_sha256'], 'resume_retirement_policy': policy}
        helper = {'runtime_capacity': tool.CAPACITY, 'qualification_reserve': tool.QUALIFICATION_RESERVE,
                  'resource_policy': tool.MEMORY_POLICY, 'resume_retirement_policy': policy}
        if shape['reboot_recovery']:
            tool.RECOVERY_STATE.mkdir(mode=0o700)
            info = os.lstat(tool.RECOVERY_STATE)
            helper['reboot_recovery'] = dict(tool.reboot_recovery_config(), state_directory_identity={'device': info.st_dev, 'inode': info.st_ino})
        values = json.loads(json.dumps({'result': result, 'complete': complete, 'helper': helper}))
        if change:
            change(values)
        tool.INPUT.mkdir()
        (tool.INPUT / 'service-plan.json').write_text(json.dumps(plan))
        targets = {'result': root / 'result.json', 'complete': tool.DATA / 'service-install' / 'complete.json',
                   'helper': tool.SERVICES_ETC / 'helper.json'}
        for key, path in targets.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(values[key]))
            path.chmod(0o600)
        agent = Path(policy['historical_helper_path'])
        agent.parent.mkdir(parents=True)
        agent.write_bytes(b'node-agent')
        tool.CP_BIN.mkdir(parents=True)
        (tool.CP_BIN / 'vmctl').write_bytes(b'vmctl')
        with filled(RELEASE_PINS=self.PINS), mock.patch.object(tool, 'verify_data_fs', return_value={'mount_id': '212'}), quiet():
            return tool.apply_verify(mock.Mock(attempt='apply', result_file=str(targets['result'])))

    def test_both_shapes_pass(self):
        for shape in (tool.M5_SHAPE, XFS):
            with sandbox(shape) as root:
                out = self.verify(root, shape)
                self.assertEqual((out['apply_verify'], out['unit_file_state']), ('pass', 'enabled' if shape['enable_service'] else 'disabled'))

    def test_boot_enablement_and_recovery_identity_differences_refuse(self):
        cases = [(XFS, lambda v: v['result']['node'].update(unit_file_state='disabled'), 'result services enabled'),
                 (tool.M5_SHAPE, lambda v: v['result']['helper'].update(unit_file_state='enabled'), 'result services disabled'),
                 (XFS, lambda v: v['helper']['reboot_recovery']['state_directory_identity'].update(inode=1), 'helper.reboot_recovery'),
                 (XFS, lambda v: v['helper'].pop('reboot_recovery'), 'helper.reboot_recovery'),
                 (tool.M5_SHAPE, lambda v: v['helper'].update(reboot_recovery={}), 'helper.reboot_recovery')]
        for shape, change, name in cases:
            with sandbox(shape) as root:
                with self.assertRaisesRegex(tool.Refused, re.escape(name)):
                    self.verify(root, shape, change)


class GateTests(unittest.TestCase):
    """node-plan.sh and node-apply.sh run `gate` before vmctl writes or applies anything."""

    def state(self, shape, vmctl=b'vmctl', prepared=True):
        tool.STATE.mkdir(mode=0o700)
        (tool.STATE / 'shape.json').write_text(json.dumps(shape))
        (tool.STATE / 'shape.json').chmod(0o400)
        if prepared:
            (tool.STATE / 'node-prepare.json').write_text('{}')
        tool.CP_BIN.mkdir(parents=True)
        if vmctl is not None:
            (tool.CP_BIN / 'vmctl').write_bytes(vmctl)

    def gate(self, before='plan', shape=None):
        with filled(RELEASE_PINS=dict(FILLED['RELEASE_PINS'], **{'bin/vmctl': sha(b'vmctl')})), quiet():
            return tool.gate(mock.Mock(before=before))

    def test_gate_passes_with_pins_shape_prepare_and_release_n_vmctl(self):
        for shape in (tool.M5_SHAPE, XFS):
            with sandbox(shape):
                self.state(shape)
                self.assertEqual(self.gate()['gate'], 'pass')
                with mock.patch.object(tool, 'plan_review') as review:
                    self.assertEqual(self.gate('apply')['before'], 'apply')
                    review.assert_called_once()

    def test_gate_refusals(self):
        cases = [(dict(prepared=False), 'node-prepare has not completed'),
                 (dict(vmctl=b'm5 vmctl'), 'installed vmctl differs'),
                 (dict(vmctl=None), 'installed vmctl differs')]
        for kwargs, message in cases:
            with sandbox():
                self.state(tool.M5_SHAPE, **kwargs)
                with self.assertRaisesRegex(tool.Refused, message, msg=kwargs):
                    self.gate()
        with sandbox():
            with self.assertRaisesRegex(tool.Refused, 'no install shape recorded'):
                self.gate()
        with sandbox(XFS):
            self.state(tool.M5_SHAPE)
            with self.assertRaisesRegex(tool.Refused, 'install shape differs'):
                self.gate()
        with sandbox():
            self.state(tool.M5_SHAPE)
            with filled(**UNFILLED), self.assertRaisesRegex(tool.Refused, 'pins not filled'):
                tool.gate(mock.Mock(before='plan'))

    def test_payloads_gate_before_their_first_vmctl_call(self):
        self.assertIn('gate', tool.READ_ONLY)
        for name, before, first in (('node-plan.sh', 'plan', '"$V" node install --preflight'),
                                    ('node-apply.sh', 'apply', '"$V" node service-apply')):
            text = (PAYLOADS / name).read_text()
            call = 'python3 -I "$T" "${SHAPE[@]}" gate --before %s || refuse ' % before
            self.assertEqual(text.count(call), 1, name)
            self.assertLess(text.index('sha256sum -c --strict - || refuse \'install tool hash'), text.index(call), name)
            self.assertLess(text.index(call), text.index(first), name)


class NodePrepareTests(unittest.TestCase):
    def test_data_xfs_with_recovery_and_boot_enablement(self):
        with sandbox(XFS) as root, mock.patch.object(tool, '_journal', {'command': 'node-prepare'}):
            tool.STATE.mkdir(mode=0o700)
            (tool.STATE / 'cp-start.json').write_text('{}')
            (tool.STATE / 'shape.json').write_text(json.dumps(XFS))
            (tool.STATE / 'shape.json').chmod(0o400)
            release = root / 'release'
            (release / 'bin').mkdir(parents=True)
            (release / 'bin/node-agent').write_bytes(b'node-agent')
            tool.FIRECRACKER_DIR.mkdir()
            fc = {}
            for name in tool.FIRECRACKER_PINS:
                (tool.FIRECRACKER_DIR / name).write_bytes(name.encode())
                fc[name] = sha(name.encode())
            tool.KERNEL.write_bytes(b'kernel')
            tool.ETC.mkdir()
            (tool.ETC / 'server-ca.pem').write_text('ca')
            (tool.ETC / 'node-ca.pem').write_text('node-ca')
            ticket = root / 'ticket'
            ticket.write_bytes(b'secret-ticket')
            ticket.chmod(0o600)
            user = mock.Mock(pw_uid=tool.NODE_UID, pw_gid=tool.NODE_UID, pw_dir='/nonexistent', pw_shell='/usr/sbin/nologin')
            host = FakeHost({('systemctl', 'show'): 'not-found\n'})
            images = tool.LINUX_IMAGES / FILLED['CANDIDATE_NAME']
            with filled(RELEASE_PINS=dict(FILLED['RELEASE_PINS'], **{'bin/node-agent': sha(b'node-agent')})), \
                    mock.patch.object(tool, 'run', host), mock.patch.object(tool, 'account', side_effect=[None, user]), \
                    mock.patch.object(tool, 'uid_used', return_value=False), mock.patch.object(tool, 'gid_used', return_value=False), \
                    mock.patch.object(tool, 'verify_data_fs', return_value={'data_shape': 'data-xfs', 'mount_id': '30'}), \
                    mock.patch.object(tool, 'data_free_ok', return_value=True), \
                    mock.patch.object(tool, 'candidate_pins', return_value=('6' * 64, '7' * 64, '8' * 64)), \
                    mock.patch.object(tool, 'lab_candidate_pins', side_effect=AssertionError('lab image not used')), \
                    mock.patch.object(tool, 'check_release'), mock.patch.object(tool, 'release_dir', return_value=release), \
                    mock.patch.object(tool, 'FIRECRACKER_PINS', fc), mock.patch.object(tool, 'KERNEL_SHA', sha(b'kernel')), \
                    mock.patch.object(tool, 'execution_public_key', return_value='pk'), mock.patch('grp.getgrall', return_value=[]), quiet():
                out = tool.node_prepare(mock.Mock(reserved_node_id='a' * 32, ticket_file=str(ticket)))
            services = json.loads((tool.INPUT / 'services.json').read_text())
            self.assertIs(services['installer']['enable_service'], True)
            self.assertEqual(services['installer']['data_dir'], str(tool.SHARED))
            self.assertEqual(services['reboot_recovery'], tool.reboot_recovery_config())
            self.assertEqual(oct(tool.RECOVERY_STATE.stat().st_mode & 0o777), '0o700')
            self.assertEqual(os.listdir(tool.RECOVERY_STATE), [])
            self.assertEqual(oct(tool.RUNTIME.stat().st_mode & 0o777), '0o700')
            self.assertTrue(tool.WORKSPACE.is_dir())
            profile = json.loads((tool.INPUT / 'smoke-profile.json').read_text())
            self.assertEqual(profile['rootfs']['path'], str(images / 'root.ext4'))
            self.assertEqual(profile['workspace'], str(tool.WORKSPACE))
            self.assertEqual(out['install_shape'], XFS)
            self.assertIsNone(out['data_fs_receipt_sha256'])
            journal = [json.loads(l) for l in (tool.STATE / 'journal.jsonl').read_text().splitlines()]
            targets = [j['target'] for j in journal]
            self.assertLess(targets.index(str(tool.RECOVERY_STATE)), targets.index(str(tool.WORKSPACE)))


# ---- preflight and payloads ---------------------------------------------------------

class PreflightTests(unittest.TestCase):
    def test_preflight_reports_the_shape_and_persistence_without_changes(self):
        with sandbox(XFS):
            host = FakeHost({('ss',): '', ('systemctl',): 'active\n'})
            out = io.StringIO()
            with mock.patch.object(tool, 'run', host), mock.patch.object(tool, 'boot_id', return_value='b'), \
                    mock.patch.object(tool, 'port_free', return_value=True), contextlib.redirect_stdout(out), \
                    mock.patch.object(tool, 'preflight_fit', return_value=None), \
                    mock.patch.object(tool, 'Path', side_effect=lambda p: Path(p) if p not in ('/run', '/proc/meminfo', '/proc/sys/net/ipv4/ip_forward') else FAKE_PROC[p]):
                tool.preflight(mock.Mock())
            value = json.loads(out.getvalue())
            self.assertEqual(value['install_shape'], XFS)
            self.assertEqual(value['data_xfs_persistence']['fstype'], 'xfs')
            self.assertFalse(value['shape_recorded'])
            self.assertFalse(tool.STATE.exists())


class _Fake:
    def __init__(self, text):
        self.text = text

    def read_text(self):
        return self.text

    def iterdir(self):
        return iter(())


FAKE_PROC = {'/run': _Fake(''), '/proc/meminfo': _Fake('MemAvailable: 1 kB\n'), '/proc/sys/net/ipv4/ip_forward': _Fake('0\n')}

H8 = 'abcdef01'
VALID = {
    'install-stage.sh': {'TOOL8': H8, 'DAY': '20261127', 'WHAT': 'dir'},
    'install-seal.sh': {'TOOL8': H8, 'DAY': '20261127', 'TOOL_SHA': H8 + 'c' * 56},
    'install-tool.sh': {'TOOL8': H8, 'DAY': '20261127', 'TOOL_SHA': H8 + 'c' * 56, 'STEP': 'upgrade-check'},
    'node-plan.sh': {'VMCTL_SHA': 'a' * 64, 'TOOL8': H8, 'DAY': '20261127', 'TOOL_SHA': H8 + 'c' * 56},
    'node-apply.sh': {'VMCTL_SHA': 'a' * 64, 'PLAN_SHA': 'b' * 64, 'ATTEMPT': 'apply', 'TOOL8': H8, 'DAY': '20261127', 'TOOL_SHA': H8 + 'c' * 56},
}
SHAPED = ('install-tool.sh', 'node-plan.sh', 'node-apply.sh')


def compose(name, values):
    header = ''.join('%s=%s\n' % item for item in values.items())
    return subprocess.run(['/bin/bash', '-c', header + (PAYLOADS / name).read_text()], capture_output=True, text=True, timeout=30,
                          env={'PATH': '/usr/bin:/bin'})


@unittest.skipIf(os.geteuid() == 0, 'payload refusal tests expect a non-root runner')
class PayloadTests(unittest.TestCase):
    def test_payload_set_syntax_and_the_release_n_directory(self):
        self.assertEqual(sorted(p.name for p in PAYLOADS.iterdir()), sorted(VALID))
        for name in VALID:
            text = (PAYLOADS / name).read_text()
            self.assertEqual(subprocess.run(['/bin/bash', '-n', str(PAYLOADS / name)]).returncode, 0, name)
            self.assertIn('S=/opt/agents-cloud-lab/release-n-install-$TOOL8-$DAY', text, name)
            self.assertNotIn('m5-install', text)
            self.assertNotIn('m5_lab02_install.py', text)
            self.assertIn('cb9d447f-5fc1-4e42-9358-4db0d7925d83', text)
        steps = re.search(r'case "\$\{STEP-\}" in ([a-z|-]+)\)', (PAYLOADS / 'install-tool.sh').read_text()).group(1).split('|')
        self.assertEqual(steps, ['preflight', 'data-fs', 'route-account', 'cp-prepare', 'upgrade-check', 'cp-start', 'node-prepare'])

    def test_valid_values_reach_the_root_check_and_bad_values_refuse(self):
        for name, values in VALID.items():
            result = compose(name, values)
            self.assertEqual((result.returncode, result.stdout.strip()), (2, 'refused: run as root'), name)
            for key in values:
                self.assertEqual(compose(name, {k: v for k, v in values.items() if k != key}).returncode, 2, (name, key))

    def test_shape_values_are_checked_and_passed_before_the_subcommand(self):
        for name in SHAPED:
            text = (PAYLOADS / name).read_text()
            self.assertLess(text.index("case \"${DATA_SHAPE-lab-image}\""), text.index("refuse 'run as root'"), name)
            self.assertEqual(text.count('python3 -I "$T" "${SHAPE[@]}" '), 1 if name == 'install-tool.sh' else 2, name)
            for key, values in (('ENABLE_SERVICE', ('1', '0')), ('DATA_SHAPE', ('data-xfs', 'lab-image')), ('REBOOT_RECOVERY', ('1', '0'))):
                for value in values:
                    result = compose(name, dict(VALID[name], **{key: value}))
                    self.assertEqual(result.stdout.strip(), 'refused: run as root', (name, key, value))
                for bad in ('2', 'yes', 'loop', ''):
                    result = compose(name, dict(VALID[name], **{key: bad}))
                    self.assertEqual(result.returncode, 2)
                    self.assertIn('%s must be' % key, result.stdout, (name, key, bad))

    def test_shape_block_builds_the_tool_flags(self):
        text = (PAYLOADS / 'install-tool.sh').read_text()
        block = text[text.index('case "${ENABLE_SERVICE-0}"'):text.index("[ \"$(id -u)\" = 0 ]")]
        script = 'refuse() { echo "refused: $*"; exit 2; }\n' + block + 'printf "%s\\n" "${SHAPE[@]}"\n'
        for env, expected in (({}, ['--data-shape', 'lab-image']),
                              ({'ENABLE_SERVICE': '1', 'DATA_SHAPE': 'data-xfs', 'REBOOT_RECOVERY': '1'},
                               ['--data-shape', 'data-xfs', '--enable-service', '--reboot-recovery'])):
            header = ''.join('%s=%s\n' % i for i in env.items())
            out = subprocess.run(['/bin/bash', '-c', header + script], capture_output=True, text=True).stdout.split()
            self.assertEqual(out, expected)
        with sandbox():
            rc, err = main(['--data-shape', 'data-xfs', '--enable-service', '--reboot-recovery', 'plan-review'])
            self.assertEqual(rc, 2)
            self.assertIn('pins not filled', err)


if __name__ == '__main__':
    unittest.main()
