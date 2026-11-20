"""Tests for the M5 minimal Linux candidate payloads in scripts/lab/m5_lab02/
(minimal-stage.sh, minimal-admission.sh, minimal-build.sh, minimal-verify.sh).

Run from the repository root under the Mac interpreters (/bin/bash 3.2,
/usr/bin/python3 3.9):
  /usr/bin/python3 -B -m unittest discover -s scripts/lab -p test_m5_lab02_minimal.py

The payloads need root on lab02. These tests prove that each refuses every
missing or malformed prepended value before anything runs, that well-formed
values reach only the root/host identity check, that the fixed pins equal the
reviewed repository files and the G3 tool's constants, and then run each payload
past the host check on the fresh-cycle relocated root (test_m3_lab02_fresh.Relocated)
with fakes for debugfs, gpgv and the builder.
"""
import ast
import base64
import hashlib
import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

from test_m3_lab02_fresh import Relocated, sha

LAB = Path(__file__).resolve().parent
ROOT = LAB.parents[1]
M5 = LAB / 'm5_lab02'
BASH = '/bin/bash'
H8 = '0123abcd'
H64 = 'a' * 64
CAND = 'candidate-AbC123xy'
PAYLOADS = ('minimal-stage.sh', 'minimal-admission.sh', 'minimal-build.sh', 'minimal-verify.sh')
VALID = {
    'minimal-stage.sh': {'REL': H8, 'DAY': '20261120'},
    'minimal-admission.sh': {'REL': H8, 'DAY': '20261120', 'AGENT_SHA': H64},
    'minimal-build.sh': {'REL': H8, 'DAY': '20261120', 'AGENT_SHA': H64},
    'minimal-verify.sh': {'CANDIDATE': CAND, 'AGENT_SHA': H64},
}
BAD = ['', 'X', H8 + '0', H64[:63], 'A' * 64, '0123abcd x', '../0123ab', '2026112', '20261120;id', 'candidate-short',
       'candidate-AbC123x;', 'other']
BUILDER_INPUTS = {'BUILDER_SHA': 'build-linux-rootfs.sh', 'NORMALIZER_SHA': 'normalize-linux-ext4.py',
                  'PACKAGE_CACHE_SHA': 'verified_package_cache.py', 'SNAPSHOT_CACHE_SHA': 'verified_snapshot_cache.py',
                  'SNAPSHOT_PINS_SHA': 'linux_snapshot_pins.json'}


def text(name):
    return (M5 / name).read_text()


def pin(name, var):
    found = re.findall(r'^%s=([0-9a-f]{64})$' % var, text(name), re.M)
    assert len(found) == 1, (name, var, found)
    return found[0]


def send(name, values):
    header = ''.join("%s='%s'\n" % item for item in values.items())
    env = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': tempfile.gettempdir(), 'LC_ALL': 'C'}
    return subprocess.run([BASH, '-c', header + text(name)], capture_output=True, text=True, timeout=30, env=env)


def g3_constant(name):
    """A literal constant of the G3 tool, read without importing it (it needs Python 3.11)."""
    tree = ast.parse((LAB / 'm5_lab02_install.py').read_text())
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(getattr(t, 'id', None) == name for t in node.targets):
            return ast.literal_eval(node.value)
    raise KeyError(name)


def g3_manifest():
    source = (LAB / 'm5_lab02_install.py').read_text()
    block = re.search(r'^CANDIDATE_MANIFEST = (\{.*?\}\})\n', source, re.M | re.S).group(1)
    return eval(block, {'__builtins__': {}}, {})  # only literals and << shifts


class Validation(unittest.TestCase):
    def test_every_payload_parses_and_checks_values_before_the_host(self):
        for name in PAYLOADS:
            self.assertEqual(subprocess.run([BASH, '-n', str(M5 / name)]).returncode, 0, name)
            body = text(name)
            first_host = body.index('[ "$(id -u)" = 0 ]')
            for key in VALID[name]:
                self.assertLess(body.index('${%s-}' % key), first_host, (name, key))

    def test_missing_and_malformed_values_refuse_by_name(self):
        for name, values in VALID.items():
            result = send(name, {})
            self.assertEqual(result.returncode, 2, name)
            self.assertIn('refused: ', result.stdout)
            for key in values:
                for bad in BAD:
                    result = send(name, dict(values, **{key: bad}))
                    self.assertEqual(result.returncode, 2, (name, key, bad, result.stdout))
                    self.assertIn('refused: %s must be prepended' % key, result.stdout, (name, key, bad))

    @unittest.skipIf(os.geteuid() == 0, 'expects a non-root runner')
    def test_well_formed_values_reach_only_the_root_check(self):
        for name, values in VALID.items():
            result = send(name, values)
            self.assertEqual((result.returncode, result.stdout.strip()), (2, 'refused: run as root'), name)

    def test_old_minimal_candidates_are_refused_by_verify(self):
        for old in ('candidate-YtRcg9uJ', 'candidate-G8jvIrWf', 'candidate-qlJGLlkO', 'candidate-10iAnDk6', 'candidate-I8YA49M5'):
            result = send('minimal-verify.sh', dict(VALID['minimal-verify.sh'], CANDIDATE=old))
            self.assertEqual(result.returncode, 2, old)
            self.assertIn('16 November candidate', result.stdout)
            self.assertIn(old, g3_constant('FORBIDDEN_CANDIDATES'))


class Pins(unittest.TestCase):
    def test_builder_input_pins_equal_the_repository_files(self):
        for name in ('minimal-admission.sh', 'minimal-build.sh', 'minimal-verify.sh'):
            for var, path in BUILDER_INPUTS.items():
                self.assertEqual(pin(name, var), sha(LAB / path), (name, var))
        self.assertEqual(pin('minimal-verify.sh', 'BUSYBOX_SHA'), pin('minimal-admission.sh', 'BUSYBOX_SHA'))

    def test_verify_binds_the_builders_copies_of_its_inputs(self):
        builder = (LAB / 'build-linux-rootfs.sh').read_text()
        # The candidate keeps the builder as build-script.sh and its siblings and BusyBox under their names.
        self.assertIn('cp -- "$(readlink -f "$0")" "$run/build-script.sh"', builder)
        for name in ('normalize-linux-ext4.py', 'verified_package_cache.py'):
            self.assertIn('cp -- "$source_dir/%s" "$run/%s"' % (name, name), builder)
        self.assertIn('for source in verified_snapshot_cache.py linux_snapshot_pins.json; do', builder)
        self.assertIn('cp /usr/bin/busybox busybox', builder)
        self.assertIn("for p in ('packages.tsv','guest-agent','busybox','build-script.sh','normalize-linux-ext4.py',", builder)
        for marker in ('"$run/package-seed"', '> "$run/package-cache-provenance.json"', '> snapshot-cache-provenance.json',
                       '> "$run/package-seed-staging.json"'):
            self.assertIn(marker, builder)

    def test_host_pins_equal_the_builders_own(self):
        builder = (LAB / 'build-linux-rootfs.sh').read_text()
        for var, key in (('busybox_sha', 'BUSYBOX_SHA'), ('mke2fs_sha', 'MKE2FS_SHA'), ('mke2fs_conf_sha', 'MKE2FS_CONF_SHA')):
            self.assertIn('%s=%s\n' % (var, pin('minimal-admission.sh', key)), builder, key)

    def test_admission_checks_the_builders_tools_and_base(self):
        builder = (LAB / 'build-linux-rootfs.sh').read_text()
        tools = re.search(r'for tool in (systemd-run [^;]*); do command -v', builder).group(1)
        self.assertIn('for t in %s; do command -v' % tools, text('minimal-admission.sh'))
        self.assertIn('\nbase=/var/lib/agents-cloud/linux-images\n', builder)
        self.assertIn('\nB=/var/lib/agents-cloud/linux-images\n', text('minimal-admission.sh'))
        self.assertIn('-ge 12582912 ]] || fail', builder)
        self.assertIn('-ge 4194304 ]] || fail', builder)
        # The admission floors are the builder's own (free data and MemAvailable, in KiB).
        admission = text('minimal-admission.sh')
        self.assertIn("CHECK=data_free_12gib check test \"$(df -Pk /var/lib/agents-cloud | awk 'NR==2 {print $4}')\" -ge 12582912\n", admission)
        self.assertIn("CHECK=mem_available_4gib check test \"$(awk '/MemAvailable:/ {print $2}' /proc/meminfo)\" -ge 4194304\n", admission)
        self.assertIn("'agents-cloud-linux-image-*'", text('minimal-admission.sh'))
        self.assertIn('--unit="agents-cloud-linux-image-${run##*-}"', builder)

    def test_build_uses_network_rebind_and_no_cache(self):
        body = text('minimal-build.sh')
        self.assertIn('\n"$S/build-linux-rootfs.sh" "$S/guest-agent" --network-rebind\n', body)
        self.assertNotIn('--package-cache', body.split('set -u', 1)[1])
        self.assertNotIn('--snapshot-cache', body.split('set -u', 1)[1])

    def test_verify_expectations_equal_the_g3_tool_and_the_builder(self):
        body = text('minimal-verify.sh')
        manifest = json.loads(re.search(r"^MANIFEST='(.*)'$", body, re.M).group(1))
        self.assertEqual(manifest, g3_manifest())
        builder = (LAB / 'build-linux-rootfs.sh').read_text()
        profile = re.search(r"^PROFILE='(.*)'$", body, re.M).group(1)
        self.assertIn("printf '%%s\\n' '%s' > \"$root/etc/agents-cloud/network-rebind-profile.json\"" % profile, builder)
        self.assertEqual(json.loads(profile), manifest['network_rebind_profile'])
        exec_line = re.search(r"^EXEC='(.*)'$", body, re.M).group(1)
        base = 'ExecStart=/usr/local/bin/guest-agent --port=1024 --firecracker-shutdown'
        self.assertIn(base + '\n', builder)
        self.assertIn("s/--firecracker-shutdown$/--firecracker-shutdown --firecracker-network-rebind/", builder)
        self.assertEqual(exec_line, base + ' --firecracker-network-rebind')
        self.assertIn("'2147483648 1073741824'", body)
        self.assertEqual((manifest['root_bytes'], manifest['data_bytes']), (2147483648, 1073741824))

    def test_verify_guest_tools_cover_the_continuity_probe(self):
        tools = re.search(r"^TOOLS='(.*)'$", text('minimal-verify.sh'), re.M).group(1).split()
        probe = (LAB / 'm5_continuity.py').read_text()
        self.assertIn("'path': '/usr/sbin:/usr/bin:/sbin:/bin'", probe)
        self.assertIn("'/bin/bash', '-c'", probe)
        for command in ('systemd-run', 'systemctl', 'sha256sum', 'mkfifo', 'date', 'sleep', 'sync', 'mv', 'rm', 'mkdir', 'cat'):
            self.assertTrue(re.search(r'(^|[\s(|;$])%s\b' % re.escape(command), probe, re.M), command)
            self.assertIn('/usr/bin/' + command, tools)
        self.assertIn('/usr/bin/bash', tools)
        self.assertIn('/usr/bin/busybox', tools)
        self.assertIn('"/bin/busybox", "sh", "-c"', (ROOT / 'internal/hostruntime/persistent_linux.go').read_text())


# ---------- past the host check ----------

FAKE_DEBUGFS = r"""#!/usr/bin/python3
import os, sys
a = sys.argv[1:]
assert a[0] == '-R' and len(a) == 3, a
cmd, image = a[1].split(), a[2]
tree = os.environ['FAKE_GUEST']
assert os.path.basename(image) == 'root.ext4', image
verb, path = cmd[0], cmd[-1]
# The relocated-root harness rewrites /etc, /var, ... in the payload text, guest paths too.
reloc = os.environ['FAKE_RELOC']
if path.startswith(reloc + '/'):
    path = path[len(reloc):]
p = os.path.join(tree, path.lstrip('/'))
if verb == 'cat':
    if os.path.isfile(p):
        sys.stdout.buffer.write(open(p, 'rb').read())
    sys.exit(0)
if verb == 'stat':
    if os.path.lexists(p):
        print('Inode: 12   Type: regular    Mode:  0755   Flags: 0x80000')
    else:
        sys.stderr.write('%s: File not found by ext2_lookup\n' % path)
    sys.exit(0)
if verb == 'ls':
    for n in sorted(os.listdir(p)) if os.path.isdir(p) else []:
        print(' 13  120777 (7)      0      0      33 1-Jan-2027 00:00 %s' % n)
    sys.exit(0)
sys.exit('fake debugfs: unsupported ' + a[1])
"""
FAKE_GPGV = '#!/bin/sh\necho "gpgv $*" >> "$FAKE_LOG"\ncase "$*" in *"${FAKE_GPGV_FAIL-@none@}"*) exit 1 ;; esac\nexit 0\n'
FAKE_FIND = '#!/bin/sh\nexec /usr/bin/find "$@"\n'
TOOLS = ('bash', 'systemd-run', 'systemctl', 'sha256sum', 'mkfifo', 'date', 'sleep', 'sync', 'mv', 'rm', 'mkdir', 'cat', 'busybox')


class RelocatedMinimal(Relocated):
    S = '/opt/agents-cloud-lab/linux-build-0123abcd-20261120'
    R = '/opt/agents-cloud-lab/release-m3-0123abcd-20261120/extracted'
    VALUES = {'REL': H8, 'DAY': '20261120'}

    def setUp(self):
        super().setUp()
        self.s = self.at(self.S)
        self.agent = self.write(self.at(self.R + '/bin/guest-agent'), 'agent', 0o500)
        self.values = dict(self.VALUES, AGENT_SHA=sha(self.agent))
        self.write(self.bin / 'find', FAKE_FIND, 0o755)

    def send5(self, name, values, pins=(), **env):
        return self.send('scripts/lab/m5_lab02/' + name, values, pins=pins, **env)

    def stage(self):
        self.s.mkdir(parents=True, mode=0o700)
        os.chmod(str(self.s), 0o700)

    def inputs(self, builder='#!/bin/sh\necho "$*" >> "%s.builder"\necho "Build directory: /x/candidate-AbC123xy"\nexit "${FAKE_BUILDER_RC-0}"\n'):
        """Upload stand-ins for the five builder inputs; returns the pin replacements."""
        pins = []
        for var, name in BUILDER_INPUTS.items():
            data = builder % self.log if name == 'build-linux-rootfs.sh' else name
            path = self.write(self.s / name, data, 0o600)
            pins.append((pin('minimal-admission.sh', var), sha(path)))
        return pins

    def builds(self):
        p = Path(str(self.log) + '.builder')
        return p.read_text().splitlines() if p.exists() else []

    def test_stage_once(self):
        result = self.send5('minimal-stage.sh', self.VALUES)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('minimal_stage_created', result.stdout)
        self.assertEqual(self.mode(self.s), 0o700)
        self.assert_refused(self.send5('minimal-stage.sh', self.VALUES), 'already exists')

    def test_admission_refuses_before_copying_the_agent(self):
        self.assert_refused(self.send5('minimal-admission.sh', self.values), 'not the root 0700 build stage')
        self.stage()
        self.inputs()
        self.write(self.s / 'extra.sh', 'x')
        result = self.send5('minimal-admission.sh', self.values)
        self.assertEqual((result.returncode, result.stdout), (2, 'refused: unexpected file in the build stage: extra.sh\n'))
        (self.s / 'extra.sh').unlink()
        self.assert_refused(self.send5('minimal-admission.sh', self.values), 'teardown receipt is missing')
        self.write(self.at('/opt/agents-cloud-lab/m3-teardown-20261119/state/complete.json'), '{}')
        for path in ('/var/lib/agents-cloud/m5-desktop-runtime', '/var/lib/agents-cloud-m5-install', '/etc/agents-cloud-services',
                     '/var/lib/agents-cloud/m3-desktop-runtime', '/var/lib/agents-cloud-node'):
            self.at(path).mkdir(parents=True)
            self.assert_refused(self.send5('minimal-admission.sh', self.values), 'installation path present: %s%s\n' % (self.root, path))
            self.at(path).rmdir()
        image = self.write(self.at('/var/lib/agents-cloud/lab-m5-workspace-fs/workspace.xfs'), '')
        self.assert_refused(self.send5('minimal-admission.sh', self.values), 'installation path present')
        image.unlink()
        self.assert_refused(self.send5('minimal-admission.sh', self.values, FAKE_LOADSTATE='loaded'), 'unit loaded')
        self.assert_refused(self.send5('minimal-admission.sh', self.values, FAKE_UNITS='agents-cloud-linux-image-x.service'),
                            'minimal builder unit already exists')
        self.assertFalse((self.s / 'guest-agent').exists())

    def test_admission_pins_every_input_and_the_release_agent(self):
        self.stage()
        self.write(self.at('/opt/agents-cloud-lab/m3-teardown-20261119/state/complete.json'), '{}')
        pins = self.inputs()
        result = self.send5('minimal-admission.sh', self.values, pins=pins)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn('check_ok input_pins', result.stdout)
        self.assertTrue(result.stdout.rstrip().endswith('ADMISSION_FAILED'))   # the Mac lacks the builder's host tools and pins
        self.assertEqual(sha(self.s / 'guest-agent'), self.values['AGENT_SHA'])
        self.assertEqual(self.mode(self.s / 'guest-agent'), 0o500)
        self.assertEqual(self.mode(self.s / 'linux_snapshot_pins.json'), 0o400)
        for var, name in BUILDER_INPUTS.items():
            other = [p for p in pins if p[0] != pin('minimal-admission.sh', var)]
            result = self.send5('minimal-admission.sh', self.values, pins=other)
            self.assertIn('check_FAILED input_pins', result.stdout, name)
        result = self.send5('minimal-admission.sh', dict(self.values, AGENT_SHA='e' * 64), pins=pins)
        self.assertIn('check_FAILED input_pins', result.stdout)

    def test_admission_base_directory_must_be_root_0700(self):
        self.stage()
        self.write(self.at('/opt/agents-cloud-lab/m3-teardown-20261119/state/complete.json'), '{}')
        pins = self.inputs()
        base = self.at('/var/lib/agents-cloud/linux-images')
        base.mkdir(mode=0o755)
        os.chmod(str(base), 0o755)
        (base / 'candidate-YtRcg9uJ').mkdir()
        result = self.send5('minimal-admission.sh', self.values, pins=pins)
        self.assertIn('check_FAILED base_dir_root_0700', result.stdout)
        self.assertIn('existing_entry candidate-YtRcg9uJ', result.stdout)
        os.chmod(str(base), 0o700)
        self.assertIn('check_ok base_dir_root_0700', self.send5('minimal-admission.sh', self.values, pins=pins).stdout)

    def test_build_runs_the_pinned_builder_once_with_network_rebind(self):
        self.stage()
        pins = self.inputs()
        self.write(self.s / 'guest-agent', 'agent', 0o500)
        self.assert_refused(self.send5('minimal-build.sh', self.values), 'build input pins differ')
        self.assert_refused(self.send5('minimal-build.sh', dict(self.values, AGENT_SHA='e' * 64), pins=pins), 'pins differ')
        self.assert_refused(self.send5('minimal-build.sh', self.values, pins=pins, FAKE_UNITS='agents-cloud-linux-image-x'),
                            'minimal builder unit already exists')
        self.assertEqual(self.builds(), [])
        self.assertFalse((self.s / 'build.started').exists())
        os.chmod(str(self.s / 'build-linux-rootfs.sh'), 0o500)
        result = self.send5('minimal-build.sh', self.values, pins=pins, FAKE_BUILDER_RC='100')
        self.assertEqual(result.returncode, 100, result.stdout + result.stderr)
        self.assertIn('builder_exit=100', result.stdout)
        self.assertEqual(self.builds(), [str(self.s / 'guest-agent') + ' --network-rebind'])
        self.assert_refused(self.send5('minimal-build.sh', self.values, pins=pins), 'already started')
        self.assertEqual(len(self.builds()), 1)

    # ---- verify ----

    def candidate(self, manifest=None, agent=b'agent', unit_flag=True, profile=None, preview=False, missing_tool=None,
                  sums_extra=True, inrelease=3, exit_code='0'):
        c = self.at('/var/lib/agents-cloud/linux-images/' + CAND)
        c.mkdir(parents=True, mode=0o700)
        os.chmod(str(c), 0o700)
        guest = Path(self.tmp.name) / 'guest'
        files = {'root.ext4': b'r' * 20, 'data.ext4': b'd' * 10, 'guest-agent': agent, 'network-tool-versions.txt': b'ip 6\n',
                 'ubuntu-SHA256SUMS': b's', 'ubuntu-SHA256SUMS.gpg': b'g', 'build.log': b'log', 'busybox': b'busybox'}
        copies = dict(BUILDER_INPUTS, BUSYBOX_SHA='busybox')
        copies['BUILDER_SHA'] = 'build-script.sh'
        for name in copies.values():
            files.setdefault(name, name.encode())
        if not sums_extra:
            del files['network-tool-versions.txt']
        for name, data in files.items():
            (c / name).write_bytes(data)
        self.vpins = [(pin('minimal-verify.sh', var), sha(c / name)) for var, name in copies.items()]
        inputs = {n: sha(c / n) for n in ('build-script.sh', 'normalize-linux-ext4.py', 'guest-agent', 'busybox', 'packages.tsv')
                  if (c / n).exists()}
        m = dict(g3_manifest(), inputs=inputs) if manifest is None else manifest
        (c / 'build-manifest.json').write_text(json.dumps(m, indent=2) + '\n')
        (c / 'SHA256SUMS').write_text(''.join('%s  %s\n' % (sha(c / n), n) for n in files if n != 'build.log'))
        (c / 'exit-code').write_text(exit_code + '\n')
        (c / 'apt-metadata').mkdir()
        for i in range(inrelease):
            (c / 'apt-metadata' / ('suite%d_InRelease' % i)).write_text('x')
        self.write(guest / 'usr/local/bin/guest-agent', agent)
        flag = ' --firecracker-network-rebind' if unit_flag else ''
        self.write(guest / 'etc/systemd/system/guest-agent.service',
                   '[Service]\nExecStart=/usr/local/bin/guest-agent --port=1024 --firecracker-shutdown%s\n' % flag)
        body = re.search(r"^PROFILE='(.*)'$", text('minimal-verify.sh'), re.M).group(1) if profile is None else profile
        self.write(guest / 'etc/agents-cloud/network-rebind-profile.json', body + '\n')
        self.write(guest / 'etc/systemd/system/multi-user.target.wants/guest-file-stream.service', '')
        if preview:
            self.write(guest / 'etc/systemd/system/guest-preview.service', '')
        for t in TOOLS:
            if t != missing_tool:
                self.write(guest / 'usr/bin' / t, '')
        self.write(self.bin / 'debugfs', FAKE_DEBUGFS, 0o755)
        self.write(self.bin / 'gpgv', FAKE_GPGV, 0o755)
        return c, guest

    def verify(self, guest, agent=b'agent', **env):
        sizes = ("'2147483648 1073741824'", "'20 10'")
        return self.send5('minimal-verify.sh', {'CANDIDATE': CAND, 'AGENT_SHA': hashlib.sha256(agent).hexdigest()},
                          pins=[sizes] + self.vpins,
                          FAKE_GUEST=str(guest), FAKE_RELOC=str(self.root), **env)

    def test_verify_passes_a_good_candidate_and_prints_the_pins(self):
        c, guest = self.candidate()
        result = self.verify(guest)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(result.stdout.rstrip().endswith('CANDIDATE_OK'))
        self.assertNotIn('check_FAILED', result.stdout)
        for name in ('root.ext4', 'data.ext4', 'build-manifest.json', 'SHA256SUMS', 'build.log'):
            self.assertIn('%s  %s' % (sha(c / name), name), result.stdout)
        self.assertIn('"network_rebind_profile"', result.stdout)
        self.assertIn('snapshot_inrelease_files=3', result.stdout)
        gpgv = Path(str(self.log)).read_text()
        self.assertEqual(gpgv.count('gpgv --keyring /usr/share/keyrings/ubuntu-archive-keyring.gpg'), 4)

    def test_verify_fails_each_deviation_by_name(self):
        good = dict(g3_manifest(), inputs={})
        cases = [
            (dict(exit_code='100'), 'builder_exit_0'),
            (dict(agent=b'other'), 'sums_agent_row'),
            (dict(sums_extra=False), 'sums_network_tools_row'),
            (dict(manifest=dict(good, template='linux-desktop')), 'manifest'),
            (dict(manifest=dict(good, preview_ports=[8080])), 'manifest'),
            (dict(manifest={k: v for k, v in good.items() if k != 'network_rebind_profile'}), 'manifest'),
            (dict(manifest={k: v for k, v in good.items() if k != 'inputs'}), 'manifest'),
            (dict(unit_flag=False), 'rebind_unit'),
            (dict(profile='{"version":1}'), 'rebind_profile'),
            (dict(preview=True), 'no_preview_unit'),
            (dict(missing_tool='systemd-run'), 'guest_tool:/usr/bin/systemd-run'),
            (dict(missing_tool='mkfifo'), 'guest_tool:/usr/bin/mkfifo'),
            (dict(missing_tool='busybox'), 'guest_tool:/usr/bin/busybox'),
            (dict(inrelease=2), 'snapshot_suites_3'),
        ]
        for kwargs, check in cases:
            self.tearDown()
            self.setUp()
            _, guest = self.candidate(**kwargs)
            result = self.verify(guest, agent=b'agent')
            self.assertEqual(result.returncode, 1, (kwargs, result.stdout + result.stderr))
            self.assertIn('check_FAILED ' + check + '\n', result.stdout, kwargs)
            self.assertTrue(result.stdout.rstrip().endswith('CANDIDATE_FAILED'))
        for fail, check in (('ubuntu-SHA256SUMS.gpg', 'base_signature'), ('suite1_InRelease', 'snapshot_signatures')):
            self.tearDown()
            self.setUp()
            _, guest = self.candidate()
            result = self.verify(guest, FAKE_GPGV_FAIL=fail)
            self.assertIn('check_FAILED %s\n' % check, result.stdout)
        self.tearDown()
        self.setUp()
        c, guest = self.candidate()
        (c / 'data.ext4').write_bytes(b'changed')
        result = self.verify(guest)
        self.assertIn('check_FAILED sha256sums_all\n', result.stdout)
        self.assertIn('check_FAILED image_sizes\n', result.stdout)
        self.tearDown()
        self.setUp()
        _, guest = self.candidate()
        (guest / 'usr/local/bin/guest-agent').write_bytes(b'embedded-differs')
        self.assertIn('check_FAILED embedded_agent\n', self.verify(guest).stdout)
        self.tearDown()
        self.setUp()
        _, guest = self.candidate()
        self.assertIn('check_FAILED no_builder_unit_or_mount\n', self.verify(guest, FAKE_UNITS='agents-cloud-linux-image-x').stdout)
        # Built by other builder bytes: the copies or the manifest's inputs differ from the pins.
        for name in ('build-script.sh', 'normalize-linux-ext4.py', 'verified_package_cache.py', 'verified_snapshot_cache.py',
                     'linux_snapshot_pins.json', 'busybox'):
            self.tearDown()
            self.setUp()
            c, guest = self.candidate()
            self.vpins = [p for p in self.vpins if p[1] != sha(c / name)]
            result = self.verify(guest)
            self.assertIn('check_FAILED builder_inputs_pinned\n', result.stdout, name)
            self.assertTrue(result.stdout.rstrip().endswith('CANDIDATE_FAILED'), name)
        for key in ('build-script.sh', 'normalize-linux-ext4.py', 'guest-agent', 'busybox'):
            self.tearDown()
            self.setUp()
            c, guest = self.candidate()
            m = json.loads((c / 'build-manifest.json').read_text())
            m['inputs'][key] = 'f' * 64
            (c / 'build-manifest.json').write_text(json.dumps(m))
            result = self.verify(guest)
            self.assertIn('check_FAILED manifest_inputs_pinned\n', result.stdout, key)
            self.assertNotIn('check_FAILED manifest\n', result.stdout, key)
        # A cache build, even one whose manifest is identical (package cache only).
        for name in ('package-seed', 'package-seed-staging.json', 'package-cache-provenance.json', 'snapshot-cache-provenance.json'):
            self.tearDown()
            self.setUp()
            c, guest = self.candidate()
            (c / name).mkdir() if name == 'package-seed' else (c / name).write_text('{}')
            result = self.verify(guest)
            self.assertIn('check_FAILED no_cache\n', result.stdout, name)
            self.assertTrue(result.stdout.rstrip().endswith('CANDIDATE_FAILED'), name)

    def test_verify_reads_only(self):
        c, guest = self.candidate()
        before = {p: (p.stat().st_mtime_ns, p.read_bytes() if p.is_file() else None) for p in sorted(c.rglob('*'))}
        self.verify(guest)
        after = {p: (p.stat().st_mtime_ns, p.read_bytes() if p.is_file() else None) for p in sorted(c.rglob('*'))}
        self.assertEqual(before, after)


class RunbookMemoryGate(unittest.TestCase):
    """E.2a's guest memory gate, run exactly as the runbook prints it (/usr/bin/python3 -I -c)."""

    RUNBOOK = ROOT / 'docs/runbooks/m5-lab02-installed-transition.md'
    MEMINFO = 'MemTotal:         480000 kB\nMemFree:           20000 kB\nMemAvailable:     300000 kB\n'
    VMSTAT = 'nr_free_pages 5000\noom_kill 0\n'

    def gate(self, stdout=None, record=None, **result):
        code = re.search(r"/usr/bin/python3 -I -c '(import base64.*?)' \"\$E/guest-memory\.json\"",
                         self.RUNBOOK.read_text(), re.S).group(1)
        x = dict(status='completed', exit_code=0, timed_out=False, canceled=False, truncated=False,
                 stdout=base64.b64encode((stdout if stdout is not None else self.MEMINFO + self.VMSTAT).encode()).decode())
        x.update(result)
        r = dict(dict(status='completed', result=x), **(record or {}))
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, 'guest-memory.json')
            with open(path, 'w') as f:
                json.dump(r, f)
            return subprocess.run(['/usr/bin/python3', '-I', '-c', code, path], capture_output=True, text=True, timeout=30)

    def test_passes_the_chosen_shape_with_headroom(self):
        done = self.gate()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(done.stdout.strip(), "mem_total_kib 480000 mem_available_kib 300000 oom_kill ['0']")
        edge = self.MEMINFO.replace('480000', '524288').replace('300000', '131072')
        self.assertEqual(self.gate(stdout=edge + self.VMSTAT).returncode, 0)

    def test_fails_each_deviation(self):
        cases = [dict(stdout=self.MEMINFO.replace('480000', '524289') + self.VMSTAT),   # not the 512 MiB shape
                 dict(stdout=self.MEMINFO.replace('300000', '131071') + self.VMSTAT),   # < 128 MiB available
                 dict(stdout=self.MEMINFO + self.VMSTAT.replace('oom_kill 0', 'oom_kill 1')),
                 dict(stdout=self.MEMINFO + 'nr_free_pages 5000\n'),                   # no oom_kill line
                 dict(stdout=self.MEMINFO.replace('MemAvailable', 'MemAvail') + self.VMSTAT),
                 dict(exit_code=1), dict(status='failed'), dict(timed_out=True), dict(canceled=True), dict(truncated=True),
                 dict(record={'status': 'running'})]
        for kwargs in cases:
            self.assertEqual(self.gate(**kwargs).returncode, 1, kwargs)


if __name__ == '__main__':
    unittest.main()
