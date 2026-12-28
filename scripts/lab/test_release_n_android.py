#!/usr/bin/env python3
"""Tests for release_n_android.py (M6-S5): opt-in Android candidate and template steps.

Python 3.9, standard library only; run with `python3 -I -B test_release_n_android.py`
from scripts/lab. No lab, docker or network access.
"""
import contextlib
import hashlib
import io
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from collections import OrderedDict
from pathlib import Path

LAB = Path(__file__).resolve().parent
ROOT = LAB.parents[1]
sys.path.insert(0, str(LAB))
import android_managed_contract as contract  # noqa: E402
import android_persistent_acceptance as apa  # noqa: E402
import android_smoke  # noqa: E402
import release_n_android as ra  # noqa: E402
import release_n_lab02_install as install  # noqa: E402
import test_release_n_build as fixtures  # noqa: E402

H = lambda c: c * 64  # noqa: E731
NODE_AGENT = H('1')
ROOT_SHA, DATA_SHA, SUMS_SHA, PROFILE_SHA = H('2'), H('3'), H('4'), H('5')
AGENT = H('6')
INITRD = H('7')


def fill_install_pins():
    """Every release-N pin of the G-N1 tool, as the C pin PR would fill them."""
    values = {'RELEASE_VERSION': 'v0.0.0-lab+m5.0123abcd', 'RELEASE_DIR_NAME': 'release-m3-0123abcd-20261201',
              'RELEASE_ARCHIVE_SHA': H('a'), 'RELEASE_MANIFEST_SHA': H('b'), 'RELEASE_COMPANION_SHA': H('c'),
              'RELEASE_KEY_ID': H('d'), 'GUEST_AGENT_SHA': AGENT, 'MIGRATION_LIST_SHA256': H('e'),
              'MIGRATION_COUNT': 120, 'CANDIDATE_NAME': 'candidate-Rn0001ab'}
    release = dict(install.RELEASE_PINS, **{k: H('f') for k in ('bin/control-plane', 'bin/control-plane-recovery', 'bin/vmctl')})
    release['bin/node-agent'] = NODE_AGENT
    values['RELEASE_PINS'] = release
    values['CANDIDATE_PINS'] = {k: H('9') for k in install.CANDIDATE_PINS}
    return values


def fill_android_pins(initrd=''):
    return {'ANDROID_CANDIDATE_NAME': 'candidate-And0001x',
            'ANDROID_CANDIDATE_PINS': {'root.ext4': ROOT_SHA, 'data.ext4': DATA_SHA, 'SHA256SUMS': SUMS_SHA,
                                       'android-profile.json': PROFILE_SHA},
            'ANDROID_INITRD_SHA': initrd}


@contextlib.contextmanager
def patched(module, **values):
    old = {k: getattr(module, k) for k in values}
    for k, v in values.items():
        setattr(module, k, v)
    try:
        yield
    finally:
        for k, v in old.items():
            setattr(module, k, v)


@contextlib.contextmanager
def pinned(initrd=''):
    with patched(install, **fill_install_pins()), patched(ra, **fill_android_pins(initrd)):
        yield


def go_struct_tags(path, struct):
    text = (ROOT / path).read_text()
    body = re.search(r'type %s struct \{\n(.*?)\n\}' % struct, text, re.S).group(1)
    return re.findall(r'json:"([a-z0-9_]+)', body)


ARGS = dict(android_node='node-android', linux_node='node-lab02', android_project='proj-android', linux_project='proj-lw')
SHARED_NODES = {'nodes': [{'id': 'node-lab02', 'pool': 'lab'}, {'id': 'node-android', 'pool': 'lab-android'}]}
STANDALONE_NODES = {'nodes': [{'id': 'node-android', 'pool': 'lab-android'}]}


class FixedInputs(unittest.TestCase):
    """The fixed pins equal their reviewed sources; nothing is copied without a check."""

    def test_builder_pin_is_the_file(self):
        self.assertEqual(hashlib.sha256((ROOT / ra.BUILDER).read_bytes()).hexdigest(), ra.BUILDER_SHA)

    def test_builder_inputs_match_the_builder_and_the_persistent_adapter(self):
        builder = (ROOT / ra.BUILDER).read_text()
        self.assertIn('[[ $3 == %s ]]' % ra.ARCHIVE_SHA, builder)
        self.assertIn('text_ime_sha=%s\n' % ra.TEXT_IME_SHA, builder)
        self.assertIn('busybox_sha=%s\n' % ra.BUSYBOX_SHA, builder)
        self.assertIn('base=%s\n' % ra.IMAGE_BASE, builder)
        for host in ra.BUILD_HOSTS:
            self.assertIn(host + ':', builder)
        self.assertEqual(len(re.findall(r'agents-cloud-m0-0[0-9]:', builder)), len(ra.BUILD_HOSTS))
        self.assertEqual(ra.TEXT_IME_SHA, apa.TEXT_IME_SHA)
        self.assertEqual(ra.BUSYBOX_SHA, apa.BUSYBOX_SHA)

    def test_kernel_and_shape_match_the_product(self):
        self.assertEqual(ra.KERNEL_SHA, android_smoke.KERNEL_SHA)
        self.assertEqual(ra.KERNEL_PATH, str(android_smoke.KERNEL))
        self.assertEqual(ra.IMAGE_BASE, str(android_smoke.IMAGE_BASE))
        go = (ROOT / 'internal/hostruntime/android_profile.go').read_text()
        self.assertIn('const AndroidKernelSHA256 = "%s"' % ra.KERNEL_SHA, go)
        self.assertIn('runtimeprofile.Shape{Version: 1, VCPUs: 2, MemoryMiB: 4096, OverheadMiB: 2048, DiskMiB: 12288, '
                      'SnapshotMiB: 12288, PidsMax: 2048}', go)
        self.assertEqual(ra.SHAPE, dict(version=1, vcpus=2, memory_mib=4096, overhead_mib=2048, disk_mib=12288,
                                        snapshot_mib=12288, pids_max=2048))
        self.assertEqual(ra.SHAPE_SHA, hashlib.sha256(json.dumps(ra.SHAPE, separators=(',', ':')).encode()).hexdigest())
        # The candidate's disks are exactly the shape's disk budget.
        self.assertEqual(sum(apa.GEOMETRY.values()) >> 20, ra.SHAPE['disk_mib'])

    def test_forbidden_candidates_cover_the_persistent_runbook_candidate(self):
        runbook = (ROOT / 'docs/runbooks/android-persistent-acceptance.md').read_text()
        for name in re.findall(r'android-images/(candidate-[A-Za-z0-9]+)', runbook):
            self.assertIn(name, ra.FORBIDDEN_CANDIDATES)
        self.assertIn('candidate-328cMHLe', ra.FORBIDDEN_CANDIDATES)

    def test_pool_and_template_differ_from_the_linux_path(self):
        self.assertNotEqual(ra.ANDROID_POOL, install.CP_PROJECT_QUOTA['pool'])
        self.assertNotEqual(ra.TEMPLATE_NAME, install.CP_TEMPLATE['name'])


class LinuxPathUnchanged(unittest.TestCase):
    def test_import_leaves_the_install_tool_as_g3(self):
        self.assertEqual(install.INSTALL_SHAPE, install.M5_SHAPE)
        self.assertEqual(install.CP_TEMPLATE['name'], 'm5-linux-minimal')
        self.assertEqual(install.CP_TEMPLATE['network_mode'], 'restricted_ipv4_egress')
        self.assertEqual(install.SHAPE, dict(version=1, vcpus=1, memory_mib=512, overhead_mib=512, disk_mib=3072,
                                             snapshot_mib=512, pids_max=64))

    def test_install_tool_and_build_helper_do_not_name_android(self):
        for path in ('scripts/lab/release_n_lab02_install.py', 'scripts/lab/release_n_build.py'):
            self.assertNotIn('android', (ROOT / path).read_text().lower(), path)


class Pins(unittest.TestCase):
    def test_reviewed_android_pins_are_complete(self):
        self.assertEqual(ra.missing_android_pins(), [])
        self.assertRegex(ra.ANDROID_RECORD_SHA, ra.SHA)
        self.assertRegex(ra.ANDROID_INITRD_SHA, ra.SHA)
        with self.assertRaisesRegex(ra.Refused, 'RELEASE_VERSION'):
            ra.require_pins()

    def test_require_pins_needs_both_install_and_android_pins(self):
        with patched(ra, ANDROID_CANDIDATE_NAME=ra.PLACEHOLDER, ANDROID_INITRD_SHA=ra.PLACEHOLDER,
                     ANDROID_CANDIDATE_PINS=dict.fromkeys(ra.ANDROID_PIN_NAMES, ra.PLACEHOLDER)):
            self.assertEqual(ra.missing_android_pins(), ['ANDROID_CANDIDATE_NAME'] +
                             ['ANDROID_CANDIDATE_PINS[%s]' % k for k in ra.ANDROID_PIN_NAMES] + ['ANDROID_INITRD_SHA'])
            with self.assertRaisesRegex(ra.Refused, 'RELEASE_VERSION.*ANDROID_CANDIDATE_NAME'):
                ra.require_pins()
            with patched(install, **fill_install_pins()):
                with self.assertRaisesRegex(ra.Refused, 'ANDROID_CANDIDATE_NAME'):
                    ra.require_pins()
        with patched(ra, **fill_android_pins()):
            with self.assertRaisesRegex(ra.Refused, 'RELEASE_VERSION'):
                ra.require_pins()
        with pinned():
            ra.require_pins()

    def test_each_android_pin_is_checked(self):
        with pinned():
            self.assertEqual(ra.missing_android_pins(), [])
            for bad in ('candidate-328cMHLe', 'candidate-x', 'cand-And0001x', PLACEHOLDER_SAFE):
                with patched(ra, ANDROID_CANDIDATE_NAME=bad):
                    self.assertEqual(ra.missing_android_pins(), ['ANDROID_CANDIDATE_NAME'], bad)
            for key in ra.ANDROID_PIN_NAMES:
                pins = dict(ra.ANDROID_CANDIDATE_PINS, **{key: 'A' * 64})
                with patched(ra, ANDROID_CANDIDATE_PINS=pins):
                    self.assertEqual(ra.missing_android_pins(), ['ANDROID_CANDIDATE_PINS[%s]' % key])
            extra = dict(ra.ANDROID_CANDIDATE_PINS, busybox=H('8'))
            with patched(ra, ANDROID_CANDIDATE_PINS=extra):
                self.assertEqual(ra.missing_android_pins(), ['ANDROID_CANDIDATE_PINS'])
            for bad in (None, 'x', H('A'), ra.PLACEHOLDER):
                with patched(ra, ANDROID_INITRD_SHA=bad):
                    self.assertEqual(ra.missing_android_pins(), ['ANDROID_INITRD_SHA'], bad)
            with patched(ra, ANDROID_INITRD_SHA=INITRD):
                self.assertEqual(ra.missing_android_pins(), [])


PLACEHOLDER_SAFE = install.PLACEHOLDER


class Specs(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.out = Path(self.tmp.name) / 'specs'

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, cycles=2, **over):
        args = dict(ARGS, **over)
        nodes = args.get('nodes', STANDALONE_NODES if args.get('standalone') is True else SHARED_NODES)
        return ra.write_specs(str(self.out), cycles, '20261201', args['android_node'], args['android_project'],
                              args['linux_node'], args['linux_project'], args.get('standalone', False), nodes)

    def test_artifacts_follow_go_field_order_and_pins(self):
        tags = go_struct_tags('internal/runtimeartifacts/artifacts.go', 'RuntimeArtifacts')
        with pinned():
            a = ra.expected_artifacts()
            self.assertEqual(list(a), [t for t in tags if t != 'initrd'])
            self.assertEqual(dict(a), {'architecture': 'amd64', 'helper': NODE_AGENT,
                                       'firecracker': install.FIRECRACKER_PINS['firecracker-v1.16.0-x86_64'],
                                       'jailer': install.FIRECRACKER_PINS['jailer-v1.16.0-x86_64'],
                                       'kernel': ra.KERNEL_SHA, 'rootfs': ROOT_SHA, 'data_disk': DATA_SHA})
            compact = '{"architecture":"amd64","helper":"%s","firecracker":"%s","jailer":"%s","kernel":"%s","rootfs":"%s","data_disk":"%s"}' % (
                NODE_AGENT, a['firecracker'], a['jailer'], ra.KERNEL_SHA, ROOT_SHA, DATA_SHA)
            self.assertEqual(ra.manifest_sha256(a), hashlib.sha256(compact.encode()).hexdigest())
        with pinned(initrd=INITRD):
            a = ra.expected_artifacts()
            self.assertEqual(list(a), tags)
            self.assertEqual(a['initrd'], INITRD)

    def test_specs_are_the_managed_contract_for_each_cycle_count(self):
        for cycles in ra.CYCLES:
            with pinned():
                s = ra.cp_specs(cycles)
            r = contract.resources(cycles)
            self.assertEqual(json.loads(json.dumps(s['node-capacity.json'])),
                             {'vcpus': 4, 'memory_mib': 12288, 'disk_mib': r['runtime_capacity']['disk_mib'], 'maintenance': False})
            self.assertEqual(s['node-capacity.json']['disk_mib'], r['runtime_capacity']['disk_mib'])
            self.assertEqual(dict(s['project-quota.json']), dict(r['project_quota'], pool=ra.ANDROID_POOL))
            self.assertEqual(s['project-quota.json']['machines'], 2)
            self.assertEqual(s['artifact-policy.json']['pool'], ra.ANDROID_POOL)
            self.assertEqual(list(s['node-capacity.json']), go_struct_tags('internal/machines/types.go', 'Capacity')[1:])
            self.assertEqual(list(s['project-quota.json']), go_struct_tags('internal/machines/types.go', 'Quota'))

    def test_write_specs_creates_exactly_three_private_files(self):
        with pinned():
            out = self.write(cycles=100)
            specs = ra.cp_specs(100)
        self.assertEqual(sorted(os.listdir(str(self.out))), sorted(ra.SPEC_FILES))
        self.assertEqual(stat.S_IMODE(self.out.stat().st_mode), 0o700)
        for name in ra.SPEC_FILES:
            path = self.out / name
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(json.loads(path.read_text()), json.loads(json.dumps(specs[name])))
            self.assertEqual(out['spec_sha256'][name], hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertEqual(out['cycles'], 100)
        self.assertEqual(out['pool'], ra.ANDROID_POOL)
        self.assertFalse(out['standalone_install'])
        cmds = out['commands']
        self.assertEqual(len(cmds), 4)
        self.assertIn('artifact-policy-register', cmds[0])
        self.assertIn('--request rn-android-20261201-policy', cmds[0])
        self.assertIn('--node node-android ', cmds[1])
        self.assertIn('--project proj-android ', cmds[2])
        self.assertNotIn('node-lab02', ' '.join(cmds))
        self.assertNotIn('proj-lw', ' '.join(cmds))
        self.assertIn('release_n_android.py template', cmds[3])
        d = str(self.out)
        self.assertEqual(cmds, [
            '"$V" user artifact-policy-register "${C[@]}" "${A[@]}" --request rn-android-20261201-policy --spec-stdin < '
            '%s/artifact-policy.json > "$E/android-policy-register.json"' % d,
            '"$V" user node-capacity-set "${C[@]}" "${A[@]}" --node node-android --request rn-android-20261201-capacity '
            '--spec-stdin < %s/node-capacity.json > "$E/android-capacity-set.json"' % d,
            '"$V" user project-quota-set "${C[@]}" "${A[@]}" --project proj-android --request rn-android-20261201-quota '
            '--spec-stdin < %s/project-quota.json > "$E/android-quota-set.json"' % d,
            'python3 -I scripts/lab/release_n_android.py template --day 20261201 --policy-receipt "$E/android-policy-register.json" '
            '--out %s/template' % d])

    def test_specs_refuse_unpinned_before_creating_anything(self):
        with self.assertRaisesRegex(ra.Refused, 'pins not filled'):
            self.write()
        self.assertFalse(self.out.exists())
        with patched(install, **fill_install_pins()), patched(ra, ANDROID_INITRD_SHA=ra.PLACEHOLDER):
            with self.assertRaisesRegex(ra.Refused, 'ANDROID_'):
                self.write()
        self.assertFalse(self.out.exists())

    def test_specs_refuse_shared_or_malformed_targets(self):
        with pinned():
            cases = [({'android_node': 'node-lab02'}, 'Android node must not be the Linux node'),
                     ({'android_project': 'proj-lw'}, 'Android project must not be the LW project'),
                     ({'android_node': 'a/b'}, '--android-node must be'),
                     ({'linux_node': ''}, '--linux-node must be'),
                     ({'android_project': 'x' * 129}, '--android-project must be'),
                     ({'linux_project': None}, '--linux-project must be .*standalone-install'),
                     ({'linux_node': None, 'linux_project': None}, '--linux-node must be'),
                     ({'standalone': True}, 'names no Linux node'),
                     ({'standalone': True, 'linux_node': None}, 'names no Linux node'),
                     ({'standalone': True, 'linux_project': None}, 'names no Linux node'),
                     ({'standalone': 1}, 'boolean')]
            for over, message in cases:
                with self.assertRaisesRegex(ra.Refused, message):
                    self.write(**over)
                self.assertFalse(self.out.exists(), over)
            for cycles in (1, 3, '2', 2.0, True):
                with self.assertRaisesRegex(ra.Refused, 'cycles'):
                    self.write(cycles=cycles)
            with self.assertRaisesRegex(ra.Refused, 'DAY'):
                ra.write_specs(str(self.out), 2, '2026-12-01', 'node-android', 'proj-android', 'node-lab02', 'proj-lw')
            self.assertFalse(self.out.exists())

    def test_output_directory_is_new_and_absolute(self):
        with pinned():
            self.out.mkdir()
            with self.assertRaisesRegex(ra.Refused, 'already exists'):
                self.write()
            with self.assertRaisesRegex(ra.Refused, 'absolute'):
                ra.write_specs('relative/specs', 2, '20261201', 'node-android', 'proj-android', 'node-lab02', 'proj-lw',
                               nodes=SHARED_NODES)

    def test_targets_must_agree_with_the_cps_own_node_listing(self):
        lab02 = {'id': 'node-lab02', 'pool': 'lab'}
        android = {'id': 'node-android', 'pool': 'lab-android'}
        shared_cases = [(None, 'nodes output malformed'),
                         ({'nodes': {}}, 'nodes output malformed'),
                         ({'nodes': [lab02, 'node-android']}, 'nodes output malformed'),
                         ({'nodes': [lab02, {'id': 'node-android'}]}, 'nodes output malformed'),
                         (dict(SHARED_NODES, next_after='x'), 'one page'),
                         ({'nodes': [lab02, android, android]}, 'twice'),
                         ({'nodes': [lab02]}, 'Android node is not enrolled'),
                         ({'nodes': [lab02, dict(android, pool='lab')]}, 'Android node is not enrolled'),
                         ({'nodes': [android]}, 'Linux node is not on this CP'),
                         ({'nodes': [dict(lab02, pool='lab-android'), android]}, 'Linux node is in pool lab-android')]
        standalone_cases = [(SHARED_NODES, 'serves nodes outside lab-android: node-lab02'),
                            ({'nodes': [android, {'id': 'other', 'pool': ''}]}, 'outside lab-android: other'),
                            ({'nodes': []}, 'Android node is not enrolled')]
        with pinned():
            for nodes, message in shared_cases:
                with self.assertRaisesRegex(ra.Refused, message):
                    self.write(nodes=nodes)
                self.assertFalse(self.out.exists(), nodes)
            for nodes, message in standalone_cases:
                with self.assertRaisesRegex(ra.Refused, message):
                    self.write(linux_node=None, linux_project=None, standalone=True, nodes=nodes)
                self.assertFalse(self.out.exists(), nodes)
            # A Linux node that is lab02's on a shared CP is accepted alongside other Linux nodes.
            out = self.write(nodes={'nodes': [{'id': 'n3', 'pool': 'lab'}, lab02, android]})
        self.assertIn('--node node-android ', out['commands'][1])

    def test_standalone_install_needs_no_linux_targets(self):
        with pinned():
            out = self.write(linux_node=None, linux_project=None, standalone=True)
        self.assertTrue(out['standalone_install'])
        self.assertEqual(sorted(os.listdir(str(self.out))), sorted(ra.SPEC_FILES))
        self.assertIn('--node node-android ', out['commands'][1])


class Template(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def receipt(self, **over):
        a = ra.expected_artifacts()
        value = {'id': 'pol_0123', 'pool': ra.ANDROID_POOL, 'artifacts': dict(a), 'manifest_sha256': ra.manifest_sha256(a),
                 'created_at': '2026-12-01T00:00:00Z'}
        value.update(over)
        path = self.dir / ('receipt-%d.json' % len(list(self.dir.iterdir())))
        path.write_text(json.dumps(value))
        return str(path)

    def test_template_spec_is_the_pinned_isolated_android_shape(self):
        tags = go_struct_tags('internal/machines/types.go', 'TemplateSpec')
        spec = ra.template_spec('pol_0123')
        self.assertTrue(set(spec) <= set(tags))
        self.assertNotIn('network_mode', spec)
        self.assertEqual(spec['runtime_profile'], ra.SHAPE)
        self.assertEqual(spec['runtime_profile_sha256'], ra.SHAPE_SHA)
        self.assertEqual(spec['artifact_policy_id'], 'pol_0123')
        self.assertEqual((spec['name'], spec['pool']), (ra.TEMPLATE_NAME, ra.ANDROID_POOL))
        for key in ('vcpus', 'memory_mib', 'overhead_mib', 'disk_mib', 'snapshot_mib'):
            self.assertEqual(spec[key], ra.SHAPE[key], key)
        for bad in ('', 'a b', None, 'x' * 129):
            with self.assertRaisesRegex(ra.Refused, 'ID malformed'):
                ra.template_spec(bad)

    def test_template_writes_one_file_from_an_exact_receipt(self):
        with pinned():
            out = ra.write_template(self.receipt(), str(self.dir / 't'), '20261201')
        path = self.dir / 't' / 'android-template.json'
        self.assertEqual(os.listdir(str(self.dir / 't')), ['android-template.json'])
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(json.loads(path.read_text()), json.loads(json.dumps(ra.template_spec('pol_0123'))))
        self.assertEqual(out['template_sha256'], hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertEqual(out['artifact_policy_id'], 'pol_0123')
        self.assertEqual(out['next'], '"$V" user template-register "${C[@]}" "${A[@]}" --request rn-android-20261201-template '
                                      '--spec-stdin < %s' % path)

        command = 'V=stub; stub() { echo "$@"; cat; }; ' + out['next']
        result = subprocess.run(['bash', '-c', command], cwd=self.dir, check=True, capture_output=True, text=True)
        self.assertEqual(result.stdout, 'user template-register --request rn-android-20261201-template --spec-stdin\n'
                         + path.read_text())

    def test_template_rejects_trailing_newline_before_writing(self):
        with pinned(), self.assertRaisesRegex(ra.Refused, 'DAY'):
            ra.write_template(self.receipt(), str(self.dir / 't'), '20261201\n')
        self.assertFalse((self.dir / 't').exists())

    def test_template_refuses_a_receipt_that_differs(self):
        with pinned():
            a = dict(ra.expected_artifacts())
            cases = [({'pool': 'lab'}, 'pool'), ({'artifacts': dict(a, rootfs=H('0'))}, 'artifacts differ'),
                     ({'artifacts': dict(a, initrd=INITRD)}, 'artifacts differ'),
                     ({'manifest_sha256': H('0')}, 'manifest hash'), ({'revoked_at': '2026-12-01T00:00:00Z'}, 'revoked'),
                     ({'id': ''}, 'ID malformed'), ({'id': 7}, 'ID malformed')]
            for over, message in cases:
                with self.assertRaisesRegex(ra.Refused, message):
                    ra.write_template(self.receipt(**over), str(self.dir / 'never'), '20261201')
                self.assertFalse((self.dir / 'never').exists())
            arr = self.dir / 'list.json'
            arr.write_text('[]')
            with self.assertRaisesRegex(ra.Refused, 'not an object'):
                ra.write_template(str(arr), str(self.dir / 'never'), '20261201')
        with self.assertRaisesRegex(ra.Refused, 'pins not filled'):
            ra.write_template(self.receipt(), str(self.dir / 'never'), '20261201')


class ReadJson(unittest.TestCase):
    def test_size_bound_and_regular_file(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, 'x.json')
            p.write_text('{"a": 1}')
            self.assertEqual(ra.read_json(str(p), limit=8), {'a': 1})
            with self.assertRaisesRegex(ra.Refused, 'file too large'):
                ra.read_json(str(p), limit=7)
            big = Path(d, 'big.json')
            big.write_text('"' + 'x' * (1 << 20) + '"')
            with self.assertRaisesRegex(ra.Refused, 'file too large'):
                ra.read_json(str(big))
            link = Path(d, 'link.json')
            link.symlink_to(p)
            with self.assertRaisesRegex(ra.Refused, 'not a regular file'):
                ra.read_json(str(link))


class CheckTemplates(unittest.TestCase):
    def discovery(self, **over):
        spec = json.loads(json.dumps(ra.template_spec('pol_0123')))
        spec.update(over.pop('spec', {}))
        limits = {'raw_adb': False, 'adb_exposure': 'guest_loopback_only', 'runtime_acceptance': 'pending'}
        limits.update(over.pop('limits', {}))
        t = {'id': 'tpl_1', 'spec': spec, 'android_actions': True, 'android': {'limitations': limits}}
        t.update(over.pop('template', {}))
        out = {'templates': [t], 'can_manage': True}
        out.update(over)
        return out

    def test_good_discovery_passes(self):
        out = ra.check_templates(self.discovery(), 'pol_0123')
        self.assertEqual(out, {'step': 'E.3a', 'template_id': 'tpl_1', 'artifact_policy_id': 'pol_0123', 'runtime_acceptance': 'pending'})
        linux = {'id': 'tpl_0', 'spec': {'name': 'm5-linux-minimal'}}
        d = self.discovery()
        d['templates'].insert(0, linux)
        self.assertEqual(ra.check_templates(d, 'pol_0123')['template_id'], 'tpl_1')

    def test_discovery_differences_refuse(self):
        d2 = self.discovery()
        d2['templates'].append(d2['templates'][0])
        cases = [(d2, 'exactly one'), (self.discovery(templates=[]), 'exactly one'),
                 (self.discovery(can_manage=False), 'can_manage'), (self.discovery(templates=None), 'malformed'),
                 (self.discovery(spec={'artifact_policy_id': 'pol_9'}), 'another artifact policy'),
                 (self.discovery(spec={'pool': 'lab'}), 'pool'),
                 (self.discovery(spec={'runtime_profile': install.SHAPE}), 'shape differs'),
                 (self.discovery(spec={'runtime_profile_sha256': H('0')}), 'shape differs'),
                 (self.discovery(spec={'network_mode': 'restricted_ipv4_egress'}), 'no guest network'),
                 (self.discovery(template={'android_actions': False}), 'Android block'),
                 (self.discovery(template={'android': None}), 'Android block'),
                 (self.discovery(limits={'raw_adb': True}), 'limitations'),
                 (self.discovery(limits={'adb_exposure': 'public'}), 'limitations'),
                 (self.discovery(limits={'runtime_acceptance': 'accepted'}), 'promotion path')]
        for value, message in cases:
            with self.assertRaisesRegex(ra.Refused, message):
                ra.check_templates(value, 'pol_0123')
        with self.assertRaisesRegex(ra.Refused, 'ID malformed'):
            ra.check_templates(self.discovery(), '')
        with self.assertRaisesRegex(ra.Refused, 'malformed'):
            ra.check_templates([], 'pol_0123')


class Plan(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.r = Path(self.tmp.name) / 'release-n-0123abcd-20261201'
        self.r.mkdir()
        self.record = {'version': 'v0.0.0-lab+m5.0123abcd', 'manifest_files': {'bin/guest-agent': AGENT, 'bin/node-agent': NODE_AGENT}}
        self.write()

    def tearDown(self):
        self.tmp.cleanup()

    def write(self):
        (self.r / 'release-n-build.json').write_text(json.dumps(self.record))

    def plan(self, **over):
        args = dict(release_dir=str(self.r), host='agents-cloud-m0-02', guest_agent='/root/rn/guest-agent',
                    archive='/var/lib/agents-cloud/android-imports/redroid14-xdD3tSBc/redroid14.tar',
                    text_ime='/root/rn/android-text-ime.apk')
        args.update(over)
        return ra.plan(**args)

    def test_verify_command_requires_one_quoted_candidate_path(self):
        command = r'python3() { printf "%s\n" "$@"; }; ' + self.plan()['commands'][-1]
        with tempfile.TemporaryDirectory() as cwd:
            def invoke(path):
                return subprocess.run(['bash', '-c', command], cwd=cwd, capture_output=True, text=True,
                                      env=dict(os.environ, ANDROID_IMAGE_DIR=path))

            missing = invoke('')
            self.assertNotEqual(missing.returncode, 0)
            self.assertIn('ANDROID_IMAGE_DIR', missing.stderr)
            path = '/example/new directory'
            result = invoke(path)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.splitlines(), ['-I', 'scripts/lab/release_n_android.py', 'candidate-verify',
                                                          '--image-dir', path, '--guest-agent-sha256', AGENT])
            self.assertEqual(os.listdir(cwd), [])

    def test_plan_names_release_n_agent_and_the_pinned_inputs(self):
        before = sorted(os.listdir(str(self.r)))
        out = self.plan()
        self.assertEqual(sorted(os.listdir(str(self.r))), before)
        self.assertTrue(out['creates_nothing'])
        self.assertEqual(out['guest_agent_sha256'], AGENT)
        self.assertEqual(out['node_agent_sha256'], NODE_AGENT)
        cmds = out['commands']
        self.assertEqual(cmds[0], 'test "$(hostname)" = agents-cloud-m0-02')
        build = [c for c in cmds if '--persistent-android' in c]
        self.assertEqual(build, ['%s --persistent-android /root/rn/guest-agent '
                                 '/var/lib/agents-cloud/android-imports/redroid14-xdD3tSBc/redroid14.tar %s '
                                 '/root/rn/android-text-ime.apk %s' % (ra.BUILDER, ra.ARCHIVE_SHA, ra.TEXT_IME_SHA)])
        # Every input hash check precedes the build; candidate-verify follows it.
        i = cmds.index(build[0])
        checks = cmds[1:i]
        self.assertEqual(len(checks), 6)
        for path, sha in ((ra.BUILDER, ra.BUILDER_SHA), (ra.KERNEL_PATH, ra.KERNEL_SHA), ('/root/rn/guest-agent', AGENT),
                          ('/usr/bin/busybox', ra.BUSYBOX_SHA), ('/root/rn/android-text-ime.apk', ra.TEXT_IME_SHA)):
            self.assertIn('test "$(sha256sum %s | cut -d" " -f1)" = %s' % (path, sha), checks)
        self.assertEqual(cmds[i + 1:], ['python3 -I scripts/lab/release_n_android.py candidate-verify --image-dir '
                                        '"${ANDROID_IMAGE_DIR:?set ANDROID_IMAGE_DIR to the new candidate directory}" '
                                        '--guest-agent-sha256 %s' % AGENT])
        self.assertEqual(out['inputs'][ra.KERNEL_PATH], ra.KERNEL_SHA)

    def test_plan_requires_distinct_inputs(self):
        for changes in ({'archive': '/root/rn/guest-agent'}, {'text_ime': ra.KERNEL_PATH},
                        {'guest_agent': '/usr/bin/busybox'}):
            with self.subTest(changes=changes), self.assertRaisesRegex(ra.Refused, 'distinct'):
                self.plan(**changes)

    def test_plan_refusals(self):
        for over, message in (({'host': 'lab-android'}, 'build host'), ({'guest_agent': 'rn/guest-agent'}, '--guest-agent'),
                              ({'archive': '/a/../b'}, '--archive'), ({'text_ime': '/a//b'}, '--text-ime')):
            with self.assertRaisesRegex(ra.Refused, message):
                self.plan(**over)
        for change, message in ((lambda r: r['manifest_files'].pop('bin/guest-agent'), 'guest-agent'),
                                (lambda r: r['manifest_files'].update({'bin/node-agent': 'x'}), 'node-agent'),
                                (lambda r: r.update(version=install.FORBIDDEN_RELEASE_VERSIONS[0]), 'forbidden'),
                                (lambda r: r.pop('version'), 'forbidden or missing'),
                                (lambda r: r.pop('manifest_files'), 'no manifest_files')):
            self.tearDown()
            self.setUp()
            change(self.record)
            self.write()
            with self.assertRaisesRegex(ra.Refused, message):
                self.plan()
        (self.r / 'release-n-build.json').write_text('{')
        with self.assertRaisesRegex(ra.Refused, 'not JSON'):
            self.plan()
        (self.r / 'release-n-build.json').unlink()
        with self.assertRaisesRegex(ra.Refused, 'not a regular file'):
            self.plan()


class Format4Plan(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.cfg, self.host = stack.enter_context(fixtures.setup())
        self.record = fixtures.tool.build(self.cfg, self.host)
        self.host.argvs.clear()
        self.pin = fixtures.sha(fixtures.tool.record_text(self.record).encode())

    def invoke(self, refused=None, **changes):
        args = dict(tools=str(self.cfg.tools), rev=self.cfg.rev, day=self.cfg.day,
                    key_mode='disposable-lab', record_sha256=self.pin,
                    host=ra.BUILD_HOSTS[1], guest_agent='/root/guest-agent',
                    archive='/root/redroid14.tar', text_ime='/root/ime.apk')
        args.update(changes)
        argv = ['plan-v4']
        for k, v in args.items():
            argv.extend(['--' + k.replace('_', '-'), v])
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = ra.main(argv, runner=self.host)
        if refused:
            self.assertEqual((code, out.getvalue()), (2, ''))
            self.assertIn(refused, json.loads(err.getvalue())['refused'])
            return
        self.assertEqual(code, 0, err.getvalue())
        return json.loads(out.getvalue())

    def test_pins_come_from_checked_build(self):
        before = sorted(self.cfg.release.rglob('*'))
        result = self.invoke()
        self.assertEqual(before, sorted(self.cfg.release.rglob('*')))
        self.assertEqual(result['release'], {'format': 4, 'rev': self.cfg.rev, 'record_sha256': self.pin,
                                            'archive_sha256': self.record['hashes']['archive']})
        self.assertEqual(result['inputs']['/root/guest-agent'], self.record['manifest_files']['bin/guest-agent'])
        self.assertEqual(result['node_agent_sha256'], self.record['manifest_files']['bin/node-agent'])
        self.assertEqual(len(self.host.ran('verify')), 2)
        self.assertEqual(len(self.host.argvs), 3)  # bootstrap and both Mac verification calls
        self.assertTrue(result['creates_nothing'])
        with self.assertRaisesRegex(ra.Refused, 'pins not filled'):
            ra.require_pins()

    def test_plan_v4_linux_verifier_and_openssl_selection(self):
        tools = self.cfg.tools / 'linux'
        tools.mkdir()
        self.cfg = fixtures.tool.Config(self.cfg.checkout, self.cfg.rev, self.cfg.day, tools,
                                        fixtures.tool.KEY_MODE, linux_go=fixtures.LINUX_GO)
        self.host = fixtures.FakeHost(self.cfg)
        record = fixtures.tool.build(self.cfg, self.host)
        self.pin = fixtures.sha(fixtures.tool.record_text(record).encode())
        self.host.argvs.clear()
        self.invoke('shapebox-darwin')
        self.invoke('absolute', linux_go='relative/go')
        self.invoke('build record differs', linux_go=fixtures.LINUX_GO, record_sha256='0' * 64)
        self.assertEqual(self.host.argvs, [])
        for extra, expected in (({}, '/usr/bin/openssl'), ({'openssl': '/trusted/openssl'}, '/trusted/openssl')):
            result = self.invoke(linux_go=fixtures.LINUX_GO, **extra)
            self.assertEqual(result['release']['record_sha256'], self.pin)
            self.assertEqual(result['inputs']['/root/guest-agent'], record['manifest_files']['bin/guest-agent'])
            bootstrap, = self.host.ran('--openssl')
            self.assertEqual(bootstrap[bootstrap.index('--openssl') + 1], expected)
            self.assertEqual([Path(cmd[0]).name for cmd in self.host.ran('verify')], ['shapebox-linux-amd64'] * 2)
            self.host.argvs.clear()
        self.cfg.verifier.write_bytes(b'changed')
        self.invoke('build digest', linux_go=fixtures.LINUX_GO)
        self.assertEqual(self.host.argvs, [])

    def test_format_4_cannot_use_historical_plan(self):
        with self.assertRaisesRegex(ra.Refused, 'plan-v4'):
            ra.plan(self.cfg.release, ra.BUILD_HOSTS[1], '/guest', '/archive', '/ime')

    def test_refusals_before_verifier(self):
        self.invoke('build host', host='unknown')
        self.invoke('custodian', key_mode='custodian')
        self.invoke('build record differs', record_sha256='0' * 64)
        self.record['manifest_files']['bin/guest-agent'] = '0' * 64
        path = self.cfg.release / 'release-n-build.json'
        path.write_text(fixtures.tool.record_text(self.record))
        self.invoke('build record differs')
        self.assertEqual(self.host.argvs, [])
        self.invoke('release differs from build record', record_sha256=fixtures.tool.sha_file(path))

    def test_verifier_and_full_commit_must_match(self):
        self.invoke('manifest source_commit', rev=self.cfg.rev[:8] + 'f' * 32)
        self.host.wrong_version_ok = True
        self.invoke('wrong version')


class Format4Registration(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        pins = fill_android_pins(INITRD)
        stack.enter_context(patched(ra, **pins))
        self.meta = self.root / ra.ANDROID_CANDIDATE_NAME
        self.meta.mkdir(mode=0o700)
        profile = apa.canonical(apa.PROFILE)
        from test_release_n_lab02_install_v4 import write_android_candidate
        approval = dict(guest_agent_sha256=AGENT, artifacts=dict(rootfs=ROOT_SHA, data_disk=DATA_SHA))
        manifest_sha = write_android_candidate(self.meta, approval)
        self.rows = apa.validate_manifest((self.meta / 'SHA256SUMS').read_bytes())
        ra.ANDROID_CANDIDATE_PINS.update({'SHA256SUMS': manifest_sha,
                                         'android-profile.json': self.rows['android-profile.json']})
        self.node = 'c' * 32
        self.nodes = self.root / 'nodes.json'
        self.write(self.nodes, json.dumps({'nodes': [{'id': self.node, 'pool': ra.ANDROID_POOL}]}).encode())
        self.receipt = self.root / 'policy.json'
        self.plan = dict(android=dict(cycles=2, guest_profile_sha256=ra.sha_text(profile),
                                      candidate_manifest_sha256=manifest_sha),
                         node=dict(expected_node_id=self.node, artifact=dict(sha256=NODE_AGENT)),
                         artifacts={k: dict(sha256=v) for k, v in ra.expected_artifacts(NODE_AGENT).items()
                                    if k not in ('architecture', 'helper')},
                         guest_agent_sha256=AGENT, restore=True, service_plan={'plan_sha256': H('f')},
                         record_sha256=ra.ANDROID_RECORD_SHA, review_sha256=H('b'))
        # Exercise the registration boundary with the real local metadata parser.
        # Full service replay, including the Go verifier, has its own fixture suite.
        import release_n_lab02_install_v4 as v4
        self.review = stack.enter_context(patch.object(v4, 'review', return_value=self.plan))

    def repin_manifest(self, raw):
        self.write(self.meta / 'SHA256SUMS', raw)
        ra.ANDROID_CANDIDATE_PINS['SHA256SUMS'] = ra.sha_text(raw)

    def write(self, path, raw):
        path.write_bytes(raw)
        path.chmod(0o600)

    def invoke(self, command='specs-v4', refused=False, directory='out', extra=()):
        target = self.root / directory
        argv = [command, '--candidate-metadata', str(self.meta), '--out', str(target), '--tools', str(self.root),
                '--fixture', str(self.root / 'fixture'), '--plan-verifier', str(self.root / 'verifier'),
                '--approval-sha256', H('c'), '--replay-sha256', H('b'), *extra]
        if command == 'specs-v4':
            argv += ['--android-node', self.node, '--android-project', 'project', '--standalone-install',
                     '--nodes', str(self.nodes)]
        else:
            argv += ['--policy-receipt', str(self.receipt)]
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = ra.main(argv)
        if refused:
            self.assertEqual((code, out.getvalue(), target.exists()), (2, '', False))
            self.assertTrue(json.loads(err.getvalue())['refused'])
            return
        self.assertEqual(code, 0, err.getvalue())
        result = json.loads(out.getvalue())
        self.assertIs(result['applicable'], False)
        self.assertNotIn('commands', result)
        self.assertNotIn('next', result)
        self.assertEqual(result['review_sha256'], H('b'))
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o700)
        for path in target.iterdir():
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(ra.sha_text(path.read_bytes()), result['spec_sha256'][path.name])
        return result

    def test_bind_loose_replay_to_prior_archive_review(self):
        projected = dict(self.plan, android_archive_sha256=H('d'))
        del projected['review_sha256']
        digest = hashlib.sha256((json.dumps(projected, sort_keys=True, indent=2) + '\n').encode()).hexdigest()
        flags = ['--prior-archive-sha256', H('d'), '--prior-archive-review-sha256', digest]
        result = self.invoke(directory='archive-specs', extra=flags)
        policy = ra.read_json(self.root / 'archive-specs/artifact-policy.json')
        policy.update(id='policy', manifest_sha256=result['manifest_sha256'])
        self.write(self.receipt, json.dumps(policy).encode())
        self.invoke('template-v4', directory='archive-template', extra=flags)
        for call in self.review.call_args_list:
            self.assertIsNone(getattr(call.args[0], 'android_archive', None))
            self.assertEqual(call.args[0].replay_sha256, H('b'))
        for command in ('specs-v4', 'template-v4'):
            self.invoke(command, refused=True, extra=[flags[0], H('e'), *flags[2:]])
            self.invoke(command, refused=True, extra=flags[:-1] + [H('a')])
            with patch.dict(self.plan['service_plan'], plan_sha256=H('e')):
                self.invoke(command, refused=True, extra=flags)

    def test_prior_archive_requires_pair_and_loose_review(self):
        flags = ['--prior-archive-sha256', H('d'), '--prior-archive-review-sha256', H('e')]
        for command in ('specs-v4', 'template-v4'):
            for extra in (flags[:2], flags[2:], flags[:-1] + ['bad'], flags[:-1] + [H('0')]):
                self.invoke(command, refused=True, extra=extra)
        self.review.assert_not_called()
        self.plan['android_archive_sha256'] = H('d')
        self.invoke(refused=True)
        self.invoke(refused=True, extra=flags)

    def test_same_artifacts_from_another_record_refuse(self):
        self.plan['record_sha256'] = H('a')
        for command in ('specs-v4', 'template-v4'):
            self.invoke(command, refused=True)

    def test_replay_drives_specs_and_template_without_legacy_pins(self):
        self.assertTrue(install.missing_pins())
        for cycles in ra.CYCLES:
            self.plan['android']['cycles'] = cycles
            result = self.invoke(directory=str(cycles))
            self.assertEqual(result['cycles'], cycles)
            policy = ra.read_json(self.root / str(cycles) / 'artifact-policy.json')
            self.assertEqual(policy['artifacts'], ra.expected_artifacts(NODE_AGENT))
            self.assertEqual(result['manifest_sha256'], ra.manifest_sha256(policy['artifacts']))
            self.assertEqual(set(result['spec_sha256']), set(ra.SPEC_FILES))
        policy.update(id='policy', manifest_sha256=result['manifest_sha256'])
        self.write(self.receipt, json.dumps(policy).encode())
        self.invoke('template-v4')
        self.assertEqual(ra.read_json(self.root / 'out/android-template.json'), ra.template_spec('policy'))
        self.assertEqual(self.review.call_count, 3)
        for call in self.review.call_args_list:
            self.assertEqual(call.args[0].replay_sha256, H('b'))
            self.assertEqual(call.args[0].approval_sha256, H('c'))

    def test_rejects_missing_pins_or_changed_metadata_before_review(self):
        for initrd in ('', ra.PLACEHOLDER, INITRD + '\n'):
            with patched(ra, ANDROID_INITRD_SHA=initrd):
                self.invoke(refused=True)
                self.invoke('template-v4', refused=True)
        for name in ('SHA256SUMS', 'android-profile.json'):
            path = self.meta / name
            original = path.read_bytes()
            self.write(path, original + b'\n')
            self.invoke(refused=True)
            self.write(path, original)
        self.rows.pop('busybox')
        self.repin_manifest(''.join(f'{v}  {k}\n' for k, v in self.rows.items()).encode())
        self.invoke(refused=True)
        self.review.assert_not_called()

    def test_rejects_independently_repinned_manifest_with_identical_rows(self):
        result = self.invoke(directory='approved')
        policy = ra.read_json(self.root / 'approved/artifact-policy.json')
        policy.update(id='policy', manifest_sha256=result['manifest_sha256'])
        self.write(self.receipt, json.dumps(policy).encode())
        self.invoke('template-v4', directory='approved-template')

        # The candidate still passes its own pin and row checks. Only the
        # exact bytes approved by the earlier service replay have changed.
        path = self.meta / 'SHA256SUMS'
        reordered = b''.join(reversed(path.read_bytes().splitlines(keepends=True)))
        self.repin_manifest(reordered)
        self.assertNotEqual(ra.sha_text(reordered), self.plan['android']['candidate_manifest_sha256'])
        self.assertEqual(ra.candidate_rows_v4(self.meta), self.rows)
        self.invoke(refused=True)
        self.invoke('template-v4', refused=True)

    def test_template_rechecks_release_agent_and_initrd_after_policy_registration(self):
        result = self.invoke(directory='specs')
        policy = ra.read_json(self.root / 'specs/artifact-policy.json')
        policy.update(id='policy', manifest_sha256=result['manifest_sha256'])
        self.write(self.receipt, json.dumps(policy).encode())
        self.invoke('template-v4', directory='matched')

        # Keep the original valid receipt while only the replay changes.
        with patch.dict(self.plan, guest_agent_sha256=H('d')):
            self.invoke('template-v4', refused=True)
        with patch.dict(self.plan['artifacts'], initrd={'sha256': H('e')}):
            self.invoke('template-v4', refused=True)
        with patch.dict(self.plan['artifacts']):
            del self.plan['artifacts']['initrd']
            self.invoke('template-v4', refused=True)

    def test_rejects_cross_release_and_cross_node_inputs(self):
        for obj, key, wrong in [(self.plan, 'guest_agent_sha256', H('d')), (self.plan, 'restore', False),
                                (self.plan['node'], 'expected_node_id', 'b' * 32),
                                (self.plan['android'], 'guest_profile_sha256', self.rows['android-profile.json'])]:
            with patch.dict(obj, {key: wrong}):
                self.invoke(refused=True)
        for item in self.plan['artifacts'].values():
            with patch.dict(item, sha256=H('9')):
                self.invoke(refused=True)
        self.plan.pop('service_plan')
        self.invoke(refused=True)
        self.review.side_effect = fixtures.tool.Refused('replay changed')
        self.invoke(refused=True)

    def test_rejects_ambiguous_nodes_and_foreign_receipt(self):
        self.write(self.nodes, b'{"nodes":[],' + self.nodes.read_bytes()[1:])
        self.invoke(refused=True)
        foreign = ra.expected_artifacts(H('9'))
        self.write(self.receipt, json.dumps(dict(id='policy', pool=ra.ANDROID_POOL, artifacts=foreign,
                                                 manifest_sha256=ra.manifest_sha256(foreign))).encode())
        self.invoke('template-v4', refused=True)


class CandidateVerify(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name) / 'android-images'
        self.base.mkdir()
        self.dir = self.base / 'candidate-And0001x'
        self.dir.mkdir()
        (self.dir / 'SHA256SUMS').write_bytes(b'rows\n')
        self.rows = {'guest-agent': AGENT, 'busybox': ra.BUSYBOX_SHA, 'android-text-ime.apk': ra.TEXT_IME_SHA,
                     'root.ext4': ROOT_SHA, 'data.ext4': DATA_SHA, 'android-profile.json': PROFILE_SHA}
        self.calls = []

    def tearDown(self):
        self.tmp.cleanup()

    def validator(self, path, agent):
        self.calls.append((path, agent))
        return dict(self.rows), (path / 'SHA256SUMS').read_bytes()

    def verify(self, directory=None, agent=AGENT):
        with patched(ra, IMAGE_BASE=str(self.base)):
            return ra.candidate_verify(str(directory or self.dir), agent, self.validator)

    def test_candidate_validation_errors_are_json_refusals(self):
        args = ['candidate-verify', '--image-dir', str(self.dir), '--guest-agent-sha256', AGENT]
        for failure, reason in ((RuntimeError('Unexpected Android profile'), 'Unexpected Android profile'),
                                (RuntimeError('Unexpected disk geometry'), 'Unexpected disk geometry'),
                                (ValueError('bad JSON'), 'Invalid candidate metadata'),
                                (OSError('private path'), 'Cannot read Android candidate')):
            def reject(path, agent):
                raise failure

            out, err = io.StringIO(), io.StringIO()
            with self.subTest(failure=failure), patched(ra, IMAGE_BASE=str(self.base)), patched(apa, validate_candidate_manifest=reject):
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    code = ra.main(args)
                self.assertEqual((code, out.getvalue()), (2, ''))
                self.assertEqual(json.loads(err.getvalue()), {'command': 'candidate-verify', 'refused': reason})

    def test_candidate_receipt_requires_stable_manifest(self):
        # Tiny files stand in for the two disks. Change only the manifest
        # row order during disk hashing, preserving every parsed checksum.
        directory = self.dir.resolve()
        profile = apa.canonical(apa.PROFILE) + b'\n'
        rows = {name: H('8') for name in apa.FILES | apa.PROFILE_FILES}
        rows.update(self.rows)
        rows['android-profile.json'] = ra.sha_text(profile)
        for name in rows:
            (directory / name).write_bytes(profile if name == 'android-profile.json' else b'x')
        manifest = directory / 'SHA256SUMS'
        lines = [f'{rows[name]}  {name}\n'.encode() for name in sorted(rows)]
        original = b''.join(lines)
        manifest.write_bytes(original)

        def checksum(path):
            if path.name == 'root.ext4':
                manifest.write_bytes(b''.join(reversed(lines)))
            return rows[path.name]

        def owner_stat(path, **kwargs):
            fields = list(real_stat(path, **kwargs))
            fields[stat.ST_UID] = 0
            return os.stat_result(fields)

        real_stat = Path.stat
        with patched(ra, IMAGE_BASE=str(directory.parent)), patch.multiple(Path, stat=owner_stat, lstat=owner_stat), \
                patched(apa, IMAGE_BASE=directory.parent, GEOMETRY={'root.ext4': 1, 'data.ext4': 1},
                        private_read=lambda p, bound: p.read_bytes(), digest=lambda p: rows[p.name]):
            result = ra.candidate_verify(directory, AGENT)
            self.assertEqual(result['pins']['SHA256SUMS'], ra.sha_text(original))
            with patched(apa, digest=checksum), self.assertRaisesRegex(ra.Refused, 'manifest changed'):
                ra.candidate_verify(directory, AGENT)

    def test_pins_block(self):
        out = self.verify()
        self.assertEqual(self.calls, [(self.dir, AGENT)])
        self.assertEqual(dict(out['pins']), {'root.ext4': ROOT_SHA, 'data.ext4': DATA_SHA, 'android-profile.json': PROFILE_SHA,
                                             'SHA256SUMS': hashlib.sha256(b'rows\n').hexdigest()})
        self.assertEqual(list(out['pins']), list(ra.ANDROID_PIN_NAMES))
        self.assertEqual((out['candidate'], out['qualified'], out['kernel_sha256']), ('candidate-And0001x', False, ra.KERNEL_SHA))

    def test_refusals(self):
        for directory, message in ((self.base.parent / 'candidate-And0001x', 'candidate must be'),
                                   (self.base / 'cand-And0001x', 'candidate must be'),
                                   (self.base / 'candidate-328cMHLe', 'predates release N')):
            with self.assertRaisesRegex(ra.Refused, message):
                self.verify(directory)
        with self.assertRaisesRegex(ra.Refused, 'SHA-256 malformed'):
            self.verify(agent='x')
        self.assertEqual(self.calls, [])
        for key, value, message in (('guest-agent', H('0'), "guest agent is not release N"), ('busybox', None, 'BusyBox'),
                                    ('android-text-ime.apk', H('0'), 'text IME'), ('root.ext4', 'x', 'pins malformed')):
            saved = dict(self.rows)
            if value is None:
                self.rows.pop(key)
            else:
                self.rows[key] = value
            with self.assertRaisesRegex(ra.Refused, message):
                self.verify()
            self.rows = saved


class Cli(unittest.TestCase):
    def run_main(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = ra.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_mutating_steps_refuse_with_exit_2_while_unpinned(self):
        with tempfile.TemporaryDirectory() as d:
            nodes = Path(d, 'nodes.json')
            nodes.write_text(json.dumps({'nodes': [{'id': 'n1', 'pool': 'lab-android'}, {'id': 'n2', 'pool': 'lab'}]}))
            code, out, err = self.run_main(['specs', '--out', d + '/s', '--cycles', '2', '--day', '20261201',
                                            '--android-node', 'n1', '--linux-node', 'n2', '--android-project', 'p1',
                                            '--linux-project', 'p2', '--nodes', str(nodes)])
            self.assertEqual((code, out), (2, ''))
            self.assertEqual(json.loads(err)['command'], 'specs')
            self.assertIn('pins not filled', json.loads(err)['refused'])
            code, out, err = self.run_main(['specs', '--out', d + '/s', '--cycles', '2', '--day', '20261201',
                                            '--android-node', 'n1', '--android-project', 'p1', '--standalone-install',
                                            '--nodes', str(nodes)])
            self.assertEqual(code, 2)
            self.assertIn('serves nodes outside lab-android: n2', json.loads(err)['refused'])
            nodes.write_text(json.dumps({'nodes': [{'id': 'n1', 'pool': 'lab-android'}]}))
            for extra in ([], ['--standalone-install']):
                code, out, err = self.run_main(['specs', '--out', d + '/s', '--cycles', '2', '--day', '20261201',
                                                '--android-node', 'n1', '--android-project', 'p1',
                                                '--nodes', str(nodes)] + extra)
                self.assertEqual(code, 2)
                self.assertIn('standalone-install' if not extra else 'pins not filled', json.loads(err)['refused'])
            self.assertIn('pins not filled', json.loads(err)['refused'])
            self.assertFalse(Path(d, 's').exists())
            Path(d, 'r.json').write_text('{}')
            code, out, err = self.run_main(['template', '--day', '20261201', '--policy-receipt', d + '/r.json', '--out', d + '/t'])
            self.assertEqual(code, 2)
            self.assertFalse(Path(d, 't').exists())

    def test_a_subcommand_is_required(self):
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as raised:
                ra.main([])
        self.assertEqual(raised.exception.code, 2)

    def test_check_templates_cli(self):
        with tempfile.TemporaryDirectory() as d:
            spec = json.loads(json.dumps(ra.template_spec('pol_1')))
            body = {'can_manage': True, 'templates': [{'id': 't', 'spec': spec, 'android_actions': True, 'android': {
                'limitations': {'raw_adb': False, 'adb_exposure': 'guest_loopback_only', 'runtime_acceptance': 'pending'}}}]}
            Path(d, 'templates.json').write_text(json.dumps(body))
            code, out, err = self.run_main(['check-templates', '--templates', d + '/templates.json', '--policy-id', 'pol_1'])
            self.assertEqual((code, err), (0, ''))
            self.assertEqual(json.loads(out)['template_id'], 't')
            code, out, err = self.run_main(['check-templates', '--templates', d + '/templates.json', '--policy-id', 'pol_2'])
            self.assertEqual(code, 2)


if __name__ == '__main__':
    unittest.main()
