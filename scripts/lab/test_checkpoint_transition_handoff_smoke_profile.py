"""T36 (docs/renewal-smoke-probe-retry.md, section 5.4): the checkpoint-
transition handoff can neither enable nor disable the allow-probe retry
opt-in, and it never pairs a new helper with an old node agent.

- load_config pins smoke-profile.json among the configuration pins and
  refuses it when its bytes changed (for example, the opt-in added);
- the configuration has no field for a target smoke profile;
- both units must move to the same target executable, and nothing else in
  them may change;
- run() writes only the two units and the preflight, never the profile.

Standard library only; run from scripts/lab with `python3 -m unittest`.
"""

import ast
import copy
import hashlib
import inspect
import json
import unittest
from unittest.mock import patch

import checkpoint_transition_handoff as handoff

SOURCE_SHA = 'a' * 64
TARGET_SHA = 'b' * 64
SOURCE = '/opt/agents-cloud-services/releases/' + SOURCE_SHA + '/node-agent'
TARGET = '/opt/agents-cloud-services/releases/' + TARGET_SHA + '/node-agent'
CONFIG = '/etc/agents-cloud-services'


class Pinned:
    """What pin_file returns: a pinned path whose bytes were verified."""

    def __init__(self, path, raw):
        self.path, self.raw = path, raw

    def read_bytes(self):
        return self.raw

    def read_text(self):
        return self.raw.decode()

    def __str__(self):
        return self.path

    def __eq__(self, other):
        return str(self) == str(other)

    def __hash__(self):
        return hash(self.path)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def unit(name, executable):
    return ('[Unit]\nDescription=' + name + '\n[Service]\nRestart=on-failure\nExecStart=' + executable + (' run\n' if 'node' in name else ' helper\n')).encode()


class Fixture:
    def __init__(self):
        profile = {'version': 1, 'cgroup_root': '/sys/fs/cgroup/system.slice/agents-cloud-helper.service', 'restricted_network': True}
        preflight = {'version': 1, 'artifacts': [{'kind': 'node-agent', 'path': SOURCE, 'sha256': SOURCE_SHA}]}
        target_preflight = copy.deepcopy(preflight)
        target_preflight['artifacts'][0].update(path=TARGET, sha256=TARGET_SHA)
        self.files = {
            SOURCE: b'installed node-agent', TARGET: b'target node-agent',
            CONFIG + '/helper.json': json.dumps({'smoke_profile_file': CONFIG + '/smoke-profile.json', 'runtime_trust_file': CONFIG + '/runtime-trust.json', 'resource_policy': {'version': 1}, 'runtime_capacity': {'version': 1}}).encode(),
            CONFIG + '/node.json': b'{}', CONFIG + '/preflight.json': json.dumps(preflight).encode(),
            CONFIG + '/smoke-profile.json': json.dumps(profile).encode(), CONFIG + '/runtime-trust.json': b'{}',
            '/stage/target-preflight.json': json.dumps(target_preflight).encode(),
            '/var/lib/agents-cloud/service-install/journal.json': b'{}',
        }
        for name in handoff.UNITS:
            self.files['/etc/systemd/system/' + name] = unit(name, SOURCE)
            self.files['/stage/' + name] = unit(name, TARGET)
        pin = lambda path: {'path': path, 'sha256': sha(self.files[path])}
        self.config = {
            'version': 1, 'scope': 'isolated_m5_same_boot_binary_handoff', 'boot_id': '01234567-89ab-cdef-0123-456789abcdef',
            'installed_binary': {'path': SOURCE, 'sha256': SOURCE_SHA}, 'target_binary': {'path': TARGET, 'sha256': TARGET_SHA},
            'units': {name: pin('/etc/systemd/system/' + name) for name in handoff.UNITS},
            'target_units': {name: pin('/stage/' + name) for name in handoff.UNITS},
            'target_preflight': pin('/stage/target-preflight.json'),
            'configs': [pin(CONFIG + '/' + name) for name in ('helper.json', 'node.json', 'preflight.json', 'smoke-profile.json', 'runtime-trust.json')],
            'installer_journal': pin('/var/lib/agents-cloud/service-install/journal.json'),
            'deadline_seconds': 120,
        }
        self.digests = {SOURCE: SOURCE_SHA, TARGET: TARGET_SHA}

    def pin_file(self, pin, executable=False):
        handoff.require(type(pin) is dict and set(pin) == {'path', 'sha256'}, 'Invalid handoff pin')
        raw = self.files[pin['path']]
        actual = self.digests.get(pin['path']) if executable else sha(raw)
        handoff.require(actual == pin['sha256'], 'Handoff input changed')
        return Pinned(pin['path'], raw)

    def load(self):
        with patch.object(handoff, 'protected_chain', lambda directory: None), \
                patch.object(handoff, 'read_json', lambda path: copy.deepcopy(self.config)), \
                patch.object(handoff, 'pin_file', self.pin_file):
            return handoff.load_config('/etc/agents-cloud-handoff/config.json')


class SmokeProfilePinTests(unittest.TestCase):
    def test_fixture_loads(self):
        self.assertEqual(Fixture().load()['target_binary']['sha256'], TARGET_SHA)

    def test_changed_smoke_profile_is_refused(self):
        for change in ({'qualification_allow_probe_retry': True}, {'restricted_network': False}):
            f = Fixture()
            profile = json.loads(f.files[CONFIG + '/smoke-profile.json'])
            profile.update(change)
            f.files[CONFIG + '/smoke-profile.json'] = json.dumps(profile).encode()
            with self.assertRaisesRegex(RuntimeError, 'Handoff input changed'):
                f.load()

    def test_smoke_profile_pin_is_required(self):
        f = Fixture()
        f.files[CONFIG + '/other.json'] = b'{}'
        f.config['configs'] = [p for p in f.config['configs'] if not p['path'].endswith('/smoke-profile.json')] + [{'path': CONFIG + '/other.json', 'sha256': sha(b'{}')}]
        with self.assertRaisesRegex(RuntimeError, 'Complete installed runtime configuration pins required'):
            f.load()

    def test_no_target_smoke_profile_field(self):
        f = Fixture()
        f.config['target_smoke_profile'] = f.config['target_preflight']
        with self.assertRaisesRegex(RuntimeError, 'Unexpected handoff configuration'):
            f.load()

    def test_both_units_move_to_the_same_target_executable(self):
        # Only the helper moves: the node unit would keep the old agent.
        f = Fixture()
        node = handoff.UNITS[0]
        f.files['/stage/' + node] = unit(node, SOURCE)
        f.config['target_units'][node] = {'path': '/stage/' + node, 'sha256': sha(f.files['/stage/' + node])}
        with self.assertRaisesRegex(RuntimeError, 'Target unit changes more than the pinned executable'):
            f.load()
        # The units move to two different executables.
        f = Fixture()
        helper = handoff.UNITS[1]
        other = '/opt/agents-cloud-services/releases/' + 'c' * 64 + '/node-agent'
        f.files['/stage/' + helper] = unit(helper, other)
        f.config['target_units'][helper] = {'path': '/stage/' + helper, 'sha256': sha(f.files['/stage/' + helper])}
        with self.assertRaisesRegex(RuntimeError, 'Target unit changes more than the pinned executable'):
            f.load()
        # A unit set without both units.
        f = Fixture()
        del f.config['target_units'][helper]
        with self.assertRaisesRegex(RuntimeError, 'Exact target unit pins required'):
            f.load()

    def test_run_writes_only_units_and_preflight(self):
        tree = ast.parse(inspect.getsource(handoff.Handoff.run).lstrip())
        changes = [n.value for n in ast.walk(tree) if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'changes' for t in n.targets)]
        self.assertEqual(len(changes), 1)
        text = ast.unparse(changes[0])
        self.assertIn("c['units'][n]['path']: c['target_units'][n] for n in UNITS", text)
        self.assertIn("'/etc/agents-cloud-services/preflight.json': c['target_preflight']", text)
        self.assertNotIn('smoke-profile', text)
        # The profile is named only where load_config reads and pins it.
        module = inspect.getsource(handoff)
        load = inspect.getsource(handoff.load_config)
        self.assertEqual(module.count('smoke-profile'), load.count('smoke-profile'))


if __name__ == '__main__':
    unittest.main()
