"""Offline control-plane installation replay with synthetic release-N evidence."""
import contextlib
import copy
import io
import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

LAB = Path(__file__).resolve().parent
sys.path.insert(0, str(LAB))
import release_n_cp_replay as tool  # noqa: E402
import release_n_lab02_install_v4 as installer  # noqa: E402
import test_release_n_build as fixtures  # noqa: E402


def encoded(obj):
    return fixtures.tool.record_text(obj).encode()


def write(path, raw):
    path.write_bytes(raw)
    path.chmod(0o600)
    return fixtures.sha(raw)


class ControlPlaneReplay(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        cfg, host = stack.enter_context(fixtures.setup())
        record = fixtures.tool.build(cfg, host)
        pin = fixtures.sha(encoded(record))
        checked = fixtures.tool.check_release(cfg, host, pin)
        self.plan = installer.layout(checked, dict(record_sha256=pin, restore=False,
                                     guest_agent_sha256='a'*64, artifacts={}), dict(expected_node_id='c'*32))
        self.plan['approval_sha256'] = 'b'*64
        self.directory = cfg.tools.resolve() / 'input'
        self.directory.mkdir(mode=0o700)
        self.review = fixtures.sha(encoded(self.plan))
        write(self.directory / 'installer.json', encoded(dict(self.plan, review_sha256=self.review)))
        cp = self.plan['control_plane']
        self.files = []
        for i, name in enumerate(('control-plane', 'control-plane-recovery', 'shapebox')):
            path = '/opt/shapebox/bin/' + name
            self.files.append(dict(path=path, sha256=cp['binaries'][path], uid=0, gid=0, mode=0o755,
                                   device=10, inode=100+i, nlink=1, kind='regular'))
        self.files.append(dict(path='/etc/systemd/system/shapebox-control-plane.service',
                               sha256=cp['packaging_sha256'][cp['unit']], uid=0, gid=0, mode=0o644,
                               device=11, inode=100, nlink=1, kind='regular'))
        self.state = dict(review_sha256=self.review, machine_id_hash='d'*64, config_sha256='e'*64,
                          account=dict(name='shapebox-cp', group='shapebox-cp', uid=61003, gid=61003,
                                       home='/nonexistent', shell='/usr/sbin/nologin'), files=self.files)
        self.inputs(self.state)

    def inputs(self, journal, observed=None):
        self.journal = write(self.directory / 'journal.json', encoded(journal))
        observation = journal if observed is None else observed
        if isinstance(observation, dict) and isinstance(observation.get('files'), list):
            present = [f.get('path') for f in observation['files']]
            missing = [f['path'] for f in self.files if f['path'] not in present]
            observation = {'absent': missing, **observation}
        self.observed = write(self.directory / 'observed.json', encoded(observation))

    def check(self, accepted=False, *, review=None, journal=None, observed=None, replay=None, previous=None):
        argv = ['--fixture', str(self.directory), '--review-sha256', review or self.review,
                '--journal-sha256', journal or self.journal, '--observed-sha256', observed or self.observed]
        if previous is not None:
            argv.extend(['--previous-journal-sha256', previous])
        if replay is not None:
            argv.extend(['--replay-sha256', replay])
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                patch('subprocess.Popen', side_effect=AssertionError('unexpected command')):
            result = tool.main(argv)
        if accepted:
            self.assertEqual((result, err.getvalue()), (0, ''))
            return json.loads(out.getvalue())
        self.assertEqual((result, out.getvalue()), (2, ''))
        self.assertEqual(err.getvalue(), 'offline control-plane replay refused\n')

    def test_step_continuity(self):
        for old in range(5):
            pin = write(self.directory / 'previous.json', encoded(dict(self.state, files=self.files[:old])))
            for new in range(5):
                with self.subTest(old=old, new=new):
                    self.inputs(dict(self.state, files=self.files[:new]))
                    if new not in (old, old + 1):
                        self.check(previous=pin)
                        continue
                    result = self.check(True, previous=pin)
                    self.assertEqual(result['previous_completed'], old)
                    self.assertEqual(result['previous_journal_sha256'], pin)
                    self.assertEqual(result['completed'], new)
                    self.assertEqual(self.check(True, previous=pin, replay=result['replay_sha256']), result)

    def test_previous_identity_and_pin(self):
        path = self.directory / 'previous.json'
        self.check(previous=self.journal)
        original = self.check(True)['replay_sha256']
        pin = write(path, encoded(self.state))
        self.check()
        self.check(previous='0'*64)
        self.check(previous=pin, replay=original)
        for key in ('machine_id_hash', 'config_sha256', 'review_sha256'):
            self.check(previous=write(path, encoded(dict(self.state, **{key: 'f'*64}))))
        for item, key, value in (('account', 'uid', 61004), ('files', 'inode', 999),
                                 ('files', 'device', 12), ('files', 'uid', False)):
            prior = copy.deepcopy(self.state)
            target = prior[item] if item == 'account' else prior[item][0]
            target[key] = value
            self.check(previous=write(path, encoded(prior)))

    def test_every_prefix_and_replay(self):
        for count in range(len(self.files)+1):
            with self.subTest(count=count):
                files = self.files[:count]
                self.inputs(dict(self.state, files=files), dict(self.state, files=files[::-1]))
                before = {p: p.read_bytes() for p in self.directory.iterdir()}
                result = self.check(True)
                self.assertIs(result['applicable'], False)
                self.assertIs(type(result['completed']), int)
                self.assertEqual(result['completed'], count)
                self.assertEqual(result['next_path'], self.files[count]['path'] if count < len(self.files) else None)
                self.assertEqual(result['review_sha256'], self.review)
                self.assertEqual(result['journal_sha256'], self.journal)
                self.assertEqual(result['observed_sha256'], self.observed)
                body = {key: value for key, value in result.items() if key != 'replay_sha256'}
                self.assertEqual(result['replay_sha256'], fixtures.sha(encoded(body)))
                self.assertEqual(self.check(True, replay=result['replay_sha256']), result)
                self.assertEqual({p: p.read_bytes() for p in self.directory.iterdir()}, before)

    def test_independent_pins_and_review_binding(self):
        for key in ('review', 'journal', 'observed', 'replay'):
            with self.subTest(key=key):
                self.check(**{key: '0'*64})
        wrong = dict(self.state, review_sha256='1'*64)
        for journal, observed in ((wrong, self.state), (self.state, wrong), (wrong, wrong)):
            self.inputs(journal, observed)
            self.check()
        self.inputs(self.state)
        write(self.directory / 'installer.json', encoded(dict(self.plan, archive_sha256='9'*64,
                                                             review_sha256=self.review)))
        self.check()

    def test_unexpected_sysusers_even_with_matching_review(self):
        plan = copy.deepcopy(self.plan)
        plan['control_plane']['sysusers'] = 'share/sysusers.d/other.conf'
        review = fixtures.sha(encoded(plan))
        write(self.directory / 'installer.json', encoded(dict(plan, review_sha256=review)))
        self.inputs(dict(self.state, review_sha256=review))
        self.check(review=review)

    def test_account_fallback_and_replay_drift(self):
        old = self.check(True)['replay_sha256']
        for uid, gid in ((997, 998), (1, 4294967294)):
            with self.subTest(uid=uid, gid=gid):
                changed = dict(self.state, account=dict(self.state['account'], uid=uid, gid=gid))
                self.inputs(changed)
                self.check(True)
                self.check(replay=old)
        for key in ('name', 'group', 'home', 'shell'):
            self.inputs(dict(self.state, account=dict(self.state['account'], **{key: 'private-marker'})))
            self.check()
        for key in ('uid', 'gid'):
            for value in (0, -1, True, 65534, 65535, 4294967295, 4294967296, '61003'):
                with self.subTest(key=key, value=value):
                    self.inputs(dict(self.state, account=dict(self.state['account'], **{key: value})))
                    self.check()

    def test_changed_observation(self):
        for key in ('machine_id_hash', 'config_sha256'):
            self.inputs(self.state, dict(self.state, **{key: '7'*64}))
            self.check()
        for key in ('uid', 'gid'):
            account = dict(self.state['account'], **{key: 996})
            self.inputs(self.state, dict(self.state, account=account))
            self.check()
        for key in ('device', 'inode'):
            changed = copy.deepcopy(self.state)
            changed['files'][0][key] += 500
            self.inputs(self.state, changed)
            self.check()

    def test_explicit_absence(self):
        partial = dict(self.state, files=self.files[:3])
        unit = self.files[-1]['path']
        self.inputs(partial)
        self.check(observed=write(self.directory / 'observed.json', encoded(partial)))
        for absent in ([], [unit, unit], [unit, self.files[0]['path']], ['/unknown'], unit, [None]):
            self.inputs(partial, dict(partial, absent=absent))
            self.check()

    def test_only_journaled_files_may_be_present(self):
        for count in range(len(self.files)):
            prefix = dict(self.state, files=self.files[:count])
            longer = dict(self.state, files=self.files[:count+1])
            with self.subTest(count=count):
                self.inputs(prefix, longer)
                self.check()
                self.inputs(longer, prefix)
                self.check()
        for files in (self.files[1:], self.files[::-1], self.files[:1]+self.files[2:], self.files[:1]*2, self.files*2):
            self.inputs(dict(self.state, files=files))
            self.check()
        self.inputs(dict(self.state, files=self.files[:1]), dict(self.state, files=self.files[:1]*2))
        self.check()

    def test_rehashed_file_substitutions(self):
        for key, value in [('kind', 'symlink'), ('mode', 0o644), ('mode', '0755'), ('nlink', 2),
                           ('nlink', True), ('uid', 1), ('gid', 1), ('uid', False), ('gid', False),
                           ('device', 0), ('inode', -1), ('inode', True), ('inode', 1 << 64), ('sha256', 'f'*64),
                           ('path', '/opt/shapebox/bin/./control-plane'), ('unknown', 'private-marker')]:
            with self.subTest(key=key, value=value):
                changed = copy.deepcopy(self.state)
                changed['files'][0][key] = value
                self.inputs(changed)
                self.check()
        for key, value in [('mode', 0o755), ('sha256', 'f'*64), ('device', self.files[0]['device'])]:
            # The unit already has the first binary's inode on a different device.
            changed = copy.deepcopy(self.state)
            changed['files'][-1][key] = value
            self.inputs(changed)
            self.check()

    def test_malformed_and_incomplete_inputs(self):
        for value in (None, [], 'private-marker', {}, dict(self.state, extra=True),
                      dict(self.state, machine_id_hash='z'*64), dict(self.state, config_sha256='f'*63),
                      dict(self.state, account=dict(self.state['account'], extra=True)),
                      dict(self.state, files={})):
            self.inputs(value)
            self.check()
        for section in ((), ('account',), ('files', 0)):
            obj = self.state
            for index in section:
                obj = obj[index]
            for key in obj:
                with self.subTest(section=section, key=key):
                    changed = copy.deepcopy(self.state)
                    target = changed
                    for index in section:
                        target = target[index]
                    del target[key]
                    self.inputs(changed)
                    self.check()
        data = encoded(self.state)
        for raw in (b'{', b'{"machine_id_hash":"private-marker",' + data[1:],
                    data.replace(b'"uid": 0', b'"uid": 0.0'), data.replace(b'"uid": 0', b'"uid": -0'),
                    data + b' '*65536):
            self.check(journal=write(self.directory / 'journal.json', raw))

    def test_private_input_set(self):
        self.directory.chmod(0o755)
        self.check()
        self.directory.chmod(0o700)
        for path in self.directory.iterdir():
            path.chmod(0o644)
            self.check()
            path.chmod(0o400)
        self.check(True)
        extra = self.directory / 'private-marker'
        extra.touch()
        self.check()
        extra.unlink()
        observed = self.directory / 'observed.json'
        linked = self.directory.parent / 'linked'
        os.link(observed, linked)
        self.check()
        observed.unlink()
        self.check()
        observed.symlink_to(linked)
        self.check()


if __name__ == '__main__':
    unittest.main()
