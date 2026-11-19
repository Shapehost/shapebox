"""Mac-side tests of the M5 delivery and handoff payloads (G7) and their wrappers.

  /usr/bin/python3 -B -m unittest discover -s scripts/lab -p test_m5_delivery_payloads.py

Runs under /bin/bash 3.2 and /usr/bin/python3 3.9, no root, no network. The lab02
payloads cannot run here; these tests prove that each one refuses every missing,
malformed or misplaced prepended value (and every wrong go-ahead token) by name
before anything else, that well-formed values reach only the root/host check,
and that both wrappers are their own import closure, so `python3 -I` runs them
from a sealed directory. Their real-systemd behaviour is in
test_m5_delivery_systemd.py (run_m5_delivery_systemd.sh).
"""
import ast
import itertools
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

LAB = Path(__file__).resolve().parent
ROOT = LAB.parents[1]
PAYLOADS = LAB / 'm5_lab02'
BASH = '/bin/bash'
H8 = '0123abcd'
SHA = H8 + 'c' * 56
H32, H64 = 'b' * 32, 'd' * 64
OURS = ('delivery-stage.sh', 'deliver.sh', 'handoff-stage.sh', 'handoff-run.sh')
HOST = ('refused: run as root', 'refused: not lab02 (hostname)')
BAD = ['', 'X', H8 + '0', H64[:63], 'A' * 64, '0123abcd x', '../0123ab', '2026112', '20261120;id', "a'b", 'Other', 'b' * 31 + '.']

DELIVER = dict(TOOL8=H8, DAY='20261120', TOOL_SHA=SHA, WORK='retire', MODE='deliver', NODE_SHA=H64, NODE_UNIT_SHA=H64)
# Every command and phase the payload admits, with its selectors and its go-ahead token.
STEPS = [
    ('checkpoint-recovery-deliver', dict(PHASE='resume-retirement', OPERATION=H32, COMMAND_SHA=H64), 'h6b'),
    ('checkpoint-recovery-deliver', dict(PHASE='resume-disposal', OPERATION=H32, COMMAND_SHA=H64), 'h6c'),
    ('checkpoint-transition-evidence', dict(INPUT='selectors.json'), 'h6e'),
    ('checkpoint-transition-accept', dict(PREPARATION=H32, EVIDENCE_SHA=H64), 'h6e'),
    ('checkpoint-transition-resume', dict(CHECKPOINT=H32, COMMAND_SHA=H64), 'h6e'),
    ('checkpoint-transition-deliver', dict(PHASE='transition-collect', OPERATION=H32, COMMAND_SHA=H64), 'h6f'),
    ('checkpoint-transition-deliver', dict(PHASE='transition-cleanup', OPERATION=H32, COMMAND_SHA=H64), 'h6g'),
] + [('checkpoint-transition-deliver', dict(PHASE=p, OPERATION=H32, COMMAND_SHA=H64), 'settle')
     for p in ('transition-observation', 'transition-ambiguous', 'transition-terminal', 'transition-disposal',
               'transition-ambiguous-disposal', 'transition-predecessor-disposal')] + [
    ('ordinary-resume-recovery-deliver', dict(OPERATION=H32, COMMAND_SHA=H64), 'settle')]
SELECTORS = dict(PHASE='resume-retirement', OPERATION=H32, COMMAND_SHA=H64, INPUT='selectors.json',
                 PREPARATION=H32, EVIDENCE_SHA=H64, CHECKPOINT=H32)
GATES = ('h6a', 'h6b', 'h6c', 'h6d', 'h6e', 'h6f', 'h6g', 'h6h', 'settle', 'recover', 'go', '')

VALID = {
    'delivery-stage.sh': [dict(TOOL8=H8, DAY='20261120', WHAT='dir'), dict(TOOL8=H8, DAY='20261120', WHAT='seal', TOOL_SHA=SHA)],
    'deliver.sh': [dict(DELIVER, COMMAND=c, GATE=g, **s) for c, s, g in STEPS] + [
        dict(TOOL8=H8, DAY='20261120', TOOL_SHA=SHA, WORK='retire', MODE='recover', GATE='recover')],
    'handoff-stage.sh': [dict(TOOL8=H8, DAY='20261120', WHAT='dir'),
                         dict(TOOL8=H8, DAY='20261120', WHAT='seal', TOOL_SHA=SHA, HELPER_A='e' * 64, HELPER_B='f' * 64,
                              REL_T='89abcdef', DAY_T='20261121')],
    'handoff-run.sh': [dict(TOOL8=H8, DAY='20261120', TOOL_SHA=SHA, CONFIG_SHA=H64, WORK='handoff', MODE='run', GATE='h6d'),
                       dict(TOOL8=H8, DAY='20261120', TOOL_SHA=SHA, CONFIG_SHA=H64, WORK='handoff', MODE='recover', GATE='recover')],
}


def send(name, values):
    """As the QGA runner does (bash -c), with the assignment lines prepended."""
    header = ''.join("%s='%s'\n" % (k, v.replace("'", "'\\''")) for k, v in values.items())
    env = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': tempfile.gettempdir(), 'LC_ALL': 'C'}
    return subprocess.run([BASH, '-c', header + (PAYLOADS / name).read_text()], capture_output=True, text=True,
                          timeout=30, env=env)


class PayloadValues(unittest.TestCase):
    def assert_refused(self, result, key, context):
        self.assertEqual(result.returncode, 2, (context, result.stdout, result.stderr))
        self.assertEqual(result.stdout.count('\n'), 1, (context, result.stdout))
        self.assertEqual(result.stderr, '', context)
        self.assertRegex(result.stdout, r'^refused: .*\b%s\b' % key, context)

    def test_payloads_parse_under_bash_3_2(self):
        version = subprocess.run([BASH, '-c', 'echo $BASH_VERSION'], capture_output=True, text=True).stdout
        self.assertTrue(version.startswith('3.2'), version)
        for name in OURS:
            self.assertTrue((PAYLOADS / name).exists(), name)
            result = subprocess.run([BASH, '-n', str(PAYLOADS / name)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, name + result.stderr)

    def test_missing_values_refuse_before_anything(self):
        for name in OURS:
            result = send(name, {})
            self.assertEqual(result.returncode, 2, name)
            self.assertEqual(result.stdout.count('\n'), 1, name + result.stdout)
            self.assertTrue(result.stdout.startswith('refused: '), name + result.stdout)

    def test_well_formed_values_reach_only_the_identity_check(self):
        for name, cases in VALID.items():
            for values in cases:
                result = send(name, values)
                self.assertEqual(result.returncode, 2, (name, values))
                self.assertIn(result.stdout.strip(), HOST, (name, values, result.stdout))

    def test_each_missing_value_is_refused_by_name(self):
        for name, cases in VALID.items():
            for values in cases:
                for key in values:
                    reduced = {k: v for k, v in values.items() if k != key}
                    result = send(name, reduced)
                    self.assertEqual(result.returncode, 2, (name, key))
                    self.assertNotIn(result.stdout.strip(), HOST, (name, key, values))

    def test_each_malformed_value_is_refused_by_name(self):
        for name, cases in VALID.items():
            for values in cases:
                for key in values:
                    for bad in BAD:
                        if bad == values[key]:
                            continue
                        result = send(name, dict(values, **{key: bad}))
                        self.assertEqual(result.returncode, 2, (name, key, bad, result.stdout))
                        self.assertNotIn(result.stdout.strip(), HOST, (name, key, bad))
                        self.assertTrue(result.stdout.startswith('refused: '), (name, key, bad))

    def test_tool_and_config_pins_bind_the_prefix(self):
        for name, cases in VALID.items():
            for values in cases:
                if 'TOOL_SHA' in values:
                    result = send(name, dict(values, TOOL_SHA='9' * 64))
                    self.assertEqual(result.stdout.strip(), 'refused: TOOL_SHA must start with TOOL8', name)

    def test_every_step_requires_exactly_its_go_ahead_token(self):
        for command, selectors, gate in STEPS:
            for other in GATES:
                values = dict(DELIVER, COMMAND=command, GATE=other, **selectors)
                result = send('deliver.sh', values)
                if other == gate:
                    self.assertIn(result.stdout.strip(), HOST, (command, selectors, other))
                else:
                    self.assert_refused(result, 'GATE', (command, selectors, other))
                    self.assertIn('must be prepended as ' + gate, result.stdout)
        for mode, gate in (('run', 'h6d'), ('recover', 'recover')):
            for other in GATES:
                values = dict(VALID['handoff-run.sh'][0], MODE=mode, GATE=other)
                result = send('handoff-run.sh', values)
                if other == gate:
                    self.assertIn(result.stdout.strip(), HOST, (mode, other))
                else:
                    self.assert_refused(result, 'GATE', (mode, other))
        for other in GATES:
            values = dict(VALID['deliver.sh'][-1], GATE=other)
            result = send('deliver.sh', values)
            if other != 'recover':
                self.assert_refused(result, 'GATE', ('recover', other))

    def test_selectors_a_command_does_not_take_are_refused(self):
        for command, selectors, gate in STEPS:
            for key, value in SELECTORS.items():
                if key in selectors:
                    continue
                values = dict(DELIVER, COMMAND=command, GATE=gate, **selectors)
                values[key] = value
                self.assert_refused(send('deliver.sh', values), key, (command, key))
        recover = VALID['deliver.sh'][-1]
        for key, value in dict(SELECTORS, NODE_SHA=H64, NODE_UNIT_SHA=H64, COMMAND='checkpoint-transition-accept').items():
            self.assert_refused(send('deliver.sh', dict(recover, **{key: value})), key, ('recover', key))
        for key in ('TOOL_SHA', 'HELPER_A', 'HELPER_B', 'REL_T', 'DAY_T'):
            values = dict(VALID['handoff-stage.sh'][0], **{key: VALID['handoff-stage.sh'][1][key]})
            self.assert_refused(send('handoff-stage.sh', values), key, key)
        self.assert_refused(send('delivery-stage.sh', dict(VALID['delivery-stage.sh'][0], TOOL_SHA=SHA)), 'TOOL_SHA', 'dir')

    def test_commands_and_phases_outside_the_allowlist_are_refused(self):
        for command in ('run', 'checkpoint-transition-prepare', 'checkpoint-recovery-deliver --force', 'helper'):
            result = send('deliver.sh', dict(DELIVER, COMMAND=command, GATE='h6b', PHASE='resume-retirement',
                                             OPERATION=H32, COMMAND_SHA=H64))
            self.assert_refused(result, 'COMMAND', command)
        for command, phase in (('checkpoint-recovery-deliver', 'transition-collect'),
                               ('checkpoint-transition-deliver', 'resume-retirement'),
                               ('checkpoint-transition-deliver', 'start')):
            result = send('deliver.sh', dict(DELIVER, COMMAND=command, GATE='h6f', PHASE=phase, OPERATION=H32, COMMAND_SHA=H64))
            self.assert_refused(result, 'PHASE', (command, phase))
        self.assert_refused(send('handoff-stage.sh', dict(VALID['handoff-stage.sh'][1], HELPER_B='e' * 64)), 'HELPER_B', 'same')

    def test_every_payload_checks_root_hostname_and_uuid_after_the_values(self):
        for name in OURS:
            text = (PAYLOADS / name).read_text()
            root = text.index("[ \"$(id -u)\" = 0 ] || refuse 'run as root'")
            self.assertIn('= agents-cloud-m0-02 ]', text, name)
            self.assertIn('= cb9d447f-5fc1-4e42-9358-4db0d7925d83 ]', text, name)
            for action in ('mkdir', 'chown', 'chmod', 'python3', 'systemctl', 'sha256sum', 'date -u', 'printf'):
                for match in re.finditer(r'(?m)^[^#\n]*\b%s\b' % re.escape(action), text):
                    self.assertGreater(match.start(), root, (name, action))

    def test_mutating_payloads_hash_check_before_exec_and_run_isolated(self):
        for name, pin, tool in (('deliver.sh', 'TOOL_SHA', 'T'), ('handoff-run.sh', 'TOOL_SHA', 'T'),
                                ('handoff-run.sh', 'CONFIG_SHA', 'CFG')):
            text = (PAYLOADS / name).read_text()
            check = text.index('echo "$%s  $%s" | sha256sum -c --strict' % (pin, tool))
            run = text.index('python3 -I -B "$T" "$@"')
            self.assertLess(check, run, (name, pin))
        for name in OURS:
            text = (PAYLOADS / name).read_text()
            for line in text.splitlines():
                if re.search(r'\bpython3\b', line) and not line.lstrip().startswith('#'):
                    self.assertIn('python3 -I -B', line, (name, line))

    def test_no_payload_prints_secret_material(self):
        for name in OURS:
            text = (PAYLOADS / name).read_text()
            self.assertNotRegex(text, r'cat [^|\n]*(ticket|node\.json|key)', name)
            self.assertNotIn('/etc/agents-cloud-services/ticket', text, name)
            self.assertNotIn('"ticket"', text, name)


class IsolatedWrappers(unittest.TestCase):
    TOOLS = ('checkpoint_transition_delivery.py', 'checkpoint_transition_handoff.py')
    COPIED = ('require', 'protected', 'read_json', 'binary', 'save', 'process')
    STDLIB = {'argparse', 'base64', 'fcntl', 'hashlib', 'json', 'os', 'pathlib', 're', 'secrets', 'selectors',
              'signal', 'stat', 'subprocess', 'sys', 'time'}

    def functions(self, path):
        tree = ast.parse(path.read_text())
        return {n.name: ast.dump(n) for n in tree.body if isinstance(n, ast.FunctionDef)}

    def test_wrappers_import_only_the_standard_library(self):
        for name in self.TOOLS:
            tree = ast.parse((LAB / name).read_text())
            imported = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imported |= {a.name.split('.')[0] for a in node.names}
                elif isinstance(node, ast.ImportFrom):
                    self.assertEqual(node.level, 0, name)
                    imported.add(node.module.split('.')[0])
            self.assertLessEqual(imported, self.STDLIB, (name, imported - self.STDLIB))

    def test_copied_primitives_equal_their_source(self):
        source = self.functions(LAB / 'persistent_user_workflow.py')
        for name in self.TOOLS:
            copied = self.functions(LAB / name)
            for fn in self.COPIED:
                self.assertEqual(copied[fn], source[fn], (name, fn))
            text = (LAB / name).read_text()
            self.assertIn("DIGEST = re.compile(r'^[0-9a-f]{64}$')", text, name)

    def test_wrappers_run_under_isolated_mode_from_a_sealed_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            sealed = Path(tmp)
            for name in self.TOOLS:
                shutil.copyfile(LAB / name, sealed / name)
            # Planted modules next to the wrapper and in PYTHONPATH must never load.
            for planted in ('persistent_user_workflow.py', 'json.py', 'hashlib.py', 'selectors.py'):
                (sealed / planted).write_text('raise SystemExit("planted module imported")\n')
            env = dict(os.environ, PYTHONPATH=str(sealed), PYTHONSTARTUP=str(sealed / 'json.py'))
            for name in self.TOOLS:
                result = subprocess.run(['/usr/bin/python3', '-I', '-B', str(sealed / name), '--help'],
                                        capture_output=True, text=True, cwd=str(sealed), env=env, timeout=30)
                self.assertEqual(result.returncode, 0, (name, result.stdout, result.stderr))
                self.assertIn('usage:', result.stdout, name)
            # The same planted modules do shadow a non-isolated interpreter: the
            # control shows the test would catch a regression to script-dir imports.
            control = subprocess.run(['/usr/bin/python3', '-B', '-c', 'import persistent_user_workflow'],
                                     capture_output=True, text=True, cwd=str(sealed), env=env, timeout=30)
            self.assertIn('planted module imported', control.stderr)

    def test_handoff_validation_flag_is_read_only_and_exclusive(self):
        text = (LAB / 'checkpoint_transition_handoff.py').read_text()
        block = text[text.index('if args.validate_config:'):text.index("require(bool(args.work_dir)")]
        self.assertIn('c=load_config(args.config)', block)
        for forbidden in ('Handoff(', 'mkdir', 'flock', 'write', 'systemctl'):
            self.assertNotIn(forbidden, block)
        self.assertIn('not (args.work_dir or args.recover or args.execute_isolated_lab_handoff)', block)

    def test_ordinary_recovery_wrapper_closure_is_the_two_wrappers(self):
        tree = ast.parse((LAB / 'ordinary_recovery_delivery.py').read_text())
        local = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                local |= {a.name for a in node.names if (LAB / (a.name + '.py')).exists()}
            elif isinstance(node, ast.ImportFrom) and (LAB / (node.module + '.py')).exists():
                local.add(node.module)
        self.assertEqual(local, {'checkpoint_transition_delivery', 'checkpoint_transition_handoff'})


class RunbookPins(unittest.TestCase):
    def test_runbook_lists_every_g7_file(self):
        runbook = (ROOT / 'docs/runbooks/m5-lab02-installed-transition.md').read_text()
        table = runbook[runbook.index('## Pins of the committed M5 files'):]
        for name in OURS:
            self.assertIn('`scripts/lab/m5_lab02/%s`' % name, table)
        for name in IsolatedWrappers.TOOLS:
            self.assertIn('`scripts/lab/%s`' % name, table)


if __name__ == '__main__':
    unittest.main()
