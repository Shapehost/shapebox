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
import builtins
import itertools
import json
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

    @staticmethod
    def bindings(tree):
        """Every binding of a module-level name: defs, classes, imports, stores, globals."""
        seen = {}
        def add(name, node):
            seen.setdefault(name, []).append(node)
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                add(node.name, node)
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                for alias in node.names:
                    add((alias.asname or alias.name).split('.')[0], node)
        for node in ast.walk(tree):
            if isinstance(node, ast.Global):
                for name in node.names:
                    add(name, node)
        scopes = [tree] + [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda))]
        nested = set()
        for scope in scopes[1:]:
            nested |= {id(n) for n in ast.walk(scope)} - {id(scope)}
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)) and id(node) not in nested:
                add(node.id, node)
        return seen

    def check_closure(self, path):
        """The copied primitives are equal to their source and nothing in the wrapper rebinds
        them or the module-level names they use (DIGEST and the stdlib modules)."""
        source_tree = ast.parse((LAB / 'persistent_user_workflow.py').read_text())
        tree = ast.parse(Path(path).read_text())
        source, copied = self.functions(LAB / 'persistent_user_workflow.py'), self.functions(Path(path))
        free = set()
        for fn in self.COPIED:
            self.assertEqual(copied[fn], source[fn], (path, fn))
            node = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == fn)
            local = {a.arg for a in node.args.args + node.args.kwonlyargs}
            local |= {n.id for n in ast.walk(node) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
            free |= {n.id for n in ast.walk(node) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)} - local
        theirs, ours = self.bindings(source_tree), self.bindings(tree)
        for name in sorted(free & set(dir(builtins))):
            # A builtin the copies use (RuntimeError, len, ...) must not be shadowed.
            self.assertNotIn(name, ours, (path, name, 'shadows a builtin'))
            self.assertNotIn(name, theirs, (name, 'source shadows a builtin'))
        free -= set(dir(builtins))
        for name in sorted(free | set(self.COPIED)):
            self.assertIn(name, ours, (path, name))
            self.assertEqual(len(ours[name]), 1, (path, name, 'bound more than once'))
            self.assertEqual(ast.dump(ours[name][0]) if not isinstance(ours[name][0], (ast.Import, ast.ImportFrom)) else
                             sorted((a.name, a.asname) for a in ours[name][0].names if (a.asname or a.name).split('.')[0] == name),
                             ast.dump(theirs[name][0]) if not isinstance(theirs[name][0], (ast.Import, ast.ImportFrom)) else
                             sorted((a.name, a.asname) for a in theirs[name][0].names if (a.asname or a.name).split('.')[0] == name),
                             (path, name))
        digest = [n for n in tree.body if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'DIGEST' for t in n.targets)]
        theirs_digest = [n for n in source_tree.body if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'DIGEST' for t in n.targets)]
        self.assertEqual([ast.dump(n) for n in digest], [ast.dump(n) for n in theirs_digest], path)
        return free

    def test_copied_closure_is_bound_once_to_the_same_names(self):
        for name in self.TOOLS:
            free = self.check_closure(LAB / name)
            # The test really binds names: the copies use these module-level names.
            self.assertLessEqual({'DIGEST', 'Path', 'hashlib', 'json', 'os', 'secrets', 'selectors', 'signal', 'stat', 'subprocess', 'time'}, free)

    def test_closure_check_catches_a_rebinding(self):
        # Mutations a body-only comparison misses: each must fail the closure check.
        mutations = ("\nrequire = lambda value, message: None\n",
                     "\nDIGEST = re.compile(r'.*')\n",
                     "\nimport os.path as stat\n",
                     "\ndef protected(path, directory=False):\n    return Path(path)\n",
                     "\nfor time in ():\n    pass\n",
                     "\nRuntimeError = Warning\n")
        with tempfile.TemporaryDirectory() as tmp:
            for name in self.TOOLS:
                text = (LAB / name).read_text()
                for m in mutations:
                    mutated = Path(tmp) / name
                    mutated.write_text(text.replace("\n\ndef digest(", m + "\n\ndef digest(", 1))
                    self.assertNotEqual(mutated.read_text(), text)
                    with self.assertRaises(AssertionError, msg=(name, m)):
                        self.check_closure(mutated)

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


class NodeReceipt(unittest.TestCase):
    """deliver.sh's pass check: a zero exit is a pass only with the node's typed receipt."""
    OK_EXIT = {'ExecMainCode': '1', 'ExecMainStatus': '0', 'Result': 'success'}

    def check(self, command, arguments, output, receipt=None):
        text = (PAYLOADS / 'deliver.sh').read_text()
        code = re.search(r"^NODE_RECEIPT_PY='(.*?)^'$", text, re.S | re.M).group(1)
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / 'delivery.json'
            cfg.write_text(json.dumps({'version': 1, 'node_binary_sha256': 'a' * 64, 'node_unit_sha256': 'b' * 64,
                                       'command': command, 'arguments': arguments}))
            work = Path(tmp) / 'work'; work.mkdir()
            if output is not None:
                (work / 'output.json').write_bytes(output if isinstance(output, bytes) else (json.dumps(output) + '\n').encode())
            receipt = receipt if receipt is not None else {'stage': 'restored', 'daemon_restored': True, 'cli_exit': self.OK_EXIT}
            (work / 'receipt.json').write_text(json.dumps(receipt))
            r = subprocess.run(['/usr/bin/python3', '-I', '-B', '-c', code, str(cfg), str(work)],
                               capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        f = dict(l.split('=', 1) for l in r.stdout.splitlines())
        return f['node_receipt'], f['delivery_pass']

    def test_each_command_needs_its_own_typed_receipt(self):
        op, cs, ck, prep = '1' * 32, '2' * 64, '3' * 32, '4' * 32
        cases = [
            ('checkpoint-recovery-deliver', {'phase': 'resume-retirement', 'operation': op, 'command_sha256': cs},
             {'version': 1, 'phase': 'resume-retirement', 'operation_id': op, 'command_sha256': cs, 'delivery_completed': True},
             [('phase', 'resume-disposal'), ('operation_id', '9' * 32), ('command_sha256', '9' * 64), ('delivery_completed', False), ('version', 2)]),
            ('checkpoint-transition-deliver', {'phase': 'transition-collect', 'operation': op, 'command_sha256': cs},
             {'version': 1, 'phase': 'transition-collect', 'operation_id': op, 'command_sha256': cs, 'delivery_completed': True},
             [('phase', 'transition-cleanup'), ('delivery_completed', None)]),
            ('ordinary-resume-recovery-deliver', {'operation': op, 'command_sha256': cs},
             {'version': 1, 'phase': 'ordinary-resume-recovery', 'operation_id': op, 'command_sha256': cs, 'delivery_completed': True},
             [('phase', 'ordinary-resume-recovery-repair'), ('operation_id', '9' * 32)]),
            ('checkpoint-transition-resume', {'checkpoint': ck, 'command_sha256': cs},
             {'version': 1, 'checkpoint_id': ck, 'command_sha256': cs, 'delivery_completed': True},
             [('checkpoint_id', '9' * 32), ('command_sha256', '9' * 64), ('delivery_completed', 'true')]),
            ('checkpoint-transition-accept', {'preparation': prep, 'evidence_sha256': cs},
             {'version': 1, 'preparation': {'id': prep, 'accepted_at': '2026-11-20T00:00:00Z'}, 'execution_authorized': False},
             [('preparation', {'id': '9' * 32}), ('execution_authorized', True), ('preparation', prep)]),
            ('checkpoint-transition-evidence', {'input_file': '/x/selectors.json'},
             {'version': 1, 'evidence': {'machine_id': 'm'}, 'evidence_sha256': cs, 'policy_sha256': '5' * 64, 'execution_authorized': False},
             [('evidence_sha256', 'X' * 64), ('policy_sha256', None), ('evidence', None), ('execution_authorized', None)]),
        ]
        for command, arguments, typed, wrong in cases:
            self.assertEqual(self.check(command, arguments, typed), ('typed', 'true'), command)
            for key, value in wrong:
                bad = dict(typed)
                if value is None: del bad[key]
                else: bad[key] = value
                self.assertEqual(self.check(command, arguments, bad), ('mismatch: fields differ from the request', 'false') if key != 'version'
                                 else ('mismatch: not a version 1 object', 'false'), (command, key, value))

    def test_absent_unparsable_or_unrestored_is_never_a_pass(self):
        args = {'phase': 'transition-cleanup', 'operation': '1' * 32, 'command_sha256': '2' * 64}
        typed = {'version': 1, 'phase': 'transition-cleanup', 'operation_id': '1' * 32, 'command_sha256': '2' * 64, 'delivery_completed': True}
        c = 'checkpoint-transition-deliver'
        self.assertEqual(self.check(c, args, None), ('absent', 'false'))
        self.assertEqual(self.check(c, args, b''), ('absent', 'false'))
        self.assertEqual(self.check(c, args, (json.dumps(typed) + '\n' + json.dumps(typed) + '\n').encode()),
                         ('mismatch: not one JSON document', 'false'))
        self.assertEqual(self.check(c, args, [typed]), ('mismatch: not a version 1 object', 'false'))
        for receipt in ({'stage': 'daemon_start_intent', 'daemon_restored': False, 'cli_exit': self.OK_EXIT},
                        {'stage': 'restored', 'daemon_restored': True, 'cli_exit': dict(self.OK_EXIT, ExecMainStatus='77', Result='exit-code')},
                        {'stage': 'restored', 'daemon_restored': True, 'cli_exit': dict(self.OK_EXIT, ExecMainCode='2')},
                        {'stage': 'restored', 'daemon_restored': True, 'cli_exit': None}, {}):
            self.assertEqual(self.check(c, args, typed, receipt), ('typed', 'false'), receipt)

    def test_payload_maps_a_zero_wrapper_exit_without_a_pass_to_4(self):
        text = (PAYLOADS / 'deliver.sh').read_text()
        self.assertIn('pass=$(python3 -I -B -c "$NODE_RECEIPT_PY" "$CFG" "$W" 2>/dev/null) || pass=\'delivery_pass=false\'', text)
        self.assertIn('case "$pass" in *delivery_pass=true*) ;; *) [ "$rc" = 0 ] && rc=4 ;; esac', text)
        self.assertLess(text.index('rc=4 ;; esac'), text.index('echo "tool_exit=$rc"'))
        self.assertNotIn("'", re.search(r"^NODE_RECEIPT_PY='(.*?)^'$", text, re.S | re.M).group(1))


class RunbookPins(unittest.TestCase):
    def test_runbook_lists_every_g7_file(self):
        runbook = (ROOT / 'docs/runbooks/m5-lab02-installed-transition.md').read_text()
        table = runbook[runbook.index('## Pins of the committed M5 files'):]
        for name in OURS:
            self.assertIn('`scripts/lab/m5_lab02/%s`' % name, table)
        for name in IsolatedWrappers.TOOLS:
            self.assertIn('`scripts/lab/%s`' % name, table)


def g3_constant(name):
    """A path constant of the G3 tool (m5_lab02_install.py), evaluated from its AST
    (Path('...') and `/` joins only) without importing the tool."""
    tree = ast.parse((LAB / 'm5_lab02_install.py').read_text())
    values = {}
    def value(node):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'Path' and len(node.args) == 1:
            return value(node.args[0])
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.Name):
            return values[node.id]
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            return value(node.left).rstrip('/') + '/' + value(node.right)
        raise ValueError(ast.dump(node))
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            try:
                values[node.targets[0].id] = value(node.value)
            except (ValueError, KeyError):
                pass
    return values[name]


class InstallerJournalPath(unittest.TestCase):
    """H.1 pins the installer journal the G3 install wrote: on M5 the installer
    data_dir is the lab filesystem at DATA, so the journal is
    DATA/service-install/complete.json, not M3's /var/lib/agents-cloud/service-install."""

    def test_handoff_stage_pins_the_g3_installer_journal(self):
        data = g3_constant('DATA')
        self.assertEqual(data, '/var/lib/agents-cloud/m5-desktop-runtime')
        journal = data + '/service-install/complete.json'
        source = (PAYLOADS / 'handoff-stage.sh').read_text()
        self.assertIn('J = "%s"\n' % journal, source)
        self.assertEqual(source.count('"installer_journal": pin(J)'), 1)
        self.assertNotIn('/var/lib/agents-cloud/service-install', source)
        self.assertIn('if not os.path.isfile(J) or os.path.islink(J): fail(', source)

    def test_r4_teardown_requires_the_same_journal(self):
        spec = (ROOT / 'internal/m3teardown/m5.go').read_text()
        self.assertIn('ServiceJournal: DataRoot + "/m5-desktop-runtime/service-install"', spec)
        self.assertEqual(g3_constant('SHARED'), '/var/lib/agents-cloud')


if __name__ == '__main__':
    unittest.main()
