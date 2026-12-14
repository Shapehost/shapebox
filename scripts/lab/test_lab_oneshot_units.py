"""Lab oneshot copies of the node unit must not inherit its exit-77 lists (#472).

Since #472 the node unit says `SuccessExitStatus=77` and
`RestartPreventExitStatus=77`: a revoked `node-agent run` exits 77 and stays
stopped. A lab oneshot copy of that unit runs some other command once. If it
kept `SuccessExitStatus=77`, systemd would report a command that exits 77 as
`Finished`/`Result=success`, and after garbage collection `ExecMainStatus=0`.
The product already exits 1 for every command but `run`; these tests pin the
lab-side second guard in every conversion of the node unit.
"""
import ast
import re
import unittest
from pathlib import Path

import helper_crash_fixture
import managed_forwarding_reboot
import service_split_smoke

LAB = Path(__file__).resolve().parent
ROOT = LAB.parent.parent
EXIT_LINES = ('SuccessExitStatus=', 'RestartPreventExitStatus=')
CONVERTERS = (service_split_smoke, helper_crash_fixture, managed_forwarding_reboot)
# Files that render a oneshot node unit as a systemd drop-in instead of a copy.
DROP_INS = ('checkpoint_transition_delivery.py', 'ordinary_recovery_delivery.py')
# Files that name both but whose oneshot is some other unit (reviewed by hand).
OTHER_ONESHOT = {'paired_snapshot_fixture.py': 'guest snapshot-identity-observer.service'}


def go_template(path, variable):
    """The node unit template literal from the Go source, rendered as the installer does."""
    source = (ROOT / path).read_text()
    match = re.search(r'\b%s := `(\[Unit\]\n.*?)`' % variable, source, re.S)
    assert match, (path, variable)
    unit = match.group(1)
    for name, value in (('REVOKED_EXIT', '77'), ('BINARY', '/opt/shapebox-services/releases/' + 'a' * 64 + '/node-agent'),
                        ('STATE', '/var/lib/agents-cloud/service-agent'), ('AGENT_SHA', 'b' * 64), ('DATA_PATH', '/var/lib/agents-cloud')):
        unit = unit.replace(name, value)
    return unit


def templates():
    # The root inventory-agent unit (internal/installer/service.go) was removed
    # with `shapebox node install --apply-plan` (INS-44).
    service = go_template('internal/serviceinstall/units.go', 'node')
    before = '\n'.join(l for l in service.split('\n') if not l.startswith(EXIT_LINES))  # a pre-#472 node unit
    return {'serviceinstall': service, 'pre-472': before}


class GoTemplates(unittest.TestCase):
    def test_current_templates_carry_the_exit_77_lines(self):
        # If the product drops or renames these, the guard below must be revisited.
        for name, unit in templates().items():
            lines = unit.split('\n')
            if name == 'pre-472':
                self.assertFalse([l for l in lines if l.startswith(EXIT_LINES)])
                continue
            self.assertIn('SuccessExitStatus=77', lines, name)
            self.assertIn('RestartPreventExitStatus=77', lines, name)
            self.assertIn('Type=simple', lines, name)
            self.assertIn('Restart=on-failure', lines, name)
            self.assertIn(' run --ensure-enrolled ', unit, name)


class OneshotCopies(unittest.TestCase):
    COMMANDS = ('qualification-recover', 'receive-command', 'runtime-reconcile',
                'runtime-start --operation ' + 'c' * 32, 'runtime-stop --operation ' + 'd' * 32)

    def test_every_converter_drops_both_exit_lines_and_changes_nothing_else(self):
        for name, unit in templates().items():
            for module in CONVERTERS:
                for command in self.COMMANDS:
                    with self.subTest(template=name, module=module.__name__, command=command):
                        converted = module.oneshot_node_unit(unit, command)
                        lines = converted.split('\n')
                        self.assertFalse([l for l in lines if l.lstrip().startswith(EXIT_LINES)])
                        self.assertIn('Type=oneshot', lines)
                        self.assertIn('Restart=no', lines)
                        self.assertNotIn('Type=simple', lines)
                        self.assertNotIn('Restart=on-failure', lines)
                        self.assertNotIn(' run --ensure-enrolled ', converted)
                        self.assertIn(' %s --config ' % command, converted)
                        expected = [l for l in unit.split('\n') if not l.startswith(EXIT_LINES)]
                        expected = '\n'.join(expected).replace('Type=simple', 'Type=oneshot').replace(
                            ' run --ensure-enrolled ', ' %s ' % command).replace('Restart=on-failure', 'Restart=no')
                        self.assertEqual(converted, expected)

    def test_indented_exit_lines_are_dropped_too(self):
        unit = templates()['serviceinstall'].replace('SuccessExitStatus=77', '  SuccessExitStatus=77')
        for module in CONVERTERS:
            self.assertNotIn('SuccessExitStatus', module.oneshot_node_unit(unit, 'qualification-recover'))

    def test_a_unit_without_the_run_command_is_refused(self):
        unit = templates()['serviceinstall'].replace(' run --ensure-enrolled ', ' helper ')
        for module in CONVERTERS:
            with self.assertRaises(RuntimeError):
                module.oneshot_node_unit(unit, 'qualification-recover')


class EveryConversionUsesTheGuard(unittest.TestCase):
    def test_no_lab_script_builds_a_node_oneshot_without_the_guard(self):
        # Any non-test lab script that turns `run --ensure-enrolled` into a oneshot
        # must do it through oneshot_node_unit, or (drop-ins) empty both lists.
        found = []
        for path in sorted(LAB.glob('*.py')):
            if path.name.startswith('test_'):
                continue
            text = path.read_text()
            if 'Type=oneshot' not in text or not ('run --ensure-enrolled' in text or 'shapebox-node.service' in text or 'agents-cloud-node.service' in text):
                continue
            found.append(path.name)
            if path.name in OTHER_ONESHOT:
                self.assertNotIn('run --ensure-enrolled', text, path.name)
                continue
            if path.name in DROP_INS:
                self.assertIn("'SuccessExitStatus=', 'RestartPreventExitStatus='", text, path.name)
                continue
            tree = ast.parse(text)
            helpers = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == 'oneshot_node_unit']
            self.assertEqual(len(helpers), 1, path.name)
            # The only 'Type=oneshot' literal is the helper's own.
            literals = [n for n in ast.walk(tree) if isinstance(n, ast.Constant) and n.value == 'Type=oneshot']
            inside = [n for n in ast.walk(helpers[0]) if isinstance(n, ast.Constant) and n.value == 'Type=oneshot']
            self.assertEqual(literals, inside, path.name)
            self.assertTrue(inside, path.name)
        self.assertEqual(sorted(found), sorted(DROP_INS + tuple(OTHER_ONESHOT) + tuple(m.__name__ + '.py' for m in CONVERTERS)))

    def test_call_sites(self):
        # Eight conversions in the smoke, one each in the two fixtures.
        expected = {'service_split_smoke.py': 8, 'helper_crash_fixture.py': 1, 'managed_forwarding_reboot.py': 1}
        for name, count in expected.items():
            tree = ast.parse((LAB / name).read_text())
            calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and getattr(n.func, 'id', None) == 'oneshot_node_unit']
            self.assertEqual(len(calls), count, name)


if __name__ == '__main__':
    unittest.main()
