import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch

import m3_05_persistence_review as review
import persistent_user_workflow as workflow
import test_persistent_user_workflow as fixture


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


class Review(fixture.Base):
    def setUp(self):
        super().setUp()
        run = fixture.Fixture.fake_run(self)
        self.c.update(version=2, browser_protocol='stdio-v1')
        cli, execute = run.cli, run.execute

        def record(action, args=(), role='operator', **kwargs):
            result = cli(action, args, role, **kwargs)
            run.report['steps'].append(dict(action=action, role=role, exit_code=int(kwargs.get('denied', False))))
            return result

        def guest(argv, suffix, timeout_ms=30000):
            run.report['steps'].append(dict(action='exec', role='operator', exit_code=0))
            if suffix == 'package-absent':
                return 'absent'
            if suffix == 'package-install-start':
                return ''
            if suffix == 'package-install-evidence':
                return 'PRIVATE LOG'
            if suffix == 'package-install-poll-1':
                return fixture.unit_output(run.report['package_install']['job_id'], sub='exited', code='1')
            return execute(argv, suffix, timeout_ms)

        def browser(path, receipt_id, timeout):
            request = json.loads(path.read_text())
            receipt = {key: request[key] for key in ('machine_id', 'project_id', 'phase', 'generation')}
            receipt.update(receipt_id=receipt_id, checks=dict.fromkeys(request['required_checks'], True))
            workflow.save(Path(request['receipt_path']), receipt)

        def wait_operation(operation):
            run.report['steps'].append(dict(action='operation', role='operator', exit_code=0))

        run.cli, run.execute, run.wait_operation = record, guest, wait_operation
        run.browser = workflow.Workflow.browser.__get__(run)
        run.install_package = workflow.Workflow.install_package.__get__(run)
        with patch.object(workflow, 'BrowserWorker') as worker:
            worker.return_value.phase.side_effect = browser
            run.run()
        self.raw = run.path.read_bytes()
        self.data = json.loads(self.raw)
        self.args = [digest(Path(workflow.__file__).read_bytes()), self.c['vmctl_sha256'],
                     self.c['browser_executor_sha256'], fixture.P, fixture.TEMPLATE, fixture.MACHINE,
                     self.c['package'], self.c['package_version']]

    def invoke(self, raw):
        return subprocess.run([sys.executable, '-I', '-B', '-W', 'error', review.__file__, digest(raw), *self.args],
                              input=raw, capture_output=True, timeout=10)

    def test_runner_and_redacted_cli(self):
        result = self.invoke(self.raw)
        self.assertEqual((result.returncode, result.stderr), (0, b''))
        self.assertEqual(result.stdout, b'Persistence receipt consistent. Installed acceptance remains separate.\n')
        for raw in (self.raw.replace(b'"version": 1,', b'"version": 0, "version": 1,'),
                    self.raw.replace(b'"completed": true', b'"completed": 1'),
                    b'PRIVATE LOG', b'[' * 5000, b'x' * (review.LIMIT + 1)):
            result = self.invoke(raw)
            self.assertEqual((result.returncode, result.stdout, result.stderr), (1, b'', b'Persistence review refused\n'))

    def test_requires_independent_bindings(self):
        args = [digest(self.raw), *self.args]
        for i, original in enumerate(args):
            changed = args.copy()
            changed[i] = ('1' if original[0] == '0' else '0') + original[1:]
            with self.subTest(i=i), self.assertRaises(ValueError):
                review.review(self.raw, *changed)

    def test_rehashed_contradictions(self):
        cases = [
            ('machine_may_remain', True), ('browser_live_before_stop', False),
            ('browser_live_before_delete', 1), ('installation_session_verified_after_cleanup', False),
            ('package_install.initial.status', review.INSTALLED), ('package_install.final.version', 'old'),
            ('package_install.last_state.ExecMainStatus', '1'), ('package_install.exit_code', False),
            ('package_install.job_id', 'other.service'), ('data_path', '/data/other'),
            ('lifecycle.stop.current_operation_id', fixture.START), ('lifecycle.delete.operation_id', fixture.STOP),
            ('lifecycle.start.generation', 3), ('first_generation', True),
            ('guest_boot_ids.reconnected', fixture.BOOT + '3'), ('guest_boot_ids.cold', fixture.BOOT + '1'),
            ('browser.initial.checks.data_marker_visible', 1), ('browser.cold_restart.generation', 1),
            ('browser.deleted.receipt_id', self.data['browser']['initial']['receipt_id']),
            ('browser.deleted.machine_id', fixture.P), ('steps', self.data['steps'][::-1]),
        ]
        for action in ('operation', 'exec', 'file-download'):
            steps = self.data['steps'].copy()
            steps.remove(next(step for step in steps if step['action'] == action))
            cases.append(('steps', steps))
        for phase in review.PHASES:
            devices = self.data['persistence'][phase]['guest_devices']
            for path in devices:
                wrong = dict(devices)
                wrong[path] = True if path == '/' else 42
                cases.append(('persistence.' + phase + '.guest_devices', wrong))
            for field, value in [('marker_verified', 1), ('file_sha256', '0'*64),
                                 ('package_version', 'old'), ('package_status', 'install ok unpacked')]:
                cases.append(('persistence.' + phase + '.' + field, value))
        for path, value in cases:
            data = copy.deepcopy(self.data)
            target = data
            *fields, key = path.split('.')
            for field in fields:
                target = target[field]
            target[key] = value
            raw = (json.dumps(data, indent=2) + '\n').encode()
            with self.subTest(path=path), self.assertRaises(ValueError):
                review.review(raw, digest(raw), *self.args)
