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

    def test_install_bound_includes_the_last_poll_response(self):
        for start, elapsed, accepted in [(0, 0, True), (2, 599.9999, True), (1, 600, False),
                                         (1, 601, False), (2, 1, False), (-1, 1, False),
                                         (False, 1, False), (0, True, False), (1, '2', False)]:
            data = copy.deepcopy(self.data)
            data['package_install'].update(start_seconds=start, elapsed_seconds=elapsed)
            raw = (json.dumps(data, indent=2) + '\n').encode()
            with self.subTest(start=start, elapsed=elapsed):
                if accepted:
                    review.review(raw, digest(raw), *self.args)
                else:
                    with self.assertRaises(ValueError):
                        review.review(raw, digest(raw), *self.args)

    def test_requires_independent_bindings(self):
        args = [digest(self.raw), *self.args]
        for i, original in enumerate(args):
            changed = args.copy()
            changed[i] = ('1' if original[0] == '0' else '0') + original[1:]
            with self.subTest(i=i), self.assertRaises(ValueError):
                review.review(self.raw, *changed)

    def test_device_renumbering_only_after_cold_boot(self):
        for phase in ('initial', 'reconnected', 'cold'):
            with self.subTest(phase=phase):
                data = copy.deepcopy(self.data)
                row = data['persistence'][phase]
                # Keep every device and file internally consistent. Only the
                # comparison across the same boot can detect this change.
                row['guest_devices'] = {path: number + 16 for path, number in row['guest_devices'].items()}
                raw = (json.dumps(data, indent=2) + '\n').encode()
                if phase == 'cold':
                    review.review(raw, digest(raw), *self.args)
                else:
                    with self.assertRaises(ValueError):
                        review.review(raw, digest(raw), *self.args)

    def test_cold_storage_requires_exact_paths_and_distinct_integer_devices(self):
        row = self.data['persistence']['cold']
        devices = row['guest_devices']
        marker = self.data['data_path']
        uploaded = '/data/workspace/' + marker.rsplit('/', 1)[1]
        cases = {}
        for path in (marker, uploaded, '/data/.agents-cloud-file-stream'):
            missing = devices.copy()
            del missing[path]
            cases['missing ' + path] = missing
            cases['substituted ' + path] = {**missing, path + '-other': devices[path]}
        cases['extra store'] = {**devices, '/data/containers/docker': devices['/dev/vdb']}
        # Change all data-side entries together so that equality checks
        # alone would pass, including Python's True == 1 and 1.0 == 1.
        for value in (True, 1.0, 0, -1, 2**64, devices['/dev/vda']):
            cases[repr(value)] = {path: value if number == devices['/dev/vdb'] else number
                                  for path, number in devices.items()}
        for name, wrong in cases.items():
            row['guest_devices'] = wrong
            raw = (json.dumps(self.data, indent=2) + '\n').encode()
            with self.subTest(case=name), self.assertRaises(ValueError):
                review.review(raw, digest(raw), *self.args)

    def test_each_download_requires_storage_observation_and_successful_exec(self):
        downloads = [i for i, step in enumerate(self.data['steps']) if step['action'] == 'file-download']
        self.assertEqual(len(downloads), 3)
        for phase, index in zip(('initial', 'reconnected', 'cold'), downloads):
            self.assertEqual(self.data['steps'][index - 1]['action'], 'exec')
            for change in ('missing map', 'missing exec', 'failed exec'):
                data = copy.deepcopy(self.data)
                if change == 'missing map':
                    del data['persistence'][phase]['guest_devices']
                elif change == 'missing exec':
                    del data['steps'][index - 1]
                else:
                    data['steps'][index - 1]['exit_code'] = 1
                raw = (json.dumps(data, indent=2) + '\n').encode()
                with self.subTest(phase=phase, change=change):
                    result = self.invoke(raw)
                    self.assertEqual((result.returncode, result.stdout, result.stderr),
                                     (1, b'', b'Persistence review refused\n'))

    def test_rehashed_browser_receipts_reject_extra_fields(self):
        for phase in ('initial', 'cold_restart', 'deleted'):
            with self.subTest(phase=phase):
                data = copy.deepcopy(self.data)
                data['browser'][phase]['failure_reason'] = 'PRIVATE LOG'
                raw = (json.dumps(data, indent=2) + '\n').encode()
                result = self.invoke(raw)
                self.assertEqual((result.returncode, result.stdout, result.stderr),
                                 (1, b'', b'Persistence review refused\n'))

    def test_rehashed_contradictions(self):
        cases = [
            ('machine_may_remain', True), ('browser_live_before_stop', False),
            ('browser_live_before_delete', 1), ('installation_session_verified_after_cleanup', False),
            ('package_install.bound_seconds', 601), ('package_install.bound_seconds', 600.0),
            ('package_install.guest_runtime_max_seconds', 661), ('package_install.poll_interval_seconds', 4),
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
