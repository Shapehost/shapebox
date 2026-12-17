import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

import persistent_user_workflow as f

P, FOREIGN, TEMPLATE, MACHINE, OP, STOP, START, DELETE = [c * 32 for c in 'abcde123']
BOOT = '5eaa26a0-4bdf-455a-b1c0-f503eb6996c'


STORAGE = ('61b0 5 64512\n61b0 5 64528\n41ed 64512 0\n' + '41ed 64528 0\n' * 3 + '81a4 64528 0\n' * 2)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.root.chmod(0o700)
        self.work = self.root / 'work'; self.work.mkdir(mode=0o700)
        self.exe = self.root / 'executor'
        self.exe.write_text('#!/bin/sh\nexit 0\n'); self.exe.chmod(0o700)
        self.ca = self.root / 'ca'; self.ca.write_text('certificate'); self.ca.chmod(0o600)
        profiles = {}
        for index, role in enumerate(f.ROLES):
            path = self.root / role; path.mkdir(mode=0o700)
            (path / 'session.json').write_text('{}'); (path / 'session.json').chmod(0o600)
            profiles[role] = {'state_dir': str(path), 'user_id': str(index + 1) * 32}
        digest = hashlib.sha256(self.exe.read_bytes()).hexdigest()
        self.c = dict(version=1, origin='https://example.test', ca_file=str(self.ca), vmctl=str(self.exe), vmctl_sha256=digest, browser_executor=str(self.exe), browser_executor_sha256=digest, profiles=profiles, project_id=P, foreign_project_id=FOREIGN, template_id=TEMPLATE, package='hello', package_version='2.10-3', deadline_seconds=600)
        self.config = self.root / 'config.json'
        self.write_config()

    def write_config(self):
        self.config.write_text(json.dumps(self.c)); self.config.chmod(0o600)


class Fixture(Base):
    def test_protected_profiles_and_executor_required_before_mutations(self):
        self.assertEqual(f.load_config(str(self.config)), self.c)
        for case in ('missing_browser', 'same_user', 'symlink_profile', 'writable_executor', 'wrong_digest', 'http'):
            with self.subTest(case=case):
                c = copy.deepcopy(self.c)
                if case == 'missing_browser': c['browser_executor'] = str(self.root / 'absent')
                elif case == 'same_user': c['profiles']['viewer']['user_id'] = c['profiles']['operator']['user_id']
                elif case == 'symlink_profile':
                    link = self.root / 'link'; link.symlink_to(self.root / 'operator'); c['profiles']['operator']['state_dir'] = str(link)
                elif case == 'writable_executor': self.exe.chmod(0o722)
                elif case == 'wrong_digest': c['browser_executor_sha256'] = '0' * 64
                else: c['origin'] = 'http://example.test'
                self.config.write_text(json.dumps(c))
                with self.assertRaises((RuntimeError, FileNotFoundError)): f.load_config(str(self.config))
                self.exe.chmod(0o700)

    def test_missing_executor_actual_entrypoint_retains_preflight_failure(self):
        self.c['browser_executor'] = str(self.root / 'missing'); self.write_config()
        work = self.root / 'failed-preflight'
        r = subprocess.run([os.sys.executable, str(Path(f.__file__).resolve()), '--config', str(self.config), '--work-dir', str(work)], capture_output=True)
        self.assertNotEqual(r.returncode, 0)
        result = json.loads((work / 'result.json').read_text())
        self.assertFalse(result['completed']); self.assertFalse(result['remote_actions_started'])
        self.assertEqual(result['stage'], 'config_preflight')

    def test_browser_nonce_and_exact_checks_fail_closed(self):
        run = f.Workflow(self.c, self.work); run.machine = MACHINE; run.report['data_path'] = '/data/test'; run.report['file_sha256'] = 'a' * 64
        def driver(argv, payload, timeout):
            q = json.loads(Path(argv[-1]).read_text())
            binding = {k:q[k] for k in ('project_id','machine_id','generation','phase','receipt_id')}
            binding['receipt_id'] = 'stale'
            f.save(Path(q['receipt_path']), dict(binding, checks={k:True for k in q['required_checks']}))
            return 0, b'', b''
        with patch.object(f, 'process', driver), self.assertRaises(RuntimeError): run.browser('initial', 1)
        self.assertNotIn('browser', run.report)
        self.assertFalse(run.report['completed'])

    def test_nonzero_exit_without_authorization_response_is_not_denial(self):
        run = f.Workflow(self.c, self.work)
        with patch.object(f, 'process', return_value=(1,b'',b'network unavailable')), self.assertRaises(RuntimeError):
            run.cli('machines', run.scope(), role='foreign', denied=True)
        with patch.object(f, 'process', return_value=(1,b'',b'API request rejected: unauthorized')):
            run.cli('machines', run.scope(), role='foreign', denied=True)

    def test_process_timeout_is_not_success(self):
        with self.assertRaises(subprocess.TimeoutExpired):
            f.process([os.sys.executable, '-c', 'import time; time.sleep(10)'], None, 0.05)

    def test_process_output_limit_is_enforced(self):
        with self.assertRaises(RuntimeError):
            f.process([os.sys.executable, '-c', 'import sys; sys.stdout.write("x" * (2*1024*1024+1))'], None, 5)

    def test_live_output_quota_kills_owned_process_group_without_spooling(self):
        for stream in ('stdout', 'stderr'):
            pidfile = self.root / ('child-' + stream)
            code = ('import subprocess,os,sys; '
                    'p=subprocess.Popen([sys.executable,"-c","import time; time.sleep(60)"]); '
                    'open(sys.argv[1],"w").write(str(p.pid)); '
                    'b=b"x"*65536; '
                    'exec("while True: os.write("+sys.argv[2]+",b)")')
            started=time.monotonic()
            with self.subTest(stream=stream), self.assertRaises(RuntimeError):
                f.process([os.sys.executable,'-c',code,str(pidfile),'1' if stream=='stdout' else '2'], None, 20)
            self.assertLess(time.monotonic()-started,5)
            pid=int(pidfile.read_text())
            # A killed orphan may briefly remain a zombie until init reaps it.
            end=time.monotonic()+2
            while time.monotonic()<end:
                result=subprocess.run(['ps','-o','stat=','-p',str(pid)],capture_output=True,text=True)
                if result.returncode or not result.stdout.strip() or result.stdout.strip().startswith('Z'): break
                time.sleep(.05)
            else: self.fail('owned child process survived output-quota termination')

    def test_actual_style_transfer_records(self):
        for action, kind, phase in [('file-upload','put','committed'),('file-download','get','released')]:
            with self.subTest(action=action):
                args=['--project',P,'--machine',MACHINE,'--name','payload','--request','test']
                initial={'id':OP,'input':{'action':kind,'name':'payload'},'phase':'pending_discovery'}
                terminal=dict(initial,phase=phase,command={'transfer_id':OP,'project_id':P,'machine_id':MACHINE,'action':kind,'name':'payload'},receipt={'transfer_id':OP,'state':phase})
                wire=(json.dumps(initial)+'\n'+json.dumps(terminal)+'\n').encode()
                self.assertEqual(f.decode_cli(action,wire,args),terminal)
                if action=='file-upload': self.assertEqual(f.decode_cli(action,json.dumps(terminal).encode(),args),terminal)
                for bad in [json.dumps(initial).encode(),wire+json.dumps(terminal).encode(),(json.dumps(initial)+json.dumps(dict(terminal,id='f'*32))).encode(),(json.dumps(initial)+json.dumps(dict(terminal,receipt={'state':phase,'transfer_id':'f'*32}))).encode()]:
                    with self.assertRaises(RuntimeError): f.decode_cli(action,bad,args)
                wrong=copy.deepcopy(terminal);wrong['command']['machine_id']='f'*32
                with self.assertRaises(RuntimeError): f.decode_cli(action,(json.dumps(initial)+json.dumps(wrong)).encode(),args)
        with self.assertRaises(json.JSONDecodeError): f.decode_cli('session',b'{} {}',[])

    def test_stdio_browser_worker_preserves_process_and_nonce(self):
        server=self.root/'server'
        server.write_text('#!'+os.sys.executable+'\nimport sys,json\nfor line in sys.stdin:\n q=json.loads(line); print(json.dumps({"receipt_id":q["receipt_id"],"completed":True}),flush=True)\n')
        server.chmod(0o700)
        worker=f.BrowserWorker(str(server),time.monotonic()+5)
        pid=worker.child.pid
        try:
            worker.phase(self.config,'a'*32,2);worker.barrier('stop','c'*32,2);worker.phase(self.config,'b'*32,2)
            self.assertEqual(worker.child.pid,pid)
        finally: worker.close()
        self.assertEqual(worker.child.returncode,0)

    def test_stdio_worker_wrong_nonce_and_overflow_refused(self):
        for mode in ('nonce','overflow'):
            server=self.root/('bad-'+mode)
            text='import sys,json; sys.stdin.readline(); '
            text+=('print(json.dumps({"receipt_id":"wrong","completed":True}),flush=True)' if mode=='nonce' else 'sys.stdout.write("x"*8193); sys.stdout.flush()')
            server.write_text('#!'+os.sys.executable+'\n'+text+'\n');server.chmod(0o700)
            worker=f.BrowserWorker(str(server),time.monotonic()+5)
            try:
                with self.assertRaises(RuntimeError):worker.phase(self.config,'a'*32,2)
            finally:worker.close(force=True)

    def fake_run(self, failure=None):
        outer = self
        class Run(f.Workflow):
            def __init__(self):
                super().__init__(outer.c, outer.work)
                self.calls = []
                self.launch = dict(id=MACHINE, project_id=P, template_id=TEMPLATE,
                                   operation_id=OP, current_operation_id=OP, generation=1)
                self.row = None
            def cli(self, action, args=(), role='operator', **kw):
                self.calls.append((action, list(args), role))
                if action == 'session': return {'user':dict(id=self.c['profiles'][role]['user_id'], platform_admin=failure == 'admin' and role == 'operator')}
                if action == 'projects': return {'projects':[{'id':FOREIGN if role=='foreign' else P,'role':role}]}
                if action == 'templates': return {'can_manage':True,'templates':[{'id':TEMPLATE}]}
                if action == 'machines': return {'machines': [self.row] if self.row else []}
                if action == 'file-upload':
                    self.file = Path(args[-1]).read_bytes()
                    return {'phase': 'committed'}
                if action == 'file-download':
                    path = Path(args[-1])
                    corrupt = failure == 'reconnect_file' and path.name == 'download-reconnected.bin'
                    path.write_bytes(b'changed' if corrupt else self.file)
                    path.chmod(0o600)
                    return {'phase': 'released'}
                if action in ('create', 'start'):
                    if failure == 'lost_create': raise TimeoutError()
                    if action == 'start':
                        self.launch.update(current_operation_id=START, generation=3 if failure == 'generation_gap' else 2)
                    self.row = dict(self.launch, lifecycle_operation_id=self.launch['current_operation_id'],
                                    desired_state='running', observed_state='running', runtime_current=True)
                    if action == 'start':
                        if failure == 'other_start': self.row['current_operation_id'] = 'f' * 32
                        if failure == 'generation_mismatch': self.row['generation'] = 3
                    return {'machine': self.launch.copy()}
                if action in ('stop', 'delete'):
                    state, op = ('stopped', STOP) if action == 'stop' else ('deleted', DELETE)
                    self.row.update(lifecycle_operation_id=op, desired_state=state, observed_state=state, runtime_current=False)
                    if failure == 'other_stop': self.row['lifecycle_operation_id'] = 'f' * 32
                    current = self.launch['current_operation_id']
                    if failure == 'stale_delete' and action == 'delete': current = OP
                    return {'stop' if action == 'stop' else 'deletion':
                            dict(machine_id=MACHINE, operation_id=op, create_operation_id=current)}
                raise AssertionError(action)
            def wait_operation(self, operation):
                if failure == 'operation': raise RuntimeError('terminal failure')
            def install_package(self):
                if failure == 'install': raise RuntimeError('incomplete install')
            def execute(self, argv, suffix, timeout_ms=30000):
                if suffix.startswith('package-'):
                    if failure == 'reconnect_package' and suffix == 'package-reconnected': return 'install ok installed\t2.10-4'
                    if failure == 'removed' and suffix == 'package-cold': return 'deinstall ok config-files\t2.10-3'
                    return 'install ok installed\t2.10-3'
                if suffix.startswith('storage-'):
                    if failure == 'reconnect_storage' and suffix == 'storage-reconnected':
                        return STORAGE.replace('64528', '64529')
                    return STORAGE
                if suffix.startswith('marker-'):
                    if failure == 'reconnect_marker' and suffix == 'marker-reconnected': return 'other'
                    return '' if failure == 'persistence' and suffix == 'marker-cold' else self.report['run_id']
                if failure == 'reconnect_boot' and suffix == 'boot-reconnected': return BOOT + '3'
                if suffix == 'boot-cold':
                    return {'empty_boot': '', 'invalid_boot': 'partial', 'same_boot': BOOT + '1',
                            'nil_boot': '00000000-0000-0000-0000-000000000000'}.get(failure, BOOT + '2\n')
                return BOOT + '1\n'
            def browser(self, phase, generation):
                self.calls.append(('browser', phase, generation))
                if failure == 'browser' or failure == 'postdelete_browser' and phase=='deleted': raise RuntimeError('missing receipt')
        return Run()

    def test_failure_never_deletes_or_sweeps_machine(self):
        for failure in ('admin', 'lost_create', 'operation', 'install', 'browser', 'persistence',
                        'other_stop', 'other_start', 'generation_gap', 'generation_mismatch',
                        'empty_boot', 'invalid_boot', 'same_boot', 'nil_boot', 'removed'):
            with self.subTest(failure=failure):
                path = self.work / 'result.json'; path.unlink(missing_ok=True)
                run = self.fake_run(failure)
                with self.assertRaises((RuntimeError, TimeoutError)): run.run()
                self.assertFalse(any(c[0]=='delete' for c in run.calls))
                self.assertFalse(json.loads(path.read_text())['completed'])
                if failure=='lost_create':
                    self.assertIn('create_request', run.report); self.assertNotIn('machine_id', run.report)

    def test_success_cleanup_only_exact_new_machine(self):
        run = self.fake_run(); run.run()
        deletes = [x for x in run.calls if x[0]=='delete']
        self.assertEqual(len(deletes),1)
        self.assertEqual(deletes[0][1][:4],['--project',P,'--machine',MACHINE])
        self.assertTrue(run.report['completed']); self.assertTrue(run.report['machine_deletion_observed'])

        report = json.loads((self.work / 'result.json').read_text())
        for phase in ('initial', 'reconnected', 'cold'):
            self.assertEqual(report['persistence'][phase]['package_status'], 'install ok installed')
            self.assertEqual(report['persistence'][phase]['package_version'], '2.10-3')
            self.assertTrue(report['persistence'][phase]['marker_verified'])
            self.assertEqual(report['persistence'][phase]['file_sha256'], report['file_sha256'])
        transfers = [(action, Path(args[-1]).name) for action, args, _ in run.calls if action.startswith('file-')]
        self.assertEqual(transfers, [('file-upload', 'upload.bin'), ('file-download', 'download-initial.bin'),
                                     ('file-download', 'download-reconnected.bin'), ('file-download', 'download-cold.bin')])
        self.assertEqual(report['guest_boot_ids'], {'initial': BOOT + '1', 'reconnected': BOOT + '1', 'cold': BOOT + '2'})
        for action, operation, launch, gen, state in [('create', OP, OP, 1, 'running'), ('stop', STOP, OP, 1, 'stopped'),
                                                      ('start', START, START, 2, 'running'), ('delete', DELETE, START, 2, 'deleted')]:
            self.assertEqual(report['lifecycle'][action], dict(operation_id=operation, current_operation_id=launch,
                                                               generation=gen, observed_state=state))

    def test_reconnect_drift_retains_running_machine_before_stop(self):
        for failure, reason in [('reconnect_boot', 'Guest boot changed'), ('reconnect_package', 'version differs'),
                                ('reconnect_storage', 'storage changed'), ('reconnect_marker', 'marker differs'), ('reconnect_file', 'Download hash/release differs')]:
            with self.subTest(failure=failure):
                path = self.work / 'result.json'
                path.unlink(missing_ok=True)
                run = self.fake_run(failure)
                with self.assertRaisesRegex(RuntimeError, reason):
                    run.run()
                self.assertIn(('browser', 'initial', 1), run.calls)
                self.assertFalse(any(action in ('stop', 'start', 'delete') for action, _, _ in run.calls))
                report = json.loads(path.read_text())
                self.assertEqual(report['stage'], 'reconnected_persistence')
                self.assertEqual(set(report['persistence']), {'initial'})
                self.assertFalse(report['completed'])
                self.assertTrue(report['machine_may_remain'])

    def test_delete_on_old_incarnation_never_credits_cleanup(self):
        run = self.fake_run('stale_delete')
        with self.assertRaisesRegex(RuntimeError, 'targets another incarnation'):
            run.run()
        self.assertFalse(run.report['cleanup_completed'])
        self.assertTrue(run.report['machine_may_remain'])
        self.assertEqual(sum(call[0] == 'delete' for call in run.calls), 1)

    def test_documented_linux_templates_require_data_and_ship_no_engine_packages(self):
        lab = Path(__file__).resolve().parent
        records = lab.parents[1] / 'docs/reports/evidence'
        for builder, image, count in [('linux', 'minimal', 126), ('desktop', 'desktop', 332)]:
            with self.subTest(image=image):
                doc = json.loads((records / ('rel12-' + image + '-5c2bfd537-2026-12-14.spdx.json')).read_bytes())
                debs = {p['name'] for p in doc['packages'] if p['SPDXID'].startswith('SPDXRef-deb-')}
                self.assertEqual(len(debs), count)
                self.assertIn('coreutils', debs)
                self.assertFalse(debs & {'docker.io', 'docker-ce', 'containerd', 'containerd.io', 'podman'})
                source = (lab / ('build-' + builder + '-rootfs.sh')).read_text()
                self.assertIn(r"""printf '/dev/vdb /data ext4 defaults 0 0\n' > "$root/etc/fstab" """.strip(), source)
                for unit in ('guest-agent', 'guest-file-stream'):
                    block = source.split('cat > "$root/etc/systemd/system/' + unit + '.service"', 1)[1]
                    lines = block.split('[Service]', 1)[0].splitlines()
                    for key in ('Requires=data.mount', 'After=local-fs.target data.mount', 'RequiresMountsFor=/data'):
                        self.assertIn(key, lines)

    def test_guest_storage_requires_distinct_block_devices_and_data_backing(self):
        run = self.fake_run()
        name = 'workflow-' + run.report['run_id']
        with patch.object(run, 'execute', return_value=STORAGE) as execute:
            self.assertEqual(run.guest_storage('initial')['/data/workspace/' + name], 64528)
            execute.assert_called_once_with(['/usr/bin/stat', '-c', '%f %d %r', '--', '/dev/vda', '/dev/vdb', '/',
                                             '/data', '/data/workspace', '/data/.agents-cloud-file-stream',
                                             '/data/' + name, '/data/workspace/' + name], 'storage-initial')
            for bad in [STORAGE[:-1], STORAGE + STORAGE, STORAGE.replace('64528', '64512'),
                        STORAGE.replace('61b0', '81b0'), STORAGE.replace('64512 0', '64528 0')]:
                execute.return_value = bad
                with self.assertRaises(RuntimeError):
                    run.guest_storage('initial')
            for i in range(3, 8):
                for replacement in ['a1ff 64528 0', '81a4 64512 0' if i >= 6 else '41ed 64512 0']:
                    rows = STORAGE.splitlines()
                    rows[i] = replacement
                    execute.return_value = '\n'.join(rows) + '\n'
                    with self.subTest(i=i, replacement=replacement), self.assertRaises(RuntimeError):
                        run.guest_storage('cold')

    def test_version_alone_cannot_prove_package_persistence(self):
        run = f.Workflow(self.c, self.work)
        for phase in ('initial', 'reconnected', 'cold'):
            for status in ('deinstall ok config-files', 'install ok unpacked', 'install reinstreq installed'):
                with self.subTest(phase=phase, status=status), patch.object(run, 'execute', return_value=status+'\t2.10-3'):
                    with self.assertRaisesRegex(RuntimeError, 'no longer installed'):
                        run.check_persistence(phase)

    def test_postdelete_missing_browser_proof_is_not_full_acceptance(self):
        run = self.fake_run('postdelete_browser')
        with self.assertRaises(RuntimeError): run.run()
        self.assertTrue(run.report['machine_deletion_observed']); self.assertFalse(run.report['completed']); self.assertFalse(run.report['machine_may_remain'])

    def test_existing_result_and_symlink_output_refused(self):
        f.save(self.work/'result.json',{'original':True})
        with self.assertRaises(RuntimeError): f.Workflow(self.c,self.work)
        self.assertEqual(json.loads((self.work/'result.json').read_text()),{'original':True})
        link=self.root/'work-link';link.symlink_to(self.work)
        with self.assertRaises(RuntimeError): f.Workflow(self.c,link)

UNIT_ID = 'agents-cloud-workflow-install-{}.service'


def unit_output(unit, active='active', sub='running', result='success', code='0', status='0', load='loaded', invocation='9' * 32):
    return '\n'.join([
        'Id=' + unit, 'LoadState=' + load, 'ActiveState=' + active, 'SubState=' + sub, 'Result=' + result,
        'ExecMainCode=' + code, 'ExecMainStatus=' + status, 'InvocationID=' + (invocation if load == 'loaded' else ''),
        'ExecMainStartTimestampMonotonic=1000000', 'ExecMainExitTimestampMonotonic=' + ('0' if sub == 'running' else '30800000')]) + '\n'


class DetachedInstall(Base):
    """The install starts one detached guest job and polls it with short execs."""

    def guest(self, initial='absent', polls=None, final='install ok installed\t2.10-3build1'):
        outer = self
        self.c['package_version'] = '2.10-3build1'
        exited = dict(active='active', sub='exited', code='1', status='0')
        script = list(polls if polls is not None else [{}, {}, exited])
        class Run(f.Workflow):
            def __init__(self):
                super().__init__(outer.c, outer.work); self.machine = MACHINE; self.calls = []
            def execute(self, argv, suffix, timeout_ms=30000):
                self.calls.append((suffix, list(argv), timeout_ms))
                unit = UNIT_ID.format(self.report['run_id'])
                if suffix == 'package-absent': return initial
                if suffix == 'package-installed': return final
                if suffix == 'package-install-start': return ''
                if suffix == 'package-install-evidence': return 'apt.log (last 6 KiB):\nSetting up hello (2.10-3build1) ...\n'
                if suffix.startswith('package-install-poll-'):
                    step = script.pop(0) if len(script) > 1 else script[0]
                    return unit_output(unit, **step)
                raise AssertionError(suffix)
        return Run()

    def suffixes(self, run):
        return [c[0] for c in run.calls]

    def assert_single_start(self, run):
        starts = [c for c in run.calls if c[0] == 'package-install-start']
        self.assertEqual(len(starts), 1)
        joined = ' '.join(starts[0][1])
        self.assertIn('systemd-run', joined); self.assertIn('--remain-after-exit', joined)
        self.assertIn(UNIT_ID.format(run.report['run_id']), starts[0][1])
        self.assertIn('hello=2.10-3build1', starts[0][1])
        self.assertNotIn('update', starts[0][1])
        # Every exec in the install path stays far below the 30 s guest bound.
        self.assertTrue(all(c[2] <= 15000 for c in run.calls))

    def test_success_records_job_identity_exit_and_timings(self):
        run = self.guest()
        with patch.object(f.time, 'sleep'): run.install_package()
        r = run.report['package_install']
        self.assert_single_start(run)
        self.assertEqual(r['job_id'], UNIT_ID.format(run.report['run_id']))
        self.assertEqual(r['invocation_id'], '9' * 32)
        self.assertEqual((r['exit_code'], r['result'], r['polls']), (0, 'success', 3))
        self.assertEqual(r['initial'], {'status': 'absent', 'version': ''})
        self.assertEqual(r['final'], {'status': 'install ok installed', 'version': '2.10-3build1'})
        self.assertEqual(r['states'], {'active/running': 2, 'active/exited': 1})
        self.assertEqual(r['guest_job_seconds'], 29.8)
        self.assertIn('Setting up hello', r['evidence'])
        for key in ('start_requested_at', 'start_seconds', 'elapsed_seconds', 'bound_seconds', 'job_dir'): self.assertIn(key, r)
        self.assertEqual(json.loads((self.work / 'result.json').read_text())['package_install']['exit_code'], 0)
        self.assertEqual(self.suffixes(run), ['package-absent', 'package-install-start', 'package-install-poll-1',
                                              'package-install-poll-2', 'package-install-poll-3', 'package-install-evidence', 'package-installed'])

    def test_previously_removed_package_counts_as_absent(self):
        run = self.guest(initial='deinstall ok config-files\t2.10-3build1')
        with patch.object(f.time, 'sleep'): run.install_package()
        self.assertEqual(run.report['package_install']['exit_code'], 0)

    def test_nonzero_exit_fails_with_evidence_and_no_retry(self):
        run = self.guest(polls=[{}, dict(active='failed', sub='failed', result='exit-code', code='1', status='100')])
        with patch.object(f.time, 'sleep'), self.assertRaisesRegex(RuntimeError, 'exited nonzero: 100'): run.install_package()
        self.assert_single_start(run)
        r = run.report['package_install']
        self.assertEqual((r['exit_code'], r['result']), (100, 'exit-code'))
        self.assertIn('evidence', r); self.assertNotIn('final', r)
        self.assertNotIn('package-installed', self.suffixes(run))

    def test_killed_or_runtime_timeout_job_is_not_definite_success(self):
        run = self.guest(polls=[dict(active='failed', sub='failed', result='timeout', code='2', status='9')])
        with patch.object(f.time, 'sleep'), self.assertRaisesRegex(RuntimeError, 'no definite success'): run.install_package()
        self.assertIsNone(run.report['package_install']['exit_code'])
        self.assertNotIn('package-installed', self.suffixes(run))

    def test_poll_timeout_fails_closed_without_retry(self):
        run = self.guest(polls=[{}, dict(sub='exited', code='1')])
        # A pending response at 599 s leaves just one second to sleep.
        with patch.object(run, 'seconds', return_value=120), \
                patch.object(f.time, 'monotonic', side_effect=[0, 1, 1, 599, 599, 600]), \
                patch.object(f.time, 'sleep') as sleep, \
                self.assertRaisesRegex(RuntimeError, 'did not finish within bound'):
            run.install_package()
        sleep.assert_called_once_with(1)
        self.assert_single_start(run)
        self.assertEqual(self.suffixes(run), ['package-absent', 'package-install-start', 'package-install-poll-1'])
        record = json.loads((self.work / 'result.json').read_text())['package_install']
        self.assertNotIn('exit_code', record)
        self.assertEqual(record['last_state']['SubState'], 'running')
        self.assertEqual(record['elapsed_seconds'], 600)

    def test_late_poll_response_is_saved_but_never_accepted(self):
        for state, elapsed in ((dict(sub='exited', code='1'), 600), (dict(sub='exited', code='1'), 601), ({}, 600)):
            with self.subTest(state=state, elapsed=elapsed):
                (self.work / 'result.json').unlink(missing_ok=True)
                run = self.guest(polls=[state])
                with patch.object(f.time, 'monotonic', side_effect=[0, 1, 599, elapsed]), \
                        self.assertRaisesRegex(RuntimeError, 'did not finish within bound'):
                    run.install_package()
                record = json.loads((self.work / 'result.json').read_text())['package_install']
                self.assertEqual(record['elapsed_seconds'], elapsed)
                self.assertEqual(record['last_state']['SubState'], state.get('sub', 'running'))
                self.assertNotIn('exit_code', record)
                self.assertNotIn('package-installed', self.suffixes(run))

    def test_success_just_before_deadline_retains_precise_timings(self):
        run = self.guest(polls=[dict(sub='exited', code='1')])
        with patch.object(f.time, 'monotonic', side_effect=[0, 599.9997, 599.9998, 599.9999]):
            run.install_package()
        record = json.loads((self.work / 'result.json').read_text())['package_install']
        self.assertEqual((record['start_seconds'], record['elapsed_seconds']), (599.9997, 599.9999))
        self.assertEqual(record['exit_code'], 0)

    def test_poll_count_is_bounded(self):
        run = self.guest(polls=[{}])
        with patch.object(f.time, 'sleep'), patch.object(f, 'INSTALL_MAX_POLLS', 4), \
                self.assertRaisesRegex(RuntimeError, 'poll limit'):
            run.install_package()
        self.assertEqual(run.report['package_install']['polls'], 4)

    def test_vanished_or_replaced_job_fails_closed(self):
        for case, polls, message in (('vanished', [{}, dict(load='not-found', active='inactive', sub='dead')], 'vanished'),
                                     ('replaced', [{}, dict(invocation='8' * 32)], 'identity changed'),
                                     ('stopped', [dict(active='inactive', sub='dead', code='2', status='15')], 'no definite success')):
            with self.subTest(case=case):
                (self.work / 'result.json').unlink(missing_ok=True)
                run = self.guest(polls=polls)
                with patch.object(f.time, 'sleep'), self.assertRaisesRegex(RuntimeError, message): run.install_package()
                self.assert_single_start(run)
                self.assertNotIn('package-installed', self.suffixes(run))

    def test_already_present_package_refused_before_start(self):
        for initial in ('install ok installed\t2.10-3build1', 'install ok installed\t2.10-3', 'install reinstreq half-installed\t2.10-3build1',
                        'install reinstreq not-installed\t', 'deinstall reinstreq config-files\t2.10-3build1'):
            with self.subTest(initial=initial):
                (self.work / 'result.json').unlink(missing_ok=True)
                run = self.guest(initial=initial)
                with self.assertRaisesRegex(RuntimeError, 'already present'): run.install_package()
                self.assertEqual(self.suffixes(run), ['package-absent'])

    def test_wrong_or_missing_version_after_success_refused(self):
        for final, message in (('install ok installed\t2.10-3', 'version differs'), ('absent', 'not installed'),
                               ('install ok unpacked\t2.10-3build1', 'not installed')):
            with self.subTest(final=final):
                (self.work / 'result.json').unlink(missing_ok=True)
                run = self.guest(final=final)
                with patch.object(f.time, 'sleep'), self.assertRaisesRegex(RuntimeError, message): run.install_package()

    def test_malformed_guest_output_refused(self):
        for bad in ('garbage', 'install ok installed\t1\textra'):
            with self.subTest(bad=bad), self.assertRaisesRegex(RuntimeError, 'Unrecognized dpkg'):
                (self.work / 'result.json').unlink(missing_ok=True)
                self.guest(initial=bad).install_package()
        run = self.guest(); run.execute = lambda argv, suffix, timeout_ms=0: 'Id=x\nSurprise=1\n'
        with self.assertRaisesRegex(RuntimeError, 'job status'): run.unit_state('x', 'poll')

    def test_status_script_passes_literal_dpkg_format(self):
        # The guest shell must not expand ${Status}; a fake dpkg-query echoes its format.
        run = self.guest(); seen = []
        run.execute = lambda argv, suffix, timeout_ms=0: seen.append(argv) or 'absent'
        run.package_status('probe')
        bindir = self.root / 'bin'; bindir.mkdir()
        fake = bindir / 'dpkg-query'
        fake.write_text('#!/bin/sh\nprintf "%s|%s" "$2" "$4"\n'); fake.chmod(0o700)
        out = subprocess.run(seen[0], capture_output=True, text=True, env={'PATH': str(bindir) + ':/usr/bin:/bin'}).stdout
        self.assertEqual(out, '-f=${Status}\\t${Version}|hello')
        env = {'PATH': str(bindir) + ':/usr/bin:/bin'}
        fake.write_text('#!/bin/sh\nexit 1\n')
        done = subprocess.run(seen[0], capture_output=True, text=True, env=env)
        self.assertEqual((done.returncode, done.stdout), (0, 'absent'))
        # Only "not found" (1) is absence: a fatal dpkg-query error (2) or a
        # missing tool must fail the exec, never report the package absent.
        fake.write_text('#!/bin/sh\necho dpkg-query: database locked >&2; exit 2\n')
        done = subprocess.run(seen[0], capture_output=True, text=True, env=env)
        self.assertNotEqual(done.returncode, 0); self.assertEqual(done.stdout, '')
        fake.unlink()
        done = subprocess.run(seen[0], capture_output=True, text=True, env={'PATH': str(bindir)})
        self.assertNotEqual(done.returncode, 0); self.assertNotIn('absent', done.stdout)
        fake.write_text('#!/bin/sh\nprintf "install ok installed\\t2.10-3build1"\n'); fake.chmod(0o700)
        done = subprocess.run(seen[0], capture_output=True, text=True, env=env)
        self.assertEqual((done.returncode, done.stdout), (0, 'install ok installed\t2.10-3build1'))


if __name__ == '__main__': unittest.main()
