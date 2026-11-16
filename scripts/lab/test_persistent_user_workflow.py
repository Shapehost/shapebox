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

P, FOREIGN, TEMPLATE, MACHINE, OP = [c * 32 for c in 'abcde']


class Fixture(unittest.TestCase):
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
            def __init__(self): super().__init__(outer.c, outer.work); self.calls=[]
            def cli(self, action, args=(), role='operator', **kw):
                self.calls.append((action, list(args), role))
                if action == 'session': return {'user':dict(id=self.c['profiles'][role]['user_id'], platform_admin=failure == 'admin' and role == 'operator')}
                if action == 'projects': return {'projects':[{'id':FOREIGN if role=='foreign' else P,'role':role}]}
                if action == 'templates': return {'can_manage':True,'templates':[{'id':TEMPLATE}]}
                if action == 'machines': return {'machines':[]}
                if action == 'create':
                    if failure == 'lost_create': raise TimeoutError()
                    return {'machine':dict(id=MACHINE,project_id=P,template_id=TEMPLATE,current_operation_id=OP)}
                if action == 'stop': return {'stop':{'operation_id':OP}}
                if action == 'start': return {'machine':{'current_operation_id':OP}}
                if action == 'delete': return {'deletion':{'operation_id':OP}}
                raise AssertionError(action)
            def wait_operation(self, operation):
                if failure == 'operation': raise RuntimeError('terminal failure')
            def wait_machine(self, state):
                return dict(generation=2 if self.report['stage']=='cold_restart' else 1,current_operation_id=('f'*32 if self.report['stage']=='cold_restart' else OP))
            def execute(self, argv, suffix):
                if failure == 'install' and suffix=='package-install': raise RuntimeError('incomplete install')
                return '00000000-0000-0000-0000-00000000000' + ('2' if suffix=='boot-cold' else '1')
            def check_persistence(self, phase):
                if failure == 'persistence' and phase=='cold': raise RuntimeError('lost data')
            def browser(self, phase, generation):
                if failure == 'browser' or failure == 'postdelete_browser' and phase=='deleted': raise RuntimeError('missing receipt')
        return Run()

    def test_failure_never_deletes_or_sweeps_machine(self):
        for failure in ('admin', 'lost_create', 'operation', 'install', 'browser', 'persistence'):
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

if __name__ == '__main__': unittest.main()
