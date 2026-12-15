"""TST-013: bounded, typed in-guest package fetches for the candidate fixture."""
import ast
import base64
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile
import time
import unittest
from types import SimpleNamespace

import guest_package_fetch as gpf

LAB=Path(__file__).parent


class FakeFetcher:
    def __init__(self,*results):
        self.results=list(results);self.calls=0
    def __call__(self):
        self.calls+=1
        return self.results.pop(0)

def ok(stdout=''):return {'exit_code':0,'timed_out':False,'stdout':stdout,'stderr':''}
def failed(stderr,code=100):return {'exit_code':code,'timed_out':False,'stdout':'','stderr':stderr}
TIMED_OUT={'exit_code':-1,'timed_out':True,'stdout':'','stderr':''}
RESOLVE='Err:1 https://snapshot.ubuntu.com/ubuntu/20261111T000000Z noble InRelease\n  Temporary failure resolving \'snapshot.ubuntu.com\'\nE: Failed to fetch'
NOT_FOUND='Err:1 https://snapshot.ubuntu.com/ubuntu noble/main amd64 Packages\n  404  Not Found [IP: 192.0.2.1 443]\nE: Failed to fetch'
HASH='E: Failed to fetch https://snapshot.ubuntu.com/ubuntu/dists/noble/main/binary-amd64/Packages.xz  Hash Sum mismatch\n   Hashes of expected file:'
BADSIG='W: GPG error: https://snapshot.ubuntu.com noble InRelease: The following signatures were invalid: BADSIG 871920D1991BC93C'


class RetryPolicyTests(unittest.TestCase):
    def run_policy(self,fetch,**kwargs):
        sleeps=[];record=[]
        try:return gpf.fetch_with_retries(fetch,'index noble/main',sleep=sleeps.append,record=record,**kwargs),sleeps,record
        except gpf.PackageFetchError as error:
            error.sleeps,error.record=sleeps,record
            raise

    def test_transient_failures_then_success(self):
        fetch=FakeFetcher(failed(RESOLVE),TIMED_OUT,ok('done'))
        result,sleeps,record=self.run_policy(fetch)
        self.assertEqual(result['stdout'],'done')
        self.assertEqual(fetch.calls,3)
        self.assertEqual(sleeps,[3,6])
        self.assertEqual([a['classification'] for a in record[0]['attempts']],['transient','transient','ok'])

    def test_first_success_does_not_sleep(self):
        fetch=FakeFetcher(ok())
        _,sleeps,record=self.run_policy(fetch)
        self.assertEqual((fetch.calls,sleeps,len(record[0]['attempts'])),(1,[],1))

    def test_transient_failures_are_bounded(self):
        fetch=FakeFetcher(*[failed(RESOLVE)]*5)
        with self.assertRaises(gpf.PackageFetchExhaustedError) as caught:self.run_policy(fetch)
        self.assertEqual(fetch.calls,gpf.ATTEMPTS)
        self.assertEqual(caught.exception.sleeps,[3,6])
        self.assertEqual(caught.exception.kind,'transient_exhausted')
        self.assertIn('index noble/main',str(caught.exception))

    def test_timeouts_retry_then_fail_typed(self):
        for timeout in (TIMED_OUT,failed('',124),failed('',137)):
            with self.subTest(timeout=timeout):
                fetch=FakeFetcher(*[timeout]*3)
                with self.assertRaises(gpf.PackageFetchExhaustedError) as caught:self.run_policy(fetch)
                self.assertEqual(fetch.calls,3)
                self.assertTrue(all(a['classification']=='transient' for a in caught.exception.attempts))

    def test_permanent_failure_is_not_retried(self):
        for result in (failed(NOT_FOUND),failed('E: Malformed entry 1 in list file'),{'exit_code':'0','timed_out':False},None):
            with self.subTest(result=result):
                fetch=FakeFetcher(result,ok())
                with self.assertRaises(gpf.PackageFetchPermanentError) as caught:self.run_policy(fetch)
                self.assertEqual((fetch.calls,caught.exception.sleeps),(1,[]))
                self.assertNotIsInstance(caught.exception,gpf.PackageFetchIntegrityError)

    def test_corrupt_or_unsigned_download_is_refused_without_retry(self):
        for result in (failed(HASH),failed(BADSIG),failed('NO_PUBKEY 871920D1991BC93C'),
                       failed('E: The repository is not signed.'),failed('E: There were unauthenticated packages and -y was used without --allow-unauthenticated'),
                       {'exit_code':-1,'timed_out':True,'stdout':'','stderr':HASH},
                       {'exit_code':0,'timed_out':False,'stdout':'','stderr':BADSIG}):
            with self.subTest(result=result):
                fetch=FakeFetcher(result,ok())
                with self.assertRaises(gpf.PackageFetchIntegrityError) as caught:self.run_policy(fetch)
                self.assertEqual((fetch.calls,caught.exception.sleeps),(1,[]))
                self.assertEqual(caught.exception.kind,'integrity')

    def test_corruption_after_transient_failure_still_refused(self):
        fetch=FakeFetcher(failed(RESOLVE),failed(HASH),ok())
        with self.assertRaises(gpf.PackageFetchIntegrityError):self.run_policy(fetch)
        self.assertEqual(fetch.calls,2)

    def test_typed_errors_remain_runtime_errors(self):
        for kind in (gpf.PackageFetchPermanentError,gpf.PackageFetchIntegrityError,gpf.PackageFetchExhaustedError):
            self.assertTrue(issubclass(kind,gpf.PackageFetchError) and issubclass(kind,RuntimeError))

    def test_retry_stops_when_fixture_budget_says_so(self):
        fetch=FakeFetcher(failed(RESOLVE),ok())
        with self.assertRaises(gpf.PackageFetchExhaustedError) as caught:self.run_policy(fetch,may_retry=lambda:False)
        self.assertEqual((fetch.calls,caught.exception.sleeps),(1,[]))

    def test_attempt_bound_is_validated(self):
        for bad in (0,6,'3',True):
            with self.subTest(bad=bad),self.assertRaises(ValueError):
                gpf.fetch_with_retries(FakeFetcher(ok()),'x',attempts=bad,sleep=lambda _:None)


class GuestCommandTests(unittest.TestCase):
    SOURCE='deb [arch=amd64 signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg check-valid-until=no] https://snapshot.ubuntu.com/ubuntu/20261111T000000Z/ noble main'
    WEAKENERS=('trusted=yes','allow-insecure','allow-unauthenticated','AllowInsecureRepositories','AllowDowngradeToInsecureRepositories',
               'AllowUnauthenticated','Check-Valid-Until=false','check-date=no','--force-','Verify-Peer','Verify-Host','http://')

    def commands(self):
        return [gpf.index_update_argv(self.SOURCE),gpf.download_argv('hello'),gpf.install_argv('hello')]

    def test_no_command_weakens_verification(self):
        for argv in self.commands():
            text=' '.join(argv)
            for weakener in self.WEAKENERS:self.assertNotIn(weakener,text)
        self.assertEqual(gpf.index_update_argv(self.SOURCE)[-1],self.SOURCE)

    def test_fetches_are_bounded_below_the_guest_exec_limit(self):
        for argv in self.commands()[:2]:
            self.assertIn(gpf.GUEST_TIMEOUT+' apt-get',argv[2])
            for option in ('Acquire::Retries=0','Acquire::http::Timeout=8','Acquire::https::Timeout=8'):self.assertIn(option,argv[2])
        self.assertIn('APT::Update::Error-Mode=any',gpf.index_update_argv(self.SOURCE)[2])
        self.assertIn('--download-only',gpf.download_argv('hello')[2])
        self.assertIn('--no-download',gpf.install_argv('hello')[2])
        self.assertNotIn('timeout',gpf.install_argv('hello')[2])
        self.assertEqual(gpf.GUEST_TIMEOUT,'timeout --kill-after=2s 24s')  # 24 s + 2 s kill < 30 s guest exec bound

    @unittest.skipUnless(shutil.which('timeout') and shutil.which('sh'),'needs sh and timeout')
    def test_guest_scripts_with_fake_apt(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            def fake(name,body):
                path=root/name;path.write_text('#!/bin/sh\n'+body);path.chmod(0o755)
            fake('apt-get','printf "%s\\n" "$*" >>"$FAKE_LOG"; exit "${FAKE_APT_EXIT:-0}"\n')
            fake('apt-cache','printf "hello:\\n  Installed: (none)\\n  Candidate: 2.10-3build2\\n"\n')
            fake('dpkg-query','printf 2.10-3build2\n')
            log=root/'log';env=dict(os.environ,PATH=str(root)+':'+os.environ['PATH'],FAKE_LOG=str(log))
            # The guest's /tmp source file is written by the update script; run it in a private copy.
            update=[a.replace('/tmp/candidate-apt-source.list',str(root/'source.list')) for a in gpf.index_update_argv(self.SOURCE)]
            for argv in (update,gpf.download_argv('hello'),gpf.install_argv('hello')):
                done=subprocess.run(argv,env=env,capture_output=True,text=True,timeout=20)
                self.assertEqual(done.returncode,0,done.stderr)
            self.assertEqual((root/'source.list').read_text(),self.SOURCE+'\n')
            calls=log.read_text().splitlines()
            self.assertTrue(calls[0].endswith(' update'))
            self.assertIn('--download-only',calls[1]);self.assertTrue(calls[1].endswith('install hello=2.10-3build2'))
            self.assertIn('--no-download',calls[2]);self.assertTrue(calls[2].endswith('install hello=2.10-3build2'))
            done=subprocess.run(gpf.install_argv('hello'),env=env,capture_output=True,text=True,timeout=20)
            self.assertEqual(done.stdout,'2.10-3build2')
            done=subprocess.run(update,env=dict(env,FAKE_APT_EXIT='100'),capture_output=True,text=True,timeout=20)
            self.assertEqual(done.returncode,100)

    @unittest.skipUnless(shutil.which('timeout') and shutil.which('sh'),'needs sh and timeout')
    def test_hanging_fetch_is_stopped_inside_the_guest_and_is_transient(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            # Like apt's acquire methods, the fake leaves a child behind; the in-guest
            # timeout must stop the whole group so no fetcher outlives the attempt.
            (root/'apt-get').write_text('#!/bin/sh\nsleep 60 </dev/null >/dev/null 2>&1 &\necho $! >"$FAKE_CHILD"\nexec sleep 60\n');(root/'apt-get').chmod(0o755)
            argv=[a.replace('/tmp/candidate-apt-source.list',str(root/'source.list')) for a in gpf.index_update_argv(self.SOURCE)]
            argv[2]=argv[2].replace(gpf.GUEST_TIMEOUT,'timeout --kill-after=1s 1s')
            started=time.monotonic()
            done=subprocess.run(argv,env=dict(os.environ,PATH=str(root)+':'+os.environ['PATH'],FAKE_CHILD=str(root/'child')),capture_output=True,text=True,timeout=20)
            self.assertLess(time.monotonic()-started,10)
            self.assertIn(done.returncode,gpf.TIMEOUT_EXIT_CODES)
            self.assertEqual(gpf.classify({'exit_code':done.returncode,'timed_out':False,'stdout':'','stderr':done.stderr}),'transient')
            child=int((root/'child').read_text())
            for _ in range(50):
                try:os.kill(child,0)
                except ProcessLookupError:break
                time.sleep(0.1)
            else:
                os.kill(child,9)
                self.fail('fetch child outlived the in-guest timeout')


class FixtureWiringTests(unittest.TestCase):
    def source(self):return (LAB/'linux_product_fixture.py').read_text()

    def test_package_stage_routes_every_fetch_through_the_policy(self):
        source=self.source()
        stage=source[source.index('# TST-013:'):source.index("progress.update(package='hello'")]
        self.assertIn("signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg",stage)
        self.assertIn("for suite in ('noble','noble-updates','noble-security'):",stage)
        self.assertIn("for component in ('main',):",stage)
        self.assertEqual(stage.count('fetch_with_retries('),2)  # index loop, archive download
        self.assertIn('package_retry_budget=lambda:deadline-time.monotonic()>180',stage)
        self.assertEqual(stage.count('record=package_fetches,may_retry=package_retry_budget)'),2)
        self.assertIn("fetch_with_retries(package_fetch(index_update_argv(source))",stage)
        self.assertIn("fetch_with_retries(package_fetch(download_argv('hello'))",stage)
        self.assertIn("package=execute(install_argv('hello'),package_diagnostics=True).strip()",stage)
        self.assertNotIn('apt-get',stage)
        self.assertEqual(source.count('completed_result=True'),1)

    def test_candidate_package_absence_requires_a_definite_result_on_both_guests(self):
        from linux_product_fixture import install_candidate_package

        with tempfile.TemporaryDirectory() as directory:
            query=Path(directory)/'dpkg-query'
            query.write_text('#!/bin/sh\n[ "$*" = "-W hello" ] || exit 2\nprintf "%s" "$RECORD"\nexit "$STATUS"\n')
            query.chmod(0o755)
            for guest in ('primary','peer'):
                for status,record in ((1,''),(1,'\n'),(0,'hello 2.10'),(1,'hello 2.10'),(2,''),(126,''),(None,'')):
                    with self.subTest(guest=guest,status=status,record=record):
                        progress={}
                        calls=[]
                        def execute(argv,machine_id='primary',package_diagnostics=False,completed_result=False):
                            # Never execute an apt command, even when testing the peer.
                            if completed_result:
                                return ok()
                            if package_diagnostics:
                                self.assertEqual(argv,gpf.install_argv('hello'))
                                calls.append('install')
                                return '2.10'
                            calls.append(machine_id)
                            code,output=(status,record) if machine_id==guest else (1,'')
                            path=directory if code is not None else str(Path(directory)/'missing')
                            result=subprocess.run(argv,env=dict(PATH=path,STATUS=str(code),RECORD=output),
                                                  capture_output=True,text=True,timeout=5)
                            if result.returncode:
                                raise RuntimeError('guest command failed')
                            return result.stdout

                        deadline=time.monotonic()+600
                        if status==1 and not record:
                            self.assertEqual(install_candidate_package(execute,'peer',progress,deadline),'2.10')
                            self.assertEqual(calls,['primary','install','peer'])
                            self.assertTrue(progress['peer_package_unchanged'])
                        else:
                            with self.assertRaisesRegex(RuntimeError,'guest command failed'):
                                install_candidate_package(execute,'peer',progress,deadline)
                            self.assertEqual(calls,['primary'] if guest=='primary' else ['primary','install','peer'])
                            self.assertNotIn('peer_package_unchanged',progress)
                            self.assertNotIn('package_installed',progress)

    def execute_scope(self,rows,budget=None):
        tree=ast.parse(self.source())
        execute=next(node for node in ast.walk(tree) if isinstance(node,ast.FunctionDef) and node.name=='execute')
        compiled=compile(ast.Module(body=[execute],type_ignores=[]),'fixture-execute','exec')
        rows=list(rows);calls=[]
        def run(argv,**kwargs):
            calls.append(argv)
            return SimpleNamespace(returncode=0,stdout=json.dumps(rows.pop(0)).encode())
        def check(value,message):
            if not value:raise RuntimeError(message)
        progress={'exec_attempts':[]};exec_ids=[]
        scope=dict(mid='a'*32,deadline=time.monotonic()+1000,check=check,checkpoint_io_reliability=False,helper_exec_budget=budget,secrets=secrets,
                   time=time,json=json,subprocess=SimpleNamespace(run=run),vmctl=Path('/fixture/vmctl'),common=[],project='p',progress=progress,exec_ids=exec_ids,base64=base64)
        exec(compiled,scope)
        return scope['execute'],calls,progress,exec_ids

    def row(self,status='completed',exit_code=0,timed_out=False,truncated=False,stderr=b''):
        return dict(id=secrets.token_hex(16),machine_id='a'*32,status=status,result=dict(exit_code=exit_code,timed_out=timed_out,truncated=truncated,
                    stdout=base64.b64encode(b'out').decode(),stderr=base64.b64encode(stderr).decode()))

    def test_completed_failure_is_returned_for_the_policy_with_fresh_requests(self):
        budget_calls=[]
        budget=SimpleNamespace(before=lambda machine:budget_calls.append('before') or 4,after=lambda machine,before:budget_calls.append(('after',before)))
        rows=[self.row(exit_code=-1,timed_out=True),self.row(exit_code=100,stderr=b'Temporary failure resolving'),self.row()]
        execute,calls,progress,exec_ids=self.execute_scope(rows,budget)
        fetch=lambda:execute(['/bin/true'],package_diagnostics=True,completed_result=True)
        result=gpf.fetch_with_retries(fetch,'index noble/main',sleep=lambda _:None)
        self.assertEqual(result['stdout'],'out')
        keys=[argv[argv.index('--request')+1] for argv in calls]
        self.assertEqual(len(set(keys)),3)  # new requests, never a replay of one key
        self.assertEqual(len(progress['exec_attempts']),3)
        self.assertEqual(exec_ids,[progress['exec_attempts'][2]['exec_id']])
        self.assertEqual(budget_calls,['before',('after',4)]*3)
        self.assertEqual(progress['exec_attempts'][1]['package_stderr'],'Temporary failure resolving')

    def test_unknown_or_truncated_package_fetch_still_stops(self):
        for row in (self.row(status='unknown',exit_code=None),self.row(status='unknown',exit_code=0),self.row(status='unknown',exit_code=-1,timed_out=True),
                    self.row(truncated=True),self.row(exit_code=None),dict(self.row(),machine_id='b'*32)):
            with self.subTest(row=row):
                execute,calls,_,_=self.execute_scope([row,self.row()])
                fetch=lambda:execute(['/bin/true'],completed_result=True)
                with self.assertRaisesRegex(RuntimeError,'no automatic retry'):gpf.fetch_with_retries(fetch,'x',sleep=lambda _:None)
                self.assertEqual(len(calls),1)

    def test_default_execute_still_never_retries(self):
        execute,calls,_,_=self.execute_scope([self.row(exit_code=-1,timed_out=True)])
        with self.assertRaisesRegex(RuntimeError,'no automatic retry'):execute(['/bin/true'])
        self.assertEqual(len(calls),1)


if __name__=='__main__':
    unittest.main()
