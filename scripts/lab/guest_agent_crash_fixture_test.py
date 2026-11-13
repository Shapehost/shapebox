import unittest
from unittest.mock import patch
import guest_agent_crash_fixture as fixture

PATH = '/data/guest-crash-' + 'a' * 32 + '.pid'
AGENT = 'b' * 64
BOOT = '01234567-89ab-cdef-0123-456789abcdef'


def process_stat(pid, start, comm='guest-agent'):
    # Linux /proc/PID/stat fields3..22: state plus18 intervening fields,starttime.
    return f'{pid} ({comm}) ' + ' '.join(['S'] + ['0'] * 18 + [str(start)])


def snapshot(pid=100, start=1000, restarts=0, boot=BOOT, unit='c' * 64,
             shell_pid=200, shell_start=2000, shell_comm='sh'):
    return '\n'.join([
        f'pid={pid}', f'stat={process_stat(pid,start)}', f'restarts={restarts}',
        f'boot={boot}', f'unit_hash={unit}', f'shell_pid={shell_pid}',
        'shell_stat=' + ('gone' if shell_start is None else process_stat(shell_pid,shell_start,shell_comm))
    ]) + '\n'


class FakeExecute:
    def __init__(self, before=None, after=None, outcome='unknown', kill_error=None):
        self.before = before or snapshot()
        self.after = after or snapshot(pid=101, start=3000, restarts=1, shell_start=None)
        self.outcome = outcome
        self.kill_error = kill_error
        self.calls = []
        self.snapshots = 0

    def __call__(self, argv, **kwargs):
        self.calls.append((argv, kwargs))
        if argv[2] == fixture.SNAPSHOT:
            self.snapshots += 1
            return self.before if self.snapshots == 1 else self.after
        if argv[2] == fixture.KILL:
            if self.kill_error:
                raise self.kill_error
            return {'status': self.outcome}
        return ''

    def kills(self):
        return [(a,k) for a,k in self.calls if a[2] == fixture.KILL]


class GuestAgentCrashTests(unittest.TestCase):
    def setUp(self):
        sleeper = patch.object(fixture.time, 'sleep')
        self.sleep = sleeper.start()
        self.addCleanup(sleeper.stop)

    def test_process_identity_uses_rightmost_comm_delimiter(self):
        self.assertEqual(fixture.identity(process_stat(100, 4567, 'shell ) comm with spaces')), (100,4567))
        for raw in ['1 (init) '+ ' '.join(['S']+['0']*19), '100 (short) S 0']:
            with self.subTest(raw=raw), self.assertRaises((RuntimeError,ValueError,IndexError)):
                fixture.identity(raw)

    def test_snapshot_rejects_duplicate_keys_pid_mismatch_and_negative_restart(self):
        values = [snapshot()+'pid=100\n', snapshot().replace('pid=100\n','pid=999\n',1),
                  snapshot(restarts=-1), snapshot().replace('shell_pid=200','shell_pid=201'),
                  snapshot(unit='not-a-hash'), snapshot(boot='invalid')]
        for raw in values:
            with self.subTest(raw=raw), self.assertRaises((RuntimeError,ValueError)):
                fixture.parse_snapshot(raw)

    def test_exact_probe_and_agent_hash_required_before_execution(self):
        self.assertIsNotNone(fixture.PROBE.fullmatch(PATH))
        for path, agent in [(PATH+'\n',AGENT),('/data/../etc/passwd',AGENT),(PATH+'/child',AGENT),
                            (PATH.replace('a','A'),AGENT),(PATH,'invalid')]:
            run = FakeExecute()
            with self.subTest(path=path), self.assertRaises(RuntimeError):
                fixture.restart(run,path,agent)
            self.assertEqual(run.calls,[])

    def test_unknown_or_completed_kill_sent_once_and_never_retried(self):
        for outcome in ['unknown','completed']:
            with self.subTest(outcome=outcome):
                run=FakeExecute(outcome=outcome)
                result=fixture.restart(run,PATH,AGENT)
                self.assertTrue(result['old_shell_gone'])
                self.assertEqual(result['old_pid'],100)
                self.assertEqual(result['new_pid'],101)
                self.assertEqual(len(run.kills()),1)
                argv,kwargs=run.kills()[0]
                self.assertEqual(argv[3:],['sh','100','1000'])
                self.assertEqual(kwargs,{'allow_owner_loss':True})
                self.assertEqual(len(run.calls),4)

    def test_kill_error_or_rejection_never_retries_or_claims_restart(self):
        for run in [FakeExecute(kill_error=RuntimeError('transport loss')), FakeExecute(outcome='rejected')]:
            with self.subTest(run=run), self.assertRaises(RuntimeError):
                fixture.restart(run,PATH,AGENT)
            self.assertEqual(len(run.kills()),1)
            self.assertEqual(len(run.calls),2)

    def test_same_shell_identity_is_rejected_but_pid_reuse_is_not_false_survival(self):
        survived=FakeExecute(after=snapshot(pid=101,start=3000,restarts=1))
        with self.assertRaisesRegex(RuntimeError,'Old shell survived'):
            fixture.restart(survived,PATH,AGENT)
        reused=FakeExecute(after=snapshot(pid=101,start=3000,restarts=1,shell_start=9999,shell_comm='unrelated'))
        result=fixture.restart(reused,PATH,AGENT)
        self.assertTrue(result['old_shell_gone'])
        self.assertEqual(len(reused.kills()),1)

    def test_boot_unit_restart_and_agent_identity_invariants(self):
        cases=[snapshot(pid=101,start=3000,restarts=1,boot='f'*36,shell_start=None),
               snapshot(pid=101,start=3000,restarts=1,unit='d'*64,shell_start=None),
               snapshot(pid=101,start=3000,restarts=0,shell_start=None),
               snapshot(pid=101,start=3000,restarts=2,shell_start=None),
               snapshot(pid=100,start=3000,restarts=1,shell_start=None),
               snapshot(pid=101,start=3000,restarts=1,shell_pid=201,shell_start=None)]
        for after in cases:
            run=FakeExecute(after=after)
            with self.subTest(after=after),self.assertRaises(RuntimeError):
                fixture.restart(run,PATH,AGENT)
            self.assertEqual(len(run.kills()),1)

    def test_missing_original_shell_denies_before_kill(self):
        run=FakeExecute(before=snapshot(shell_start=None))
        with self.assertRaisesRegex(RuntimeError,'Original shell already absent'):
            fixture.restart(run,PATH,AGENT)
        self.assertEqual(run.kills(),[])


if __name__ == '__main__':
    unittest.main()
