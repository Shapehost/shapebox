"""Synthetic cycle ledger fixtures. No host, inventory or receipt access."""
import contextlib
import io
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lw18_campaigns as ledger  # noqa: E402


def row(campaign, run, **changes):
    count = 2 if campaign.endswith('_2') else 100
    result = dict(campaign=campaign, run=run, host='B', profile='desktop',
                  release='release-n', harness='commit-a', assertions='proof-' + run,
                  cleanup='cleanup-' + run, cleanup_ok=True, attempted=count,
                  passed=count, failed=0, unverified=0)
    if campaign == 'android_2':
        result['cold_ready'] = True
    result.update(changes)
    return result


class Campaigns(unittest.TestCase):
    def invoke(self, rows, accepted=False, args=()):
        raw = rows if isinstance(rows, bytes) else json.dumps(rows).encode()
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = ledger.main(args, io.BytesIO(raw))
        self.assertNotIn('private', out.getvalue() + err.getvalue())
        if not accepted:
            self.assertEqual(code, 1)
            self.assertEqual(out.getvalue(), '')
            return
        self.assertEqual((code, err.getvalue()), (0, ''))
        result = json.loads(out.getvalue())
        self.assertIs(result['admission'], False)
        self.assertIs(result['qualification'], False)
        return result

    def test_five_separate_campaigns(self):
        rows = [row('linux_disk_100', 'disk'), row('linux_network_2', 'short'),
                row('linux_network_100', 'long'), row('android_2', 'cold', profile='mobile'),
                row('android_100', 'warm', profile='mobile')]
        report = self.invoke(rows, True)
        self.assertEqual(report['runs'], 5)
        self.assertEqual(report['incomplete_runs'], 0)
        self.assertEqual(report['missing_prior_two_cycle_context'], 0)
        self.assertEqual(report['campaigns_without_complete_run'], [])

    def test_partial_runs_never_pool(self):
        rows = [row('linux_disk_100', host, host=host, attempted=50, passed=50,
                    failure='interruption-' + host) for host in ('A', 'B')]
        report = self.invoke(rows, True)
        self.assertEqual(report['incomplete_runs'], 2)
        self.assertEqual(report['undiagnosed_runs'], 2)
        self.assertIn('linux_disk_100', report['campaigns_without_complete_run'])
        self.assertEqual(report['linux_disk_100_complete_host_aliases'], 0)
        self.assertEqual(report['linux_disk_100_max_host_aliases_per_context'], 0)

    def test_distinct_linux_disk_host_aliases(self):
        first = row('linux_disk_100', 'first', host='private-B')
        second = row('linux_disk_100', 'second', host='private-A')
        key = 'linux_disk_100_complete_host_aliases'
        self.assertEqual(self.invoke([first, second], True)[key], 2)
        for other in (dict(second, host=first['host']),
                      dict(second, host=first['host'], release='patched', harness='commit-b'),
                      dict(second, cleanup_ok=False, failure='cleanup'),
                      dict(second, failure='unresolved'),
                      dict(second, campaign='linux_network_100'),
                      dict(second, campaign='android_100')):
            with self.subTest(run=other['run'], campaign=other['campaign']):
                report = self.invoke([first, other], True)
                self.assertEqual(report[key], 1)
                self.assertEqual(report['linux_disk_100_max_host_aliases_per_context'], 1)

    def test_linux_disk_comparable_hosts(self):
        first = row('linux_disk_100', 'first', host='private-A')
        second = row('linux_disk_100', 'second', host='private-B')
        key = 'linux_disk_100_max_host_aliases_per_context'
        for field in ('profile', 'release', 'harness'):
            with self.subTest(field=field):
                changed = dict(second, **{field: 'private-other'})
                report = self.invoke([first, changed], True)
                self.assertEqual(report['linux_disk_100_complete_host_aliases'], 2)
                self.assertEqual(report[key], 1)

        # A fresh run on B can supply the missing match. Neither repeated
        # runs on A nor a third host in another context increase the maximum.
        failed = row('linux_disk_100', 'old', host='private-B', cleanup_ok=False,
                     failure='incident', diagnosis='review')
        repeat = row('linux_disk_100', 'repeat', host='private-A')
        third = row('linux_disk_100', 'third', host='private-C', release='private-other')
        rows = [first, failed, repeat, third]
        self.assertEqual(self.invoke(rows, True)[key], 1)
        rows.append(dict(second, rerun_of='old'))
        report = self.invoke(rows, True)
        self.assertEqual(report['linux_disk_100_complete_host_aliases'], 3)
        self.assertEqual(report[key], 2)

    def test_unverified_and_diagnosed_rerun(self):
        prior = row('linux_network_100', 'old', attempted=14, passed=12, failed=1,
                    unverified=1, failure='incident', diagnosis='review')
        rerun = row('linux_network_100', 'new', rerun_of='old', release='patched')
        report = self.invoke([prior, rerun], True)
        self.assertEqual(report['incomplete_runs'], 1)
        self.assertEqual(report['undiagnosed_runs'], 0)
        self.assertEqual(report['missing_prior_two_cycle_context'], 2)
        self.assertNotIn('linux_network_100', report['campaigns_without_complete_run'])
        self.invoke([rerun, prior])
        self.invoke([prior, dict(rerun, campaign='linux_disk_100')])
        self.invoke([prior, dict(rerun, rerun_of='absent')])
        del prior['diagnosis']
        self.invoke([prior, rerun])

    def test_no_two_cycle_credit_across_contexts(self):
        short = row('android_2', 'cold')
        long = row('android_100', 'warm')
        for change in (dict(host='A'), dict(profile='other'), dict(release='other'),
                       dict(harness='other'), dict(campaign='linux_network_100')):
            with self.subTest(change=change):
                report = self.invoke([short, dict(long, **change)], True)
                self.assertEqual(report['missing_prior_two_cycle_context'], 1)
        for rows in ([long, short], [dict(short, cold_ready=False, failure='cold'), long],
                     [dict(short, cleanup_ok=False, failure='cleanup'), long]):
            self.assertEqual(self.invoke(rows, True)['missing_prior_two_cycle_context'], 1)

    def test_missing_and_foreign_fields(self):
        short = row('android_2', 'private')
        for field in short:
            with self.subTest(field=field):
                bad = short.copy()
                del bad[field]
                self.invoke([bad])
        self.invoke([dict(short, campaign='linux_network_2')])
        self.invoke([dict(short, qualification=True)])
        self.invoke([dict(short, campaign='other')])
        self.invoke([dict(short, diagnosis='review')])

    def test_status_and_count_refusals(self):
        for changes in (dict(passed=True), dict(attempted=2.0), dict(failed=-1),
                        dict(attempted=3, passed=3), dict(passed=1), dict(unverified=1),
                        dict(passed=1, unverified=1), dict(passed=0, failed=2),
                        dict(cleanup_ok=False), dict(cleanup_ok=1), dict(cold_ready=1),
                        dict(cold_ready=False), dict(cleanup='pending'), dict(host=''),
                        dict(assertions='https://private'), dict(release=None)):
            with self.subTest(changes=changes):
                self.invoke([row('android_2', 'private', **changes)])

    def test_duplicate_run_or_assertions(self):
        first = row('linux_disk_100', 'private')
        self.invoke([first, row('android_100', 'private', assertions='different')])
        self.invoke([first, row('linux_network_100', 'other', assertions=first['assertions'])])

    def test_invalid_inputs(self):
        raw = json.dumps([row('linux_disk_100', 'private')]).encode()
        for bad in (b'', b'[]', b'{}', b'[null]', b'\xff', raw + raw, raw + b' '*ledger.LIMIT,
                    raw.replace(b'"run":', b'"run":"private", "run":')):
            self.invoke(bad)
        self.invoke(raw, args=['private'])


if __name__ == '__main__':
    unittest.main()
