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
        self.assertNotIn('selected_attempts', report)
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

    def test_selected_disk_hosts_in_exact_context(self):
        selection = dict(host_a='private-A', host_b='private-B', profile='desktop',
                         release='release-n', harness='commit-a')
        key = 'selected_linux_disk_100_complete_host_count'
        first = row('linux_disk_100', 'first', host='private-A')
        second = row('linux_disk_100', 'second', host='private-B')
        third = row('linux_disk_100', 'third', host='private-C')

        def check(rows, expected):
            legacy = self.invoke(rows, True)
            self.assertNotIn(key, legacy)
            self.assertNotIn('selected_cleanup', legacy)
            self.assertNotIn('selected_attempts', legacy)
            selected = self.invoke(dict(selection=selection, runs=rows), True)
            self.assertEqual(set(selected.pop('selected_attempts')), set(selected['selected_cleanup']))
            self.assertEqual(set(selected.pop('selected_cleanup')),
                             {'linux_disk_100_host_a', 'linux_disk_100_host_b'})
            self.assertNotIn('selected_linux_disk_100_undiagnosed_runs', legacy)
            self.assertEqual(selected, {**legacy, key: expected, 'selected_linux_disk_100_undiagnosed_runs': 0})

        for field in ('release', 'profile', 'harness'):
            with self.subTest(field=field):
                stale = [dict(r, **{field: 'private-old'}) for r in (first, second)]
                check(stale, 0)
                # The selected context has two hosts too, but C cannot replace B.
                check(stale + [row('linux_disk_100', 'fresh', host='private-A'), third], 1)

        repeat = row('linux_disk_100', 'repeat', host='private-B')
        check([second, repeat, third], 1)
        failed = row('linux_disk_100', 'old', host='private-B', cleanup_ok=False,
                     failure='incident', diagnosis='review')
        split = [row('linux_disk_100', run, host='private-B', attempted=50,
                     passed=50, failure='interrupted', diagnosis='review-' + run)
                 for run in ('part1', 'part2')]
        rows = [first, third, failed, *split, row('linux_network_100', 'net', host='private-B')]
        check(rows, 1)
        check(rows + [dict(second, rerun_of='old'), repeat], 2)

    def test_selected_android_order_and_context(self):
        pair = dict(host_a='private-A', host_b='private-B', profile='desktop',
                    release='release-n', harness='commit-a')
        android = dict(profile='private-mobile', release='private-build', harness='private-harness')
        pilot = row('android_2', 'cold', host=pair['host_b'], **android)
        full = row('android_100', 'full', host=pair['host_b'], **android)

        def check(rows, short_ok, long_ok, short_open=0, long_open=0, missing=0):
            disk = self.invoke(dict(selection=pair, runs=rows), True)
            self.assertNotIn('selected_android_2_complete', disk)
            self.assertNotIn('selected_android_100_after_2_complete', disk)
            result = self.invoke(dict(selection=dict(pair, android=android), runs=rows), True)
            self.assertIs(result.pop('selected_android_2_complete'), short_ok)
            self.assertIs(result.pop('selected_android_100_after_2_complete'), long_ok)
            self.assertEqual(result.pop('selected_android_2_undiagnosed_runs'), short_open)
            self.assertEqual(result.pop('selected_android_100_undiagnosed_runs'), long_open)
            key = 'selected_android_100_missing_prior_two_cycle_context'
            self.assertNotIn(key, disk)
            self.assertEqual(result.pop(key), missing)
            for name in ('android_2', 'android_100'):
                result['selected_cleanup'].pop(name)
                result['selected_attempts'].pop(name)
            self.assertEqual(result, disk)

        disk = row('linux_disk_100', 'disk', host=pair['host_b'])
        check([disk], False, False)
        check([pilot, disk, full], True, True)
        check([full], False, False, missing=1)
        check([full, pilot], True, False, missing=1)
        check([full, pilot, dict(full, run='fresh', assertions='proof-fresh')], True, True, missing=1)
        for field in ('host', 'profile', 'release', 'harness'):
            with self.subTest(field=field):
                other = {field: pair['host_a'] if field == 'host' else pair[field]}
                check([dict(pilot, **other), dict(full, **other)], False, False)
                check([dict(pilot, **other), full], False, False, missing=1)
                check([pilot, dict(full, **other)], True, False)

        for change in (dict(cold_ready=False), dict(cleanup_ok=False),
                       dict(passed=1, failed=1), dict(passed=1, unverified=1)):
            check([dict(pilot, failure='incident', **change), full], False, False, short_open=1, missing=1)
        check([pilot, dict(full, cleanup_ok=False, failure='cleanup')], True, False, long_open=1)
        split = [row('android_100', run, host=pair['host_b'], attempted=50, passed=50,
                     failure='interrupted', diagnosis='review-' + run, **android)
                 for run in ('part1', 'part2')]
        check([pilot, *split], True, False)

    def test_selected_android_input_refusals(self):
        android = dict(profile='private-mobile', release='release-n', harness='commit-a')
        pair = dict(host_a='A', host_b='B', profile='desktop', release='release-n',
                    harness='commit-a')
        runs = [row('linux_disk_100', 'disk')]

        def reject(value):
            self.invoke(dict(selection=dict(pair, android=value), runs=runs))

        for bad in (None, False, [], 'private', {}, dict(android, host='B')):
            reject(bad)
        for field in android:
            with self.subTest(field=field):
                missing = android.copy()
                del missing[field]
                reject(missing)
                for bad in (None, True, [], '', 'UNKNOWN', 'private/path', 'x' * 129):
                    reject(dict(android, **{field: bad}))
        raw = json.dumps(dict(selection=dict(pair, android=android), runs=runs)).encode()
        self.invoke(raw.replace(b'"private-mobile"', b'"private-mobile","profile":"other"'))

    def test_selected_network_order_and_context(self):
        pair = dict(host_a='A', host_b='B', profile='desktop', release='linux-n', harness='disk-n')
        network = dict(host='A', profile='private-joint', release='release-n', harness='witness-n')
        pilot = row('linux_network_2', 'pilot', **network)
        full = row('linux_network_100', 'full', **network)

        def check(rows, short_ok, long_ok, target=network, short_open=0, long_open=0, missing=0):
            disk = self.invoke(dict(selection=pair, runs=rows), True)
            selected = self.invoke(dict(selection=dict(pair, linux_network=target), runs=rows), True)
            self.assertIs(selected.pop('selected_linux_network_2_complete'), short_ok)
            self.assertIs(selected.pop('selected_linux_network_100_after_2_complete'), long_ok)
            self.assertEqual(selected.pop('selected_linux_network_2_undiagnosed_runs'), short_open)
            self.assertEqual(selected.pop('selected_linux_network_100_undiagnosed_runs'), long_open)
            key = 'selected_linux_network_100_missing_prior_two_cycle_context'
            self.assertNotIn(key, disk)
            self.assertEqual(selected.pop(key), missing)
            for name in ('linux_network_2', 'linux_network_100'):
                selected['selected_cleanup'].pop(name)
                selected['selected_attempts'].pop(name)
            self.assertEqual(selected, disk)

        check([pilot, full], True, True)
        check([full], False, False, missing=1)
        check([full, pilot], True, False, missing=1)
        check([full, pilot, row('linux_network_100', 'fresh', **network)], True, True, missing=1)
        for field, value in [('host', 'B'), ('host', 'C'), ('profile', pair['profile']),
                             ('release', pair['release']), ('harness', pair['harness'])]:
            with self.subTest(field=field, value=value):
                other = {field: value}
                check([dict(pilot, **other), dict(full, **other)], False, False)
                check([dict(pilot, **other), full], False, False, missing=1)
                check([pilot, dict(full, **other)], True, False)
        check([dict(pilot, host='B'), dict(full, host='B')], True, True, dict(network, host='B'))
        for change in (dict(cleanup_ok=False), dict(passed=1, unverified=1), dict(passed=1, failed=1)):
            check([dict(pilot, failure='incident', **change), full], False, False, short_open=1, missing=1)
        check([pilot, dict(full, cleanup_ok=False, failure='cleanup')], True, False, long_open=1)
        split = [row('linux_network_100', run, attempted=50, passed=50,
                     failure='interruption', diagnosis='review-' + run, **network)
                 for run in ('part1', 'part2')]
        check([pilot, *split], True, False)

    def test_selected_network_and_android_are_independent(self):
        network = dict(host='B', profile='private-joint', release='linux-n', harness='witness-n')
        android = dict(profile='private-mobile', release='android-n', harness='mobile-n')
        selection = dict(host_a='A', host_b='B', profile='desktop', release='linux-n',
                         harness='disk-n', linux_network=network, android=android)
        pilot = row('linux_network_2', 'pilot', **network)
        cold = row('android_2', 'cold', **android)
        full = row('linux_network_100', 'full', **network)
        warm = row('android_100', 'warm', **android)
        for rows, net_ok, android_ok in (([pilot, cold, full, warm], True, True),
                                         ([pilot, warm, full, cold], True, False),
                                         ([cold, full, warm, pilot], False, True)):
            result = self.invoke(dict(selection=selection, runs=rows), True)
            self.assertIs(result['selected_linux_network_100_after_2_complete'], net_ok)
            self.assertIs(result['selected_android_100_after_2_complete'], android_ok)
            self.assertEqual(result['selected_linux_disk_100_complete_host_count'], 0)

    def test_selected_early_long_attempts_survive_successful_reruns(self):
        config = dict(profile='desktop', release='release-n', harness='commit-a')
        pair = dict(host_a='A', host_b='B', **config)
        network = dict(host='B', **config)
        android_key = 'selected_android_100_missing_prior_two_cycle_context'
        network_key = 'selected_linux_network_100_missing_prior_two_cycle_context'
        rows = [row('android_100', 'early-failure', failed=1, passed=99,
                    failure='private-loss', diagnosis='private-review'),
                row('android_100', 'early-complete'),
                row('linux_network_100', 'early-network', cleanup_ok=False,
                    failure='private-cleanup', diagnosis='private-fix'),
                row('android_100', 'elsewhere', host='A'),
                row('linux_network_100', 'older', release='private-other'),
                row('android_2', 'cold'), row('linux_network_2', 'pilot'),
                row('android_100', 'warm', rerun_of='early-failure'),
                row('linux_network_100', 'long', rerun_of='early-network')]
        legacy = self.invoke(rows, True)
        self.assertEqual(legacy['missing_prior_two_cycle_context'], 5)
        self.assertEqual(legacy['undiagnosed_runs'], 0)
        self.assertNotIn(android_key, legacy)
        self.assertNotIn(network_key, legacy)
        for options in ({}, dict(android=config), dict(linux_network=network),
                        dict(android=config, linux_network=network)):
            with self.subTest(options=options):
                result = self.invoke(dict(selection=dict(pair, **options), runs=rows), True)
                self.assertEqual(result['missing_prior_two_cycle_context'], 5)
                for name, key, count in (('android', android_key, 2), ('linux_network', network_key, 1)):
                    if name in options:
                        self.assertIs(type(result[key]), int)
                        self.assertEqual(result[key], count)
                        self.assertIs(result[f'selected_{name}_100_after_2_complete'], True)
                    else:
                        self.assertNotIn(key, result)

    def test_selected_failures_after_complete_runs(self):
        android = dict(profile='mobile', release='android-n', harness='mobile-n')
        network = dict(host='A', profile='desktop', release='linux-n', harness='witness-n')
        selection = dict(host_a='A', host_b='B', profile='desktop', release='release-n',
                         harness='commit-a', android=android, linux_network=network)
        rows = [row('linux_disk_100', 'disk-a', host='A'), row('linux_disk_100', 'disk-b'),
                row('android_2', 'cold', **android), row('linux_network_2', 'pilot', **network),
                row('android_2', 'cold-again', **android, cold_ready=False, failure='private-loss'),
                row('android_100', 'warm', **android), row('linux_network_100', 'long', **network),
                row('linux_network_100', 'later', **network, cleanup_ok=False, failure='cleanup'),
                row('linux_disk_100', 'later-a', host='A', failure='finding-a'),
                row('linux_disk_100', 'later-b', failure='finding-b'),
                row('android_100', 'other-host', **android, host='A', failure='elsewhere'),
                row('linux_network_2', 'other-release', **dict(network, release='old'), failure='old')]
        result = self.invoke(dict(selection=selection, runs=rows), True)
        self.assertEqual(result['undiagnosed_runs'], 6)
        self.assertEqual(result['selected_linux_disk_100_complete_host_count'], 2)
        self.assertIs(result['selected_android_100_after_2_complete'], True)
        self.assertIs(result['selected_linux_network_100_after_2_complete'], True)
        self.assertEqual(result['selected_linux_disk_100_undiagnosed_runs'], 2)
        self.assertEqual(result['selected_android_2_undiagnosed_runs'], 1)
        self.assertEqual(result['selected_android_100_undiagnosed_runs'], 0)
        self.assertEqual(result['selected_linux_network_2_undiagnosed_runs'], 0)
        self.assertEqual(result['selected_linux_network_100_undiagnosed_runs'], 1)

    def test_selected_attempts_distinguish_diagnosed_regression(self):
        config = dict(profile='private-profile', release='private-build', harness='private-harness')
        selection = dict(host_a='private-A', host_b='private-B', **config,
                         android=config, linux_network=dict(host='private-A', **config))
        passed = [row('linux_disk_100', host, host=host, **config)
                  for host in ('private-A', 'private-B')]
        failed = row('linux_disk_100', 'private-later', host='private-A', **config,
                     passed=99, failed=1, failure='private-loss', diagnosis='private-review')
        key = 'linux_disk_100_host_a'
        full = dict(attempted=100, passed=100, failed=0, unverified=0)
        clean = dict(incomplete_runs=0, latest_complete=True, latest_counts=full)
        other = self.invoke(dict(selection=selection, runs=passed + [dict(failed, release='other')]), True)
        result = self.invoke(dict(selection=selection, runs=passed + [failed]), True)
        self.assertEqual(result['selected_linux_disk_100_complete_host_count'], 2)
        self.assertEqual(result['selected_linux_disk_100_undiagnosed_runs'], 0)
        self.assertIs(result['selected_cleanup'][key]['latest_ok'], True)
        self.assertEqual(result['selected_attempts'][key], dict(
            incomplete_runs=1, latest_complete=False, latest_counts=dict(full, passed=99, failed=1)))
        self.assertEqual(other['selected_attempts'][key], clean)
        self.assertEqual(result['selected_attempts']['linux_disk_100_host_b'], clean)
        retry = row('linux_disk_100', 'retry', host='private-A', rerun_of=failed['run'], **config)
        result = self.invoke(dict(selection=selection, runs=passed + [failed, retry]), True)
        self.assertEqual(result['selected_attempts'][key], dict(clean, incomplete_runs=1))

    def test_selected_attempt_counts_do_not_pool_or_imply_pilot_order(self):
        config = dict(profile='desktop', release='release-n', harness='commit-a')
        selection = dict(host_a='A', host_b='B', **config, android=config,
                         linux_network=dict(host='A', **config))
        rows = [row('android_100', 'early'),
                row('android_2', 'cold', cold_ready=False, failure='private-cold'),
                row('linux_network_2', 'pilot', host='A', cleanup_ok=False, failure='private-cleanup'),
                row('linux_network_100', 'partial', host='A', attempted=7, passed=5, failed=1,
                    unverified=1, failure='private-stop'),
                row('linux_network_100', 'foreign', host='B')]
        result = self.invoke(dict(selection=selection, runs=rows), True)
        self.assertIs(result['selected_android_100_after_2_complete'], False)
        empty = dict(incomplete_runs=0, latest_complete=None, latest_counts=None)
        pilot = dict(incomplete_runs=1, latest_complete=False,
                     latest_counts=dict(attempted=2, passed=2, failed=0, unverified=0))
        self.assertEqual(result['selected_attempts'], dict(
            linux_disk_100_host_a=empty, linux_disk_100_host_b=empty,
            android_2=pilot, linux_network_2=pilot,
            android_100=dict(incomplete_runs=0, latest_complete=True,
                             latest_counts=dict(attempted=100, passed=100, failed=0, unverified=0)),
            linux_network_100=dict(incomplete_runs=1, latest_complete=False,
                                   latest_counts=dict(attempted=7, passed=5, failed=1, unverified=1))))

    def test_selected_cleanup_history_by_host_and_campaign(self):
        config = dict(profile='private-profile', release='private-build', harness='private-harness')
        selection = dict(host_a='private-A', host_b='private-B', **config,
                         android=config, linux_network=dict(host='private-A', **config))
        targets = {
            'linux_disk_100_host_a': ('linux_disk_100', 'private-A'),
            'linux_disk_100_host_b': ('linux_disk_100', 'private-B'),
            'android_2': ('android_2', 'private-B'),
            'android_100': ('android_100', 'private-B'),
            'linux_network_2': ('linux_network_2', 'private-A'),
            'linux_network_100': ('linux_network_100', 'private-A'),
        }
        for key, (campaign, host) in targets.items():
            with self.subTest(key=key):
                rows = [row(campaign, 'initial', host=host, **config)]
                expected = {name: dict(failed_runs=0, latest_ok=None) for name in targets}

                def check(count, latest):
                    result = self.invoke(dict(selection=selection, runs=rows), True)
                    expected[key] = dict(failed_runs=count, latest_ok=latest)
                    self.assertEqual(result['selected_cleanup'], expected)
                    self.assertIs(result['selected_cleanup'][key]['latest_ok'], latest)
                    self.assertEqual(result['undiagnosed_runs'], 0)

                check(0, True)
                for run in ('first', 'second'):
                    rows.append(row(campaign, run, host=host, cleanup_ok=False,
                                    failure='private-loss', diagnosis='private-review', **config))
                for field in ('host', 'profile', 'release', 'harness'):
                    other = dict(config, host=host)
                    other[field] = 'private-other'
                    rows.append(row(campaign, field, **other))
                check(2, False)
                rows.append(row(campaign, 'retry', host=host, rerun_of='second', **config))
                check(2, True)

    def test_cleanup_independent_of_completion(self):
        pair = dict(host_a='A', host_b='B', profile='desktop', release='release-n', harness='commit-a')
        rows = [row('linux_disk_100', 'a', host='A'), row('linux_disk_100', 'b'),
                row('linux_disk_100', 'again', cleanup_ok=False, failure='cleanup'),
                row('linux_disk_100', 'partial', host='A', attempted=1, passed=1, failure='interruption')]
        result = self.invoke(dict(selection=pair, runs=rows), True)
        self.assertEqual(result['selected_linux_disk_100_complete_host_count'], 2)
        self.assertEqual(result['selected_linux_disk_100_undiagnosed_runs'], 2)
        self.assertEqual(result['selected_cleanup'], {
            'linux_disk_100_host_a': dict(failed_runs=0, latest_ok=True),
            'linux_disk_100_host_b': dict(failed_runs=1, latest_ok=False),
        })

    def test_selected_network_input_refusals(self):
        network = dict(host='A', profile='private-joint', release='linux-n', harness='witness-n')
        pair = dict(host_a='A', host_b='B', profile='desktop', release='linux-n', harness='disk-n')
        runs = [row('linux_disk_100', 'disk')]

        def reject(value):
            self.invoke(dict(selection=dict(pair, linux_network=value), runs=runs))

        for bad in (None, False, [], 'private', {}, dict(network, host='C'), dict(network, extra='x')):
            reject(bad)
        for field in network:
            with self.subTest(field=field):
                missing = network.copy()
                del missing[field]
                reject(missing)
                for bad in (None, True, [], '', 'UNKNOWN', 'private/path', 'x' * 129):
                    reject(dict(network, **{field: bad}))

    def test_selected_disk_input_refusals(self):
        selection = dict(host_a='private-A', host_b='private-B', profile='desktop',
                         release='release-n', harness='commit-a')
        runs = [row('linux_disk_100', 'private')]
        payload = dict(selection=selection, runs=runs)
        for field in selection:
            with self.subTest(field=field):
                missing = selection.copy()
                del missing[field]
                self.invoke(dict(payload, selection=missing))
                for bad in (None, True, [], '', 'UNKNOWN', 'private/path', 'x' * 129):
                    self.invoke(dict(payload, selection=dict(selection, **{field: bad})))
        for bad in (None, [], dict(selection, host_b=selection['host_a']),
                    dict(selection, extra='private')):
            self.invoke(dict(payload, selection=bad))
        for bad in (dict(selection=selection), dict(runs=runs), dict(payload, extra=True),
                    dict(payload, runs=[]), dict(payload, runs=runs[0]), dict(payload, runs=runs * 2)):
            self.invoke(bad)
        raw = json.dumps(payload).encode()
        self.invoke(raw.replace(b'"host_a":', b'"host_a":"private-C","host_a":'))
        self.invoke(raw + b' ' * (ledger.LIMIT + 1 - len(raw)))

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

    def test_repeat_requires_diagnosis_in_exact_campaign_context(self):
        pilot = row('android_2', 'pilot')
        older = row('android_100', 'older', failure='incident', diagnosis='review')
        failed = row('android_100', 'failed', passed=99, failed=1, failure='private-loss')
        retry = row('android_100', 'retry')
        selection = dict(host_a='A', host_b='B', profile='desktop', release='release-n',
                         harness='disk', android=dict(profile='desktop', release='release-n',
                                                      harness='commit-a'))
        rows = [pilot, older, failed]
        for attempt in (retry, dict(retry, rerun_of='older'), dict(retry, failure='again')):
            self.invoke(rows + [attempt])
            self.invoke(dict(selection=selection, runs=rows + [attempt]))
        reviewed = [pilot, older, dict(failed, diagnosis='review-loss'),
                    dict(retry, rerun_of='failed')]
        result = self.invoke(dict(selection=selection, runs=reviewed), True)
        self.assertIs(result['selected_android_100_after_2_complete'], True)
        self.assertEqual(result['undiagnosed_runs'], 0)

    def test_undiagnosed_run_does_not_block_unrelated_contexts(self):
        failed = row('linux_disk_100', 'failed', cleanup_ok=False, failure='cleanup')
        retry = row('linux_disk_100', 'retry')
        for change in (dict(host='A'), dict(profile='other'), dict(release='patched'),
                       dict(harness='other'), dict(campaign='linux_network_100')):
            with self.subTest(change=change):
                other = dict(retry, **change)
                report = self.invoke([failed, other], True)
                self.assertEqual(report['undiagnosed_runs'], 1)
                self.invoke([failed, other, row('linux_disk_100', 'later')])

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
