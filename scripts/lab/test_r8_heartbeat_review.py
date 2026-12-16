"""Synthetic full CLI inventory samples for R8 pre-workload checks."""
import contextlib
import io
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import r8_heartbeat_review as check  # noqa: E402


NODE = 'a' * 32
BASE = '2026-12-15T00:'
T0 = check.stamp(BASE + '00:00Z')


def sample(seq, seconds, age=0, **changes):
    node = dict(id=NODE, pool='lab', state='Ready', linux_smoke_current=True,
                artifact_policy_approved=True, readiness_scope='linux_microvm',
                certificate_expires_at='2026-12-16T00:00:00Z', sequence=seq,
                capabilities={'host_generation_sha256': 'c' * 64},
                last_heartbeat=BASE + f'{seconds // 60:02}:{seconds % 60:02}Z')
    node.update(changes)
    at = T0 + seconds * check.SECOND + age
    return f'{at} {json.dumps({"nodes": [node]})}\n'.encode()


class Review(unittest.TestCase):
    def setUp(self):
        self.first = sample(10, 0)
        self.next = sample(11, 30)
        self.last = sample(12, 60)
        self.all = self.first + self.next + self.last

    def reject(self, raw):
        with contextlib.redirect_stderr(io.StringIO()) as err, contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(check.main([NODE], io.BytesIO(raw)), 1)
        self.assertNotIn(NODE, err.getvalue())
        self.assertEqual(out.getvalue(), '')

    def test_repeats_and_gap_boundaries(self):
        result = check.review(io.BytesIO(self.first + sample(10, 0, 1) + self.next + self.last), NODE)
        self.assertEqual(result, dict(samples=4, sequence_advances=2, max_age_ns=1,
                                      max_heartbeat_spacing_ns=30 * check.SECOND))
        near = sample(11, 120, -1, last_heartbeat=BASE + '01:59.999999999Z')
        self.assertEqual(check.review(io.BytesIO(self.first + near + sample(12, 150)), NODE)
                         ['max_heartbeat_spacing_ns'], check.FRESH - 1)
        self.reject(self.first + sample(10, 0, check.SECOND) + sample(11, 120) + sample(12, 150))
        self.reject(self.all + sample(13, 61, check.FRESH))
        self.reject(self.all + sample(13, 61, -1))

    def test_fresh_reads_and_later_advances_cannot_hide_overdue_heartbeat(self):
        # Model the fifth Paris drill on 15 December. The three intermediate
        # poll ages and the two later advances are synthetic.
        prefix = b''.join(sample(1, 0, ms * 1_000_000) for ms in (100742, 105000, 110000, 115000, 119556))
        late = sample(2, 120, 4_667_929_000, last_heartbeat=BASE + '02:00.014929Z')
        tail = sample(3, 150) + sample(4, 180)
        # A reviewer that restarted at sequence 2 would approve this suffix.
        suffix = check.review(io.BytesIO(late + tail), NODE)
        self.assertEqual(suffix['max_age_ns'], 4_653_000_000)
        self.assertEqual(suffix['sequence_advances'], 2)
        self.reject(prefix + late + tail)

        # Keep every poll time fixed and move only the second heartbeat.
        timely = sample(2, 120, 4_667_929_000, last_heartbeat=BASE + '01:59.999999999Z')
        result = check.review(io.BytesIO(prefix + timely + tail), NODE)
        self.assertEqual(result, dict(samples=8, sequence_advances=3, max_age_ns=119_556_000_000,
                                      max_heartbeat_spacing_ns=check.FRESH - 1))

    def test_final_registration_check_after_stable_prefix(self):
        # The next read is fresh and Ready, but one sequence was missed.
        self.assertEqual(check.review(io.BytesIO(self.all), NODE)['sequence_advances'], 2)
        for seq, expected in ((13, 0), (14, 1)):
            with self.subTest(seq=seq), contextlib.redirect_stderr(io.StringIO()) as err, \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                data = self.all + sample(seq, 124)
                self.assertEqual(check.main([NODE], io.BytesIO(data)), expected)
                if expected:
                    self.assertEqual(out.getvalue(), '')
                    self.assertEqual(err.getvalue(), 'R8 heartbeat sequence gap. Preserve the full series '
                                     'and stop before registration.\n')
                else:
                    self.assertEqual(err.getvalue(), '')
                    self.assertEqual(json.loads(out.getvalue())['sequence_advances'], 3)

    def test_identity_state_and_sequence(self):
        for changes in (dict(id='b'*32), dict(pool='other'), dict(state='Validating'),
                        dict(linux_smoke_current=1), dict(artifact_policy_approved=False),
                        dict(readiness_scope=''), dict(capabilities={'host_generation_sha256': 'd'*64}),
                        dict(certificate_expires_at=BASE + '00:30Z'), dict(last_heartbeat='unknown')):
            self.reject(self.first + sample(11, 30, **changes) + self.last)
        for bad in (b'', self.first, self.first + self.last, self.all + self.next,
                    self.all + sample(12, 61), self.all + sample(13, 60, 1),
                    self.all + sample(True, 61), self.all + sample(13, 61, state='Revoked')):
            self.reject(bad)

    def test_ambiguous_or_incomplete(self):
        for bad in (self.all[:-1], self.all + b'\n', self.all + b'1 ' + b' '*check.MAX_LINE,
                    self.all.replace(b'"state":', b'"State": "Revoked", "state":'),
                    self.all.replace(b'"capabilities": {', b'"capabilities": {"HOST_GENERATION_SHA256": 0, '),
                    self.all.replace(b'"sequence":', b'"sequence": 1, "sequence":'),
                    self.all.replace(b'"nodes":', b'"next_after": "more", "nodes":'),
                    self.all.replace(b'"state":', b'"x": NaN, "state":')):
            self.reject(bad)


class RebootReview(unittest.TestCase):
    def setUp(self):
        boot = b'178d930d-79ae-4a2d-b6ee-2cf917645e21'
        self.first = boot + b' ' + str(T0 // check.SECOND - 100).encode() + b' ' + sample(11, 0)
        self.boot = boot.replace(b'178d', b'278d')
        self.gen = dict(capabilities={'host_generation_sha256': 'd' * 64})
        self.second = self.record()

    def record(self, seq=18, seconds=60, age=0, start=30, **changes):
        return (self.boot + b' ' + str(T0 // check.SECOND + start).encode() + b' ' +
                sample(seq, seconds, age, **dict(self.gen, **changes)))

    def run_review(self, raw, expected=1):
        with contextlib.redirect_stderr(io.StringIO()) as err, contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(check.main(['--reboot', NODE], io.BytesIO(raw)), expected)
        self.assertNotIn(NODE, err.getvalue())
        self.assertNotIn(self.boot.decode(), err.getvalue() + out.getvalue())
        if expected:
            self.assertEqual(out.getvalue(), '')
        else:
            return json.loads(out.getvalue())

    def test_intervening_sequences_and_precise_boundaries(self):
        report = self.run_review(self.first + self.record(seconds=31, age=check.FRESH - 1), 0)
        self.assertEqual(report, dict(boot_changed=True, generation_changed=True, sequence_delta=7,
                                      post_reboot_age_ns=check.FRESH - 1))

    def test_preboot_or_ambiguous_evidence_is_insufficient(self):
        for bad in (self.record(start=0), self.record(start=61), self.record(start=60),
                    self.record(start=60, last_heartbeat=BASE + '01:00.999999999Z', age=check.SECOND),
                    self.record(seq=11), self.record(seq=10), self.record(age=check.FRESH),
                    self.record(capabilities={'host_generation_sha256': 'c' * 64}),
                    self.record(id='e' * 32), self.record(state='Validating'),
                    self.record(linux_smoke_current=False), self.record(artifact_policy_approved=False),
                    self.second.replace(self.boot, self.first.split()[0]),
                    self.second.replace(self.boot, b'00000000-0000-0000-0000-000000000000'),
                    self.second.replace(self.boot, b'invalid'), self.second[:-1],
                    self.second + self.second, b''):
            with self.subTest(bad=bad):
                self.run_review(self.first + bad)
        self.run_review(self.first.replace(b'Ready', b'Revoked') + self.second)
        self.run_review(self.second + self.first)


if __name__ == '__main__':
    unittest.main()
