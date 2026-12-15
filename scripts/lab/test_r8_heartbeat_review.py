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


if __name__ == '__main__':
    unittest.main()
