"""Private pipes with synthetic or test-only Go replies and simulated exit status."""
import hashlib
import json
import os
from pathlib import Path
import select
import sys
import threading
import time
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import m3_pending_write as witness

FIRST = '1' * 64
SECOND = '2' * 64
BOOT = '01234567-89ab-cdef-0123-456789abcdef'
REQUEST = 'a' * 64


def reply(challenge):
    doc = dict(challenge=challenge, guest_boot_id=BOOT, request_sha256=REQUEST,
               write_id='b' * 32, state='pty_write_pending')
    return json.dumps(doc, sort_keys=True, separators=(',', ':')).encode('ascii') + b'\n'


class PipeProbeTests(unittest.TestCase):
    def pair(self):
        requests, send = os.pipe()
        receive, replies = os.pipe()
        for fd in (requests, send, receive, replies):
            self.addCleanup(os.close, fd)
        os.set_blocking(send, False)
        os.set_blocking(receive, False)
        return witness.PipeProbe(send, receive), requests, replies

    def respond(self, requests, replies, payload):
        def peer():
            if select.select([requests], [], [], 2)[0]:
                received.append(os.read(requests, 512))
                raw = payload(received[0][:-1].decode()) if callable(payload) else payload
                os.write(replies, raw)
        received = []
        task = threading.Thread(target=peer)
        task.start()
        self.addCleanup(task.join)
        return received

    def test_real_challenges_bracket_simulated_child_status(self):
        probe, requests, replies = self.pair()
        child = Mock(spec=witness.subprocess.Popen, pid=123, returncode=-9)
        child.poll.side_effect = [None, None, -9]
        peer_lines = []

        def capture(nonce):
            line = reply(nonce)
            peer_lines.append(line)
            return line

        first = self.respond(requests, replies, capture)
        deadline = time.monotonic_ns() + 10**9
        finish = witness.before_exit(child, probe, guest_boot_id=BOOT, request_sha256=REQUEST,
                                     deadline_ns=deadline)
        second = self.respond(requests, replies, capture)
        result = finish()
        self.assertNotEqual(first, second)
        self.assertEqual(result['write_id'], 'b'*32)
        self.assertFalse(result['brw25_complete'])
        self.assertFalse(result['pending_at_exit_verified'])
        self.assertFalse(result['installed_crash_verified'])

        transcript = b''.join(peer_lines)
        self.assertEqual(self.review(result, transcript, deadline),
                         dict(scope='observer_probe_consistency_only', brw25_complete=False,
                              pending_at_exit_verified=False, installed_crash_verified=False))

    def review(self, report, transcript, deadline, **changes):
        raw = witness.record_line(report) if isinstance(report, dict) else report
        pins = dict(report_sha256=hashlib.sha256(raw).hexdigest(),
                    transcript_sha256=hashlib.sha256(transcript).hexdigest(),
                    old_pid=123, guest_boot_id=BOOT, request_sha256=REQUEST, deadline_ns=deadline)
        return witness.review_pair(raw, transcript, **dict(pins, **changes))

    def test_separately_pinned_pair_and_host_record(self):
        child = Mock(spec=witness.subprocess.Popen, pid=123, returncode=-9)
        child.poll.side_effect = [None, None, -9]
        deadline = time.monotonic_ns() + 2 * 10**9
        with unittest.mock.patch.object(witness.secrets, 'token_hex', side_effect=[FIRST, SECOND]):
            report = witness.before_exit(child, lambda nonce, _: json.loads(reply(nonce)),
                                         guest_boot_id=BOOT, request_sha256=REQUEST, deadline_ns=deadline)()
        first, second = reply(FIRST), reply(SECOND)
        pair = first + second
        self.review(report, pair, deadline)
        for key, value in [('old_pid', 124), ('guest_boot_id', BOOT.upper()), ('request_sha256', 'f'*64),
                           ('report_sha256', '0'*64), ('transcript_sha256', '0'*64),
                           ('deadline_ns', report['finished_ns'])]:
            with self.subTest(pin=key), self.assertRaises(ValueError):
                self.review(report, pair, deadline, **{key: value})
        for key, value in [('live_ns', report['exited_ns'] + 1), ('exited_ns', False),
                           ('finished_ns', report['cutoff_ns']), ('cutoff_ns', deadline),
                           ('old_exit_code', 0), ('probe_pair_sha256', '0'*64), ('extra', 1),
                           ('installed_crash_verified', True), ('brw25_complete', True),
                           ('pending_at_exit_verified', 0)]:
            with self.subTest(field=key), self.assertRaises(ValueError):
                self.review(dict(report, **{key: value}), pair, deadline)
        with self.assertRaises(ValueError):
            self.review(report, second + first, deadline)
        for damaged in [first, pair[:-1], pair + first, first + first, b'x'*1025,
                        first + second.replace(b'b'*32, b'c'*32),
                        first + second.replace(b'a'*64, b'c'*64),
                        first + second.replace(b'pty_write_pending', b'queued'),
                        pair.replace(b'{', b'{"state":"private",', 1)]:
            # Even a recomputed pair digest cannot make contradictory samples valid.
            with self.assertRaises(ValueError):
                self.review(dict(report, probe_pair_sha256=hashlib.sha256(damaged).hexdigest()), damaged, deadline)

    def test_preloaded_reply_is_not_a_sample(self):
        probe, requests, replies = self.pair()
        os.write(replies, reply(FIRST))
        with self.assertRaises(ValueError):
            probe(FIRST, time.monotonic_ns()+10**9)
        self.assertFalse(select.select([requests], [], [], 0)[0])

    def test_exactly_two_distinct_challenges(self):
        probe, requests, replies = self.pair()
        for nonce in (FIRST, SECOND):
            raw = reply(nonce)
            seen = self.respond(requests, replies, raw)
            self.assertEqual(probe(nonce, time.monotonic_ns()+10**9), json.loads(raw))
            self.assertEqual(seen, [nonce.encode()+b'\n'])
        with self.assertRaises(ValueError):
            probe('3'*64, time.monotonic_ns()+10**9)

    def test_malformed_replies_spend_the_attempt(self):
        good = reply(FIRST)
        for raw in (b'\xff\n', b'x'*512, good + good, good + b' ', good.replace(b'{', b'{ '),
                    good.replace(b'{', b'{"state":"private",'), good.replace(b'{', b'{"extra":"private",'),
                    good.replace(b'pty_write_pending', b'queued'), reply(SECOND), b'null\n'):
            probe, requests, replies = self.pair()
            self.respond(requests, replies, raw)
            with self.assertRaisesRegex(ValueError, '^incomplete pending-write observation$'):
                probe(FIRST, time.monotonic_ns()+10**9)
            os.write(replies, reply(SECOND))
            with self.assertRaises(ValueError):
                probe(SECOND, time.monotonic_ns()+10**9)

    def test_partial_frame_cannot_extend_deadline(self):
        probe, requests, replies = self.pair()
        self.respond(requests, replies, reply(FIRST)[:-1])
        with self.assertRaises(ValueError):
            probe(FIRST, time.monotonic_ns()+10**7)

    def test_blocking_descriptors_and_repeated_challenge_refused(self):
        probe, requests, replies = self.pair()
        with self.assertRaises(ValueError):
            witness.PipeProbe(replies, requests)
        self.respond(requests, replies, reply(FIRST))
        probe(FIRST, time.monotonic_ns()+10**9)
        with self.assertRaises(ValueError):
            probe(FIRST, time.monotonic_ns()+10**9)


def check_go_probe():
    # Test expectations arrive before the first challenge, never on argv.
    boot, digest, invocation = sys.stdin.buffer.readline(160).decode('ascii').strip().split(' ')
    os.set_blocking(1, False)
    os.set_blocking(0, False)
    probe = witness.PipeProbe(1, 0)
    child = Mock(spec=witness.subprocess.Popen, pid=123, returncode=-9)
    child.poll.side_effect = [None, None, -9]
    deadline = time.monotonic_ns() + 10**9
    finish = witness.before_exit(child, probe, guest_boot_id=boot, request_sha256=digest,
                                 deadline_ns=deadline)
    result = finish()
    witness.require(result['write_id'] == invocation)
    for flag in ('brw25_complete', 'pending_at_exit_verified', 'installed_crash_verified'):
        witness.require(result[flag] is False)
    # This marker ends the timed exchange. Go sends the exact peer bytes
    # on a separate inherited pipe only at test cleanup.
    witness.require(os.write(1, b'!') == 1)
    raw = witness.record_line(result)
    with os.fdopen(3, 'rb') as records:
        pin = records.readline(66)
        witness.require(len(pin) == 65 and pin.endswith(b'\n'))
        transcript = records.read(1025)
    reviewed = witness.review_pair(raw, transcript, report_sha256=hashlib.sha256(raw).hexdigest(),
                                   transcript_sha256=pin[:-1].decode('ascii'), old_pid=child.pid,
                                   guest_boot_id=boot, request_sha256=digest, deadline_ns=deadline)
    witness.require(reviewed == dict(scope='observer_probe_consistency_only', brw25_complete=False,
                                    pending_at_exit_verified=False, installed_crash_verified=False))


if __name__ == '__main__':
    if sys.argv[1:] == ['--go-probe']:
        check_go_probe()
    else:
        unittest.main()
