import unittest
import ast
import inspect
import socket
import threading
import file_stream_browser_fixture as fixture
from file_stream_browser_fixture import validate_receipt, CHECKS, DIGEST

class ReceiptTests(unittest.TestCase):
    def setUp(self):
        self.binding = dict(project_id='p', machine_id='m', generation=1,
                            phase='initial', receipt_id='nonce')
        self.receipt = dict(self.binding, checks={k: True for k in CHECKS})

    def test_complete_exact_receipt(self):
        validate_receipt(self.receipt, self.binding, CHECKS)
        self.assertEqual(DIGEST, '281e519df3077b557c6b03f5da83c4e8d397219259615dd7c3308f89cae8f2a6')

    def test_matching_nonpositive_generations_are_invalid(self):
        for generation in (0, -1):
            with self.subTest(generation=generation), self.assertRaises(RuntimeError):
                validate_receipt(dict(self.receipt, generation=generation),
                                 dict(self.binding, generation=generation), CHECKS)

    def test_generation_requires_exact_integers(self):
        for generation in (True, 1.0):
            with self.subTest(receipt=generation), self.assertRaises(RuntimeError):
                validate_receipt(dict(self.receipt, generation=generation), self.binding, CHECKS)
            with self.subTest(binding=generation), self.assertRaises(RuntimeError):
                validate_receipt(self.receipt, dict(self.binding, generation=generation), CHECKS)

    def test_stale_or_foreign_receipt_rejected(self):
        for key in self.binding:
            receipt = dict(self.receipt, **{key: 'wrong'})
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                validate_receipt(receipt, self.binding, CHECKS)

    def test_missing_false_truthy_or_extra_checks_rejected(self):
        for change in ('missing', False, 1, 'extra'):
            checks = dict(self.receipt['checks'])
            if change == 'missing':
                del checks['mobile']
            elif change == 'extra':
                checks['unobserved'] = True
            else:
                checks['mobile'] = change
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                validate_receipt(dict(self.binding, checks=checks), self.binding, CHECKS)


class WireBudgetTests(unittest.TestCase):
    def test_actual_relay_accepts_payload_plus_overhead(self):
        upstream = socket.socket()
        upstream.bind(('127.0.0.1', 0))
        upstream.listen(1)
        upstream.settimeout(10)
        expected = fixture.SIZE + 65536
        result = []
        def receive():
            try:
                conn, _ = upstream.accept()
                with conn:
                    conn.settimeout(10)
                    count = 0
                    while count < expected:
                        block = conn.recv(min(65536, expected-count))
                        if not block:
                            break
                        count += len(block)
                    result.append(count)
                    if count == expected:
                        conn.sendall(b'verified')
            except Exception as error:
                result.append(type(error).__name__)
        worker = threading.Thread(target=receive)
        worker.start()
        relay = fixture._Relay('127.0.0.1', '127.0.0.1', upstream.getsockname(),
                               max_bytes=fixture.WIRE_BUDGET)
        try:
            with socket.create_connection(('127.0.0.1', relay.port), timeout=10) as client:
                for _ in range(expected // 65536):
                    client.sendall(bytes(65536))
                self.assertEqual(client.recv(8), b'verified')
        finally:
            relay.close()
            upstream.close()
            worker.join(12)
        self.assertFalse(worker.is_alive())
        self.assertEqual(result, [expected])

    def test_large_payload_includes_real_wire_overhead(self):
        # Every payload chunk has a 12-byte frame header plus at least a
        # WebSocket header and a TLS record tag. A terminal and status follow.
        payload = fixture.SIZE
        chunks = payload // 65536
        minimum_wire = payload + chunks * (12 + 10 + 16) + 12 + 16388
        self.assertGreater(minimum_wire, payload)
        self.assertGreater(fixture.WIRE_BUDGET, minimum_wire)
        self.assertEqual(fixture.WIRE_BUDGET, 128 * 1024 * 1024)
        # Assert the actual run path passes that bound, rather than testing an
        # unused constant while accidentally retaining the relay default.
        tree = ast.parse(inspect.getsource(fixture.run))
        calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
                 and isinstance(n.func, ast.Name) and n.func.id == '_Relay']
        self.assertEqual(len(calls), 1)
        budgets = [k.value for k in calls[0].keywords if k.arg == 'max_bytes']
        self.assertEqual(len(budgets), 1)
        self.assertIsInstance(budgets[0], ast.Name)
        self.assertEqual(budgets[0].id, 'WIRE_BUDGET')

if __name__ == '__main__':
    unittest.main()
