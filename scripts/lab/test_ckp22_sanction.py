"""Offline CKP-22 G2 contract tests. Never invoke the shell or the installed CLI."""

import hashlib
import json
from pathlib import Path
import unittest


SOURCE = Path(__file__).with_name('ckp22_sanction.sh')
DATA = '/var/lib/shapebox'
LAB_DATA = '/var/lib/agents-cloud'
NODE_CONFIG = '/etc/shapebox-input/node.json'
NODE = 'ac' * 16
STACK = 'bc' * 32
TIME = '2026-12-16T13:02:54Z'
ZERO = '0001-01-01T00:00:00Z'


def encode(obj):
    return (json.dumps(obj, indent=2) + '\n').encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def config(data):
    return dict(expected_node_id=NODE, state_directory=data + '/service-agent', auto_qualification=True)


def plan(data, node_raw):
    return dict(version=1, automatic_qualification=True, plan_sha256='ab' * 32,
                config=dict(installer=dict(data_dir=data, node_config_file=NODE_CONFIG)),
                node_config=dict(path=NODE_CONFIG, sha256=digest(node_raw)))


def result(mode, data=DATA):
    doc = dict(version=1, status='armed', changed_fields=[], sanctioned_at=TIME,
               stack_sha256=STACK, baseline_path=data + '/service-agent/host-stack-baseline.json')
    if mode == 'unchanged':
        doc.update(status='unchanged', previous_stack_sha256=STACK)
    if mode == 'disarm':
        doc.update(status='disarmed', previous_stack_sha256=STACK, stack_sha256='', sanctioned_at=ZERO)
    return doc


class Sanction(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = SOURCE.read_text().split("<<'PY'\n", 1)[1].split('\nPY', 1)[0]
        ns = {'__name__': 'offline_sanction'}
        exec(compile(source, str(SOURCE), 'exec'), ns)
        cls.check_plan = staticmethod(ns['check_plan'])
        cls.receipt = staticmethod(ns['receipt'])

    def test_both_installation_roots_and_all_four_steps(self):
        for data in (DATA, LAB_DATA):
            node_raw = encode(config(data))
            raw = encode(plan(data, node_raw))
            self.check_plan(raw, node_raw, digest(raw), NODE, data)
            for mode in ('arm', 'unchanged', 'disarm', 'rearm'):
                with self.subTest(data=data, mode=mode):
                    doc = result(mode, data)
                    prior = TIME if mode in ('unchanged', 'disarm') else None
                    self.assertEqual(self.receipt(encode(doc), mode, STACK, data, prior), doc)

    def test_pins_bind_file_bytes_and_installation(self):
        node_raw = encode(config(DATA))
        doc = plan(DATA, node_raw)
        raw = encode(doc)
        for args in [(raw, node_raw, doc['plan_sha256'], NODE, DATA),
                     (raw + b' ', node_raw, digest(raw), NODE, DATA),
                     (raw, node_raw + b' ', digest(raw), NODE, DATA),
                     (raw, node_raw, digest(raw), '0' * 32, DATA),
                     (raw, node_raw, digest(raw), NODE, LAB_DATA)]:
            with self.assertRaises(ValueError):
                self.check_plan(*args)

    def test_repinning_cannot_change_required_plan_fields(self):
        node_raw = encode(config(DATA))
        for key, value in [('version', True), ('version', 1.0), ('version', 2),
                           ('automatic_qualification', 1), ('automatic_qualification', False),
                           ('node_config.path', NODE_CONFIG + '.bak'),
                           ('config.installer.node_config_file', NODE_CONFIG + '.bak'),
                           ('config.installer.data_dir', LAB_DATA)]:
            doc = plan(DATA, node_raw)
            target = doc
            *parents, field = key.split('.')
            for name in parents:
                target = target[name]
            target[field] = value
            raw = encode(doc)
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                self.check_plan(raw, node_raw, digest(raw), NODE, DATA)

    def test_repinning_cannot_change_node_identity_or_qualification(self):
        for change in (dict(expected_node_id='1' * 32), dict(state_directory=DATA),
                       dict(auto_qualification=1), dict(auto_qualification=False)):
            node_raw = encode({**config(DATA), **change})
            raw = encode(plan(DATA, node_raw))
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.check_plan(raw, node_raw, digest(raw), NODE, DATA)

    def test_duplicate_keys_even_with_matching_pins(self):
        node_raw = encode(config(DATA))
        raw = encode(plan(DATA, node_raw)).replace(b'"data_dir":', b'"data_dir":"/other","data_dir":')
        with self.assertRaises(ValueError):
            self.check_plan(raw, node_raw, digest(raw), NODE, DATA)
        node_raw = b'{"auto_qualification":false,' + node_raw[1:]
        raw = encode(plan(DATA, node_raw))
        with self.assertRaises(ValueError):
            self.check_plan(raw, node_raw, digest(raw), NODE, DATA)

    def test_receipt_requires_one_complete_unambiguous_object(self):
        doc = result('arm')
        raw = encode(doc)
        for bad in (b'{"status":"replaced",' + raw[1:], raw + raw, raw + b'junk', b'[]', b'null'):
            with self.assertRaises(ValueError):
                self.receipt(bad, 'arm', STACK, DATA, None)
        for key in doc:
            with self.subTest(missing=key), self.assertRaises(ValueError):
                self.receipt(encode({k: v for k, v in doc.items() if k != key}), 'arm', STACK, DATA, None)

    def test_arm_cannot_credit_replacement_or_other_stack(self):
        for change in (dict(version=True), dict(version=1.0), dict(version=2), dict(status='replaced'),
                       dict(status='unchanged'), dict(stack_sha256='e' * 64), dict(previous_stack_sha256=''),
                       dict(baseline_path=result('arm', LAB_DATA)['baseline_path']), dict(extra='unexpected'),
                       dict(changed_fields=['kernel']), dict(changed_fields=None), dict(sanctioned_at=ZERO),
                       dict(sanctioned_at='2026-02-30T12:00:00Z'), dict(sanctioned_at=TIME[:-1] + '.1Z')):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.receipt(encode({**result('arm'), **change}), 'arm', STACK, DATA, None)

    def test_previous_stack_and_time_are_specific_to_the_step(self):
        for mode in ('unchanged', 'disarm'):
            doc = result(mode)
            for change in (dict(previous_stack_sha256='f' * 64), dict(status='unbaselined'),
                           dict(stack_sha256=STACK if mode == 'disarm' else ''),
                           dict(sanctioned_at='2026-12-16T13:02:55Z')):
                with self.subTest(mode=mode, change=change), self.assertRaises(ValueError):
                    self.receipt(encode({**doc, **change}), mode, STACK, DATA, TIME)
            del doc['previous_stack_sha256']
            with self.assertRaises(ValueError):
                self.receipt(encode(doc), mode, STACK, DATA, TIME)


if __name__ == '__main__':
    unittest.main()
