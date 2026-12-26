"""Private temporary artifacts only. Both launcher and sampler are test doubles."""
import copy
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import checkpoint_network_cycle_evidence as evidence
import checkpoint_network_witness_replay as replay
import test_checkpoint_network_witness_controller as controller


RUN = 'a' * 32
synthetic = controller.fixture


class ReplayTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)/'controller'
        with patch.object(controller, 'fixture', return_value=synthetic()):
            controller.ControllerTests().run_controller(self.directory)
        self.pin = replay.digest((self.directory/'acceptance.json').read_bytes())

    def test_exact_replay(self):
        result = replay.verify(self.directory, self.pin, RUN, 2)
        self.assertIs(result['authority'], False)
        for pin, run, cycles in [('0'*64, RUN, 2), (self.pin, '1'*32, 2), (self.pin, RUN, 100)]:
            with self.assertRaises(ValueError):
                replay.verify(self.directory, pin, run, cycles)

    def test_sampler_must_cover_workload(self):
        for index, seq, reason in [(0, 1, 'Nonempty initial'), (-1, 8, 'Final receipt')]:
            values = synthetic()
            rows = [json.loads(row) for row in values['samples_raw'].splitlines()]
            rows[index]['sequence'] = seq
            values['samples_raw'] = b''.join(map(replay.wire, rows))
            directory = self.directory.parent / reason
            with self.subTest(index=index), patch.object(controller, 'fixture', return_value=values):
                with self.assertRaisesRegex(ValueError, reason):
                    controller.ControllerTests().run_controller(directory)
                self.assertFalse((directory/'acceptance.json').exists())
                self.assertTrue((directory/'failure.json').exists())
                self.assertEqual((directory/'witness-samples.jsonl').read_bytes(), values['samples_raw'])
                if index == 0:
                    self.assertFalse((directory/'run-process.json').exists())
                else:
                    self.assertEqual((directory/'collected-witness-samples.jsonl').read_bytes(), values['samples_raw'])

    def test_long_controller_and_replay(self):
        for case in ('valid', 'network', 'ledger', 'counter', 'collection', 'cleanup'):
            values = synthetic(100)
            directory = self.directory.parent / case
            if case != 'valid':
                report = json.loads(values['report_raw'])
                product = report['linux_product_candidate']
                if case == 'network':
                    product['checkpoint_network']['cycles'][49]['after']['sequence'] -= 1
                elif case == 'ledger':
                    product['checkpoint_network']['cycles'][49]['after']['ledger_bytes'] -= 1
                elif case == 'cleanup':
                    product['reservations_released'] = False
                elif case == 'collection':
                    del product['managed_checkpoint']['cycles'][49]['previous_collection']
                else:
                    del product['managed_checkpoint']['cycles'][49]['before']
                values['report_raw'] = replay.wire(report)
            with self.subTest(case=case), patch.object(controller, 'fixture', return_value=values):
                runner = controller.ControllerTests()
                if case == 'valid':
                    runner.run_controller(directory, expected_cycles=100)
                    pin = replay.digest((directory/'acceptance.json').read_bytes())
                    self.assertEqual(replay.verify(directory, pin, RUN, 100)['cycles'], 100)
                else:
                    with self.assertRaises(ValueError):
                        runner.run_controller(directory, expected_cycles=100)
                    self.assertFalse((directory/'acceptance.json').exists())
                    self.assertTrue((directory/'failure.json').exists())
                    self.assertEqual((directory/'lab-result.json').read_bytes(), values['report_raw'])
                    self.assertEqual((directory/'gate-released.json').read_bytes(), values['gate_raw'])
                    self.assertEqual((directory/'collected-witness-samples.jsonl').read_bytes(), values['samples_raw'])

    def test_replay_refuses_resealed_missing_source_cleanup(self):
        self.check_resealed_omission(None, 'source_images_unchanged', 'joint cleanup')

    def test_replay_refuses_resealed_missing_managed_counter(self):
        self.check_resealed_omission(0, 'after', 'managed counter')

    def test_replay_refuses_resealed_missing_collection(self):
        self.check_resealed_omission(1, 'previous_collection', 'checkpoint collection')

    def test_replay_refuses_resealed_missing_collection_result(self):
        self.check_resealed_omission(1, 'previous_collection.collection', 'checkpoint collection')

    def check_resealed_omission(self, index, field, reason):
        # Recompute the public digests as an older controller would have done.
        report = json.loads((self.directory/'lab-result.json').read_bytes())
        row = report['linux_product_candidate']
        if index is not None:
            row = row['managed_checkpoint']['cycles'][index]
        *parents, key = field.split('.')
        for parent in parents:
            row = row[parent]
        del row[key]
        self.check_resealed_report(report, reason)

    def test_replay_refuses_resealed_shared_guest_pid(self):
        report = json.loads((self.directory/'lab-result.json').read_bytes())
        product = report['linux_product_candidate']
        writer = product['checkpoint_io_reliability']['cycles'][0]['before']
        for cycle in product['managed_checkpoint']['cycles']:
            for phase in ('before', 'after'):
                cycle[phase]['pid'] = writer['pid']
        self.check_resealed_report(report, 'joint process startup')

    def test_replay_requires_initial_network_progress(self):
        report = json.loads((self.directory/'lab-result.json').read_bytes())
        report['linux_product_candidate']['checkpoint_network']['cycles'][0]['before'] = controller.client(1)
        self.check_resealed_report(report, 'initial network progress')

    def test_replay_refuses_resealed_ledger_growth(self):
        original = (self.directory/'lab-result.json').read_bytes()
        for delta in (-1, 1):
            report = json.loads(original)
            cycles = report['linux_product_candidate']['checkpoint_network']['cycles']
            # Keep all lengths increasing and all subsequent deltas correct.
            for sample in (cycles[0]['after'], cycles[1]['before'], cycles[1]['after']):
                sample['ledger_bytes'] += delta
            with self.subTest(delta=delta):
                self.check_resealed_report(report, 'ledger byte growth')

    def test_ledger_row_has_only_wire_fields(self):
        report = json.loads((self.directory/'lab-result.json').read_bytes())
        sample = report['linux_product_candidate']['checkpoint_network']['cycles'][0]['after']
        sample['receipt']['extra'] = 1
        self.check_resealed_report(report, 'ledger receipt fields')

    def test_replay_refuses_noncanonical_ledger_timestamp(self):
        original = (self.directory/'lab-result.json').read_bytes()
        for stamp in ('2026-11-15T00:00:01.120Z', '2026-02-29T00:00:01.123Z', '2026-11-15T24:00:01.123Z'):
            report = json.loads(original)
            sample = report['linux_product_candidate']['checkpoint_network']['cycles'][0]['after']
            sample['receipt']['committed_at'] = stamp
            with self.subTest(stamp=stamp):
                self.check_resealed_report(report, 'Invalid client progress')

    def test_replay_refuses_reused_ledger_hash(self):
        original = (self.directory/'lab-result.json').read_bytes()
        for index, phase in ((0, 'after'), (1, 'before')):
            report = json.loads(original)
            cycles = report['linux_product_candidate']['checkpoint_network']['cycles']
            cycles[index][phase]['ledger_sha256'] = cycles[0]['before']['ledger_sha256']
            with self.subTest(index=index):
                self.check_resealed_report(report, 'Reused network ledger prefix digest')

    def test_replay_requires_checkpoint_profile(self):
        original = (self.directory/'lab-result.json').read_bytes()
        for fault, reason in [('start', 'Network client identity'), ('size', 'Invalid client progress')]:
            report = json.loads(original)
            for cycle in report['linux_product_candidate']['checkpoint_network']['cycles']:
                for phase in ('before', 'after'):
                    if fault == 'start':
                        cycle[phase]['process_started_at'] = '0001-01-01T00:00:00Z'
                    else:
                        cycle[phase] = controller.client(cycle[phase]['sequence'], size=4096)
            with self.subTest(fault=fault):
                self.check_resealed_report(report, reason)

    def test_skipped_ledger_rows(self):
        # The skipped rows have one, two and three sequence digits. Use
        # independently serialized rows to check the inclusive byte limits.
        prior = 8
        current = controller.client(102)['receipt']
        stamp = '2026-11-15T00:00:01'
        final = len(replay.wire(current))

        def growth(fraction):
            return final + sum(len(replay.wire(dict(current, sequence=i, committed_at=stamp + fraction + 'Z')))
                               for i in range(prior + 1, current['sequence']))

        low, high = growth(''), growth('.123456789')
        for length in (low, growth('.1'), high):
            evidence.check_ledger_growth(current, prior, length)
        for length in (low - 1, low + 1, high + 1):
            with self.subTest(length=length), self.assertRaisesRegex(ValueError, 'ledger byte growth'):
                evidence.check_ledger_growth(current, prior, length)
        last = controller.client(evidence.MAX_NETWORK_REQUESTS)
        evidence.check_ledger_growth(last['receipt'], 0, last['ledger_bytes'])

    def test_replay_refuses_resealed_overlapping_probes(self):
        report = json.loads((self.directory/'lab-result.json').read_bytes())
        product = report['linux_product_candidate']
        start = product['checkpoint_io_reliability']['cycles'][0]['before']['host_before']
        product['managed_checkpoint']['cycles'][0]['before']['host_after'] = start + 1
        self.check_resealed_report(report, 'managed probe order')

    def check_resealed_report(self, report, reason):
        raw = replay.wire(report)
        (self.directory/'lab-result.json').write_bytes(raw)
        acceptance, terminal = self.directory/'acceptance.json', self.directory/'terminal-client.json'
        proof, client = json.loads(acceptance.read_bytes()), json.loads(terminal.read_bytes())
        proof['report_sha256'] = client['report_sha256'] = replay.digest(raw)
        terminal.write_bytes(replay.wire(client))
        proof['terminal_client_sha256'] = replay.digest(terminal.read_bytes())
        acceptance.write_bytes(replay.wire(proof))
        with self.assertRaisesRegex(ValueError, reason):
            replay.verify(self.directory, replay.digest(acceptance.read_bytes()), RUN, 2)

    def test_replay_of_older_acceptance_with_incomplete_samples(self):
        # Reproduce receipts issued when only replay checked the endpoints.
        for index, seq, reason in [(0, 1, 'Nonempty initial'), (-1, 8, 'Final receipt')]:
            rows = [json.loads(row) for row in synthetic()['samples_raw'].splitlines()]
            rows[index]['sequence'] = seq
            raw = b''.join(map(replay.wire, rows))
            for name in ('collected-witness-samples.jsonl', 'validated-witness-samples.jsonl', 'witness-samples.jsonl'):
                (self.directory/name).write_bytes(raw)
            path = self.directory/'acceptance.json'
            proof = json.loads(path.read_bytes())
            proof['samples_sha256'] = replay.digest(raw)
            path.write_bytes(replay.wire(proof))
            with self.subTest(index=index), self.assertRaisesRegex(ValueError, reason):
                replay.verify(self.directory, replay.digest(path.read_bytes()), RUN, 2)

    def test_artifacts(self):
        for name in ['clock-windows.jsonl', 'clocks-before.json', 'clocks-after.json', 'run-stdout.log',
                     'lab-result.json', 'gate-released.json', 'terminal-client.json', 'witness-samples.jsonl',
                     'collected-witness-samples.jsonl', 'validated-witness-samples.jsonl']:
            path = self.directory/name
            original = path.read_bytes()
            path.write_bytes(b'!' + original)
            with self.subTest(name=name), self.assertRaises(ValueError):
                replay.verify(self.directory, self.pin, RUN, 2)
            path.write_bytes(original)
        path = self.directory/'acceptance.json'
        proof = json.loads(path.read_bytes())
        proof['held_samples'] += 1
        path.write_bytes(replay.wire(proof))
        with self.assertRaisesRegex(ValueError, 'Recomputed'):
            replay.verify(self.directory, replay.digest(path.read_bytes()), RUN, 2)

    def test_failure_markers_and_links(self):
        for marker in ('failure.json', 'clock-error.json', 'clock-final-error.json'):
            path = self.directory/marker
            path.symlink_to('absent')
            with self.assertRaises(ValueError):
                replay.verify(self.directory, self.pin, RUN, 2)
            path.unlink()
        path = self.directory/'acceptance.json'
        os.link(path, self.directory/'alias')
        with self.assertRaises(ValueError):
            replay.verify(self.directory, self.pin, RUN, 2)
        path.unlink()
        path.symlink_to('alias')
        with self.assertRaises(OSError):
            replay.verify(self.directory, self.pin, RUN, 2)

    def test_restore_chain(self):
        # Reports may be key-sorted independently of the Go request digest.
        product = json.loads(synthetic(100)['report_raw'])['linux_product_candidate']
        product = json.loads(json.dumps(product, sort_keys=True))
        proof = dict(run_id=RUN, requested_cycles=100, held_sequence=7)
        self.assertEqual(evidence.check_cycles(product, proof), 205)
        for flaw in ('stage', 'activation', 'ack', 'source', 'interface', 'epoch', 'generation',
                     'assignment', 'mac', 'boolean-slot', 'extra-field'):
            changed = copy.deepcopy(product)
            cycle = changed['checkpoint_network']['cycles'][49]
            network = cycle['network_restore']
            request, ack = network['request'], network['acknowledgement']
            if flaw == 'stage':
                network['stage']['operation_id'] = '1'*32
            elif flaw == 'activation':
                network['activation']['stage'] = {}
            elif flaw == 'ack':
                ack['request_sha256'] = '1'*64
            elif flaw == 'source':
                request['source_config']['gateway_mac'] = '02:00:00:00:00:ff'
            elif flaw == 'interface':
                ack['observed']['ifindex'] += 1
            elif flaw == 'epoch':
                request['agent_epoch'] = ack['agent_epoch'] = '1'*32
            elif flaw == 'generation':
                request['generation'] = ack['generation'] = 51
            elif flaw == 'boolean-slot':
                ack['observed']['config']['slot'] = True
            elif flaw == 'extra-field':
                request['extra'] = 1
            elif flaw == 'assignment':
                managed = changed['managed_checkpoint']['cycles']
                managed[49]['machine']['assignment_id'] = managed[47]['machine']['assignment_id']
            else:
                cycle['after']['receipt']['mac'] = ''
            if flaw in ('source', 'epoch', 'generation'):
                ack['request_sha256'] = evidence.rebind_digest(request)
            with self.subTest(flaw=flaw), self.assertRaises(ValueError):
                evidence.check_cycles(changed, proof)

    def test_middle_of_long_run(self):
        product = json.loads(synthetic(100)['report_raw'])['linux_product_candidate']
        proof = dict(run_id=RUN, requested_cycles=100, held_sequence=7)
        self.assertEqual(evidence.check_cycles(product, proof), 205)
        for flaw in ('duplicate', 'runtime', 'generation', 'foreign', 'receipt', 'sequence', 'payload', 'client'):
            changed = copy.deepcopy(product)
            managed = changed['managed_checkpoint']['cycles']
            cycle = changed['checkpoint_network']['cycles'][49]
            if flaw == 'duplicate':
                managed[49]['checkpoint_id'] = managed[48]['checkpoint_id']
            elif flaw == 'runtime':
                managed[49]['source_exit']['runtime']['pid'] += 1
            elif flaw == 'generation':
                cycle['machine_generation'] += 1
            elif flaw == 'foreign':
                cycle['network_restore']['request']['resume_operation_id'] = 'f'*32
            elif flaw == 'receipt':
                cycle['after']['receipt']['run_id'] = 'f'*32
            elif flaw == 'sequence':
                cycle['after'] = cycle['before']
            elif flaw == 'payload':
                cycle['after']['receipt']['response_sha256'] = 'f'*64
            else:
                cycle['after']['start_ticks'] += 1
            with self.subTest(flaw=flaw), self.assertRaises(ValueError):
                evidence.check_cycles(changed, proof)
