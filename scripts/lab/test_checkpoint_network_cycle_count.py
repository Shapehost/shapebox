import json
import unittest
from checkpoint_network_cycle_count import validate_cycle_count,run_budgets,MAX_SAMPLER_SECONDS,MAX_WITNESS_SAMPLE_ROWS,MAX_NETWORK_REQUESTS,MAX_NETWORK_LEDGER_BYTES
from checkpoint_network_witness_controller import validate_acceptance
from checkpoint_network_two_cycle_launcher import guest_command
from test_checkpoint_network_witness_controller import fixture

class CycleCountTests(unittest.TestCase):
    def test_backing_check_required_on_each_joint_cycle(self):
        for fault in ('missing', 'boolean', 'duration', 'missing_pair', 'alias'):
            report = json.loads(fixture()['report_raw'])
            managed = report['linux_product_candidate']['managed_checkpoint']
            if fault == 'missing':
                del managed['backing_check']
            elif fault == 'boolean':
                managed['cycles'][0]['backing_rehashed'] = 1
            elif fault == 'missing_pair':
                del managed['cycles'][0]['current_backing']
            elif fault == 'alias':
                pair = managed['cycles'][1]['current_backing']
                pair['checkpoint-state.bin']['inode'] = pair['checkpoint-memory.bin']['inode']
            else:
                managed['cycles'][1]['timing_seconds']['backing_rehash'] = -1
            with self.subTest(fault=fault), self.assertRaisesRegex(ValueError, 'checkpoint collection'):
                validate_cycle_count(report, 2)

    def test_cleanup_must_cover_the_final_joint_runtime_and_peer(self):
        values = fixture()
        raw = values['report_raw']
        for field, value in (
                ('retained_for_recovery', True), ('cleanup_errors', ['failed']),
                ('cleanup_error', 'failed'), ('retained_schema', 'held'),
                ('completed', 1), ('stage', 'cleanup'), ('reservations_released', False),
                ('source_images_unchanged', False), ('deleted', False), ('machine_id', '8' * 32),
                ('machine_ids', ['1' * 32]), ('peer_id', '1' * 32), ('peer_id', '8' * 32),
                ('version', True), ('disks_removed', False), ('profile_sha256', '8' * 64),
                ('stale_operation', None), ('stale_digest', None)):
            report = json.loads(raw)
            product = report['linux_product_candidate']
            managed = product['managed_checkpoint']
            cleanup = managed['cleanup_receipt']
            if field.startswith('stale'):
                # Both cleanup records agree, but name the preceding runtime.
                prior = managed['cycles'][0]['resume_runtime']
                if field == 'stale_operation':
                    cleanup['command']['start_operation_id'] = cleanup['deleted']['original_operation_id'] = prior['operation_id']
                else:
                    cleanup['command']['start_command_sha256'] = cleanup['deleted']['command_sha256'] = prior['command_sha256']
            elif field in ('version', 'disks_removed', 'profile_sha256'):
                cleanup['deleted'][field] = value
            elif field == 'peer_id':
                managed[field] = value
            elif field in product:
                product[field] = value
            else:
                report[field] = value
            values['report_raw'] = json.dumps(report).encode()
            with self.subTest(field=field, value=value):
                with self.assertRaisesRegex(ValueError, 'joint cleanup'):
                    validate_cycle_count(report, 2)
                with self.assertRaisesRegex(ValueError, 'joint cleanup'):
                    validate_acceptance(**values)

    def test_joint_assignment_and_placement(self):
        for count in (2, 100):
            values = fixture(count)
            raw = values['report_raw']
            for field, value in (('assignment_id', '9' * 32), ('assignment_epoch', True),
                                 ('assignment_epoch', 2), ('machine_generation', count + 1),
                                 ('node_generation_sha256', '3' * 64), ('cleanup', 'other'),
                                 ('final_node', 'other'), ('final_generation', 'bad'),
                                 ('repeated_assignment', None), ('first_machine', '9' * 32)):
                report = json.loads(raw)
                managed = report['linux_product_candidate']['managed_checkpoint']
                cycles = managed['cycles']
                final = cycles[-1]
                cleanup = managed['cleanup_receipt']['command']
                if field == 'cleanup':
                    cleanup['node_id'] = value
                elif field == 'final_node':
                    cleanup['node_id'] = final['machine']['node_id'] = value
                elif field == 'final_generation':
                    cleanup['node_generation_sha256'] = final['machine']['node_generation_sha256'] = value
                elif field == 'repeated_assignment':
                    final['machine']['assignment_id'] = cycles[0]['machine']['assignment_id']
                elif field == 'first_machine':
                    cycles[0]['machine']['id'] = value
                else:
                    # Matching copies alone cannot establish the resumed assignment.
                    receipt = final['previous_collection']
                    receipt['command']['resume']['command']['identity'][field] = value
                    receipt['collection']['ownership']['resume'][field] = value
                values['report_raw'] = json.dumps(report).encode()
                with self.subTest(count=count, field=field, value=value):
                    with self.assertRaises(ValueError):
                        validate_cycle_count(report, count)
                    with self.assertRaises(ValueError):
                        validate_acceptance(**values, expected_cycles=count)

    def test_pre_forwarding_check_precedes_final_host_cleanup(self):
        values = fixture()
        report = json.loads(values['report_raw'])
        del report['cleanup_verified']
        # The in-guest service runs this before removing forwarding state.
        self.assertEqual(validate_cycle_count(report, 2), 2)
        values['report_raw'] = json.dumps(report).encode()
        with self.assertRaisesRegex(ValueError, 'unsuccessful lab report'):
            validate_acceptance(**values)

    def test_exact_100_proof_and_requested_launcher_count(self):
        values=fixture(100)
        proof=validate_acceptance(**values,expected_cycles=100)
        self.assertEqual((proof['requested_cycles'],proof['observed_cycles']),(100,100))
        payload=guest_command('/opt/bundle','/var/candidate','/opt/config','/opt/initrd','a'*64,'b'*40,100)
        self.assertTrue(payload['arguments']['arg'][1].endswith(' 100'))

    def test_both_report_copies_and_joint_budget_are_required(self):
        values = fixture()
        raw = values['report_raw']
        for fault in ('missing', 'copy', 'type', 'probe', 'available', 'devices', 'cap', 'fallback',
                      'bytes', 'verified', 'requested', 'activity', 'claims', 'replay', 'ledger', 'origin'):
            report = json.loads(raw)
            product = report['linux_product_candidate']
            disk = product['checkpoint_io_reliability']
            net = product['checkpoint_network']
            capacity = net['joint_capacity']
            net['disk_workload'] = disk
            if fault == 'missing':
                del product['checkpoint_io_reliability']
            elif fault == 'copy':
                del net['disk_workload']
            elif fault == 'type':
                net['disk_workload'] = dict(disk, completed=1)
            elif fault == 'probe':
                del capacity['before']
            elif fault == 'available':
                capacity['after']['data']['available_bytes'] -= 4096 * 10
            elif fault == 'devices':
                disk['filesystem_devices']['data'] += 1
            elif fault == 'cap':
                capacity['max_records'] += 1
            elif fault == 'fallback':
                disk['max_records'] = 262144
            elif fault == 'bytes':
                disk['max_bytes_per_disk'] -= 1
            elif fault == 'verified':
                disk['verified_cycles'] = 2.0
            elif fault == 'requested':
                disk['requested_cycles'] = 100
            elif fault == 'activity':
                disk['disk_activity'] = 1
            elif fault == 'claims':
                disk['acknowledged_prefixes_verified'] = False
            elif fault == 'replay':
                disk['cycles'].pop()
            elif fault == 'origin':
                product['first_generation'] += 1
            elif fault == 'ledger':
                net['ledger_disk_preflight']['root_available_bytes'] -= 4096
            values['report_raw'] = json.dumps(report).encode()
            with self.subTest(fault=fault):
                with self.assertRaises(ValueError):
                    validate_cycle_count(report, 2)
                with self.assertRaises(ValueError):
                    validate_acceptance(**values)

    def test_all_disk_observations_prove_the_capped_writer(self):
        raw = fixture(100)['report_raw']
        for fault in ('ordinal', 'generation', 'pid', 'ticks', 'boot', 'digest', 'root', 'bytes',
                      'ack', 'repeat', 'boolean', 'cap', 'script', 'missing', 'clock', 'last'):
            report = json.loads(raw)
            product = report['linux_product_candidate']
            disk = product['checkpoint_io_reliability']
            product['checkpoint_network']['disk_workload'] = disk
            row = disk['cycles'][49]
            sample = row['before']
            if fault == 'ordinal':
                row['cycle'] = 49
            elif fault == 'generation':
                row['machine_generation'] += 1
            elif fault == 'pid':
                sample['pid'] += 1
            elif fault == 'ticks':
                sample['start_ticks'] += 1
            elif fault == 'boot':
                sample['boot_id'] = '00112233-0000-0000-1111-0123456789ab'
            elif fault == 'digest':
                sample.update(root_sha256='0'*64, data_sha256='0'*64)
            elif fault == 'root':
                sample['root_sha256'] = '0'*64
            elif fault == 'bytes':
                sample['acknowledged_bytes_per_disk'] += 1
            elif fault == 'ack':
                sample['ack'] = disk['max_records']
            elif fault == 'repeat':
                row['before'] = disk['cycles'][48]['after']
            elif fault == 'boolean':
                disk['cycles'][0]['before']['ack'] = True
            elif fault == 'cap':
                sample['max_records'] += 1
            elif fault == 'script':
                sample['writer_script_sha256'] = '0'*64
            elif fault == 'missing':
                del sample['data_sha256']
            elif fault == 'clock':
                sample['unix_time'] += 10
            elif fault == 'last':
                disk['cycles'][-1]['after']['data_sha256'] = '0'*64
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                validate_cycle_count(report, 100)

    def test_writer_needs_a_prior_ack_even_with_a_valid_first_digest(self):
        from checkpoint_io_reliability_fixture import RECORD_BYTES, expected_digest
        report = json.loads(fixture()['report_raw'])
        product = report['linux_product_candidate']
        disk = product['checkpoint_io_reliability']
        product['checkpoint_network']['disk_workload'] = disk
        first = disk['cycles'][0]['before']
        first.update(ack=1, acknowledged_bytes_per_disk=RECORD_BYTES,
                     root_sha256=expected_digest(1), data_sha256=expected_digest(1))
        with self.assertRaises(ValueError):
            validate_cycle_count(report, 2)

    def test_writer_acknowledgement_cannot_reach_the_stop_limit(self):
        from checkpoint_io_reliability_fixture import RECORD_BYTES, expected_digest
        from checkpoint_joint_capacity import joint_limit, RESERVE
        report = json.loads(fixture()['report_raw'])
        product = report['linux_product_candidate']
        disk = product['checkpoint_io_reliability']
        net = product['checkpoint_network']
        net['disk_workload'] = disk
        cap = net['joint_capacity']
        for limit in (6, 5):
            # Leave room for both uploads, the ledger, reserve and only
            # enough rounded blocks for the indicated number of records.
            cap['after']['data']['available_bytes'] = (
                MAX_NETWORK_LEDGER_BYTES + RESERVE + cap['client_bytes'] + 4096 + (limit+1)*4096)
            self.assertEqual(limit, joint_limit(cap['before'], cap['after'], cap['client_bytes']))
            cap['max_records'] = limit
            disk.update(max_records=limit, max_bytes_per_disk=limit * RECORD_BYTES)
            disk['before']['max_records'] = limit
            for row in disk['cycles']:
                for phase in ('before', 'after'):
                    row[phase]['max_records'] = limit
            if limit == 6:
                self.assertEqual(validate_cycle_count(report, 2), 2)
                # Reaching the limit exits the writer even if the last ACK
                # is internally consistent and all prefixes are intact.
                row = disk['cycles'][-1]
                prior = row['after']
                row['after'] = dict(prior, ack=limit, acknowledged_bytes_per_disk=limit * RECORD_BYTES,
                                    root_sha256=expected_digest(limit), data_sha256=expected_digest(limit))
                with self.assertRaises(ValueError):
                    validate_cycle_count(report, 2)
                row['after'] = prior
            else:
                with self.assertRaises(ValueError):
                    validate_cycle_count(report, 2)

    def test_historical_collection_and_cleanup_cover_the_same_chain(self):
        values = fixture(100)
        raw = values['report_raw']
        for fault in ('missing', 'artifacts', 'backing', 'machine', 'target', 'successor', 'source',
                      'runtime', 'manifest', 'pin', 'missing-pin', 'duplicate', 'extra', 'malformed', 'order', 'chain'):
            report = json.loads(raw)
            managed = report['linux_product_candidate']['managed_checkpoint']
            row = managed['cycles'][49]
            receipt = row['previous_collection']
            command = receipt['command']
            pins = managed['cleanup_receipt']['command']['checkpoints']
            if fault == 'missing':
                del row['previous_collection']
            elif fault == 'artifacts':
                receipt['artifacts_removed'] = 1
            elif fault == 'backing':
                receipt['backing_removed'] = False
            elif fault == 'machine':
                command['machine_id'] = 'f' * 32
            elif fault == 'target':
                command['target']['manifest']['checkpoint_id'] = row['checkpoint_id']
            elif fault == 'successor':
                command['successor']['manifest']['checkpoint_id'] = pins[0]['checkpoint_id']
            elif fault == 'source':
                command['successor']['source_exit']['runtime']['pid'] += 1
            elif fault == 'runtime':
                command['resume']['runtime']['start_ticks'] += 1
            elif fault == 'manifest':
                command['resume']['command']['manifest']['checkpoint_id'] = row['checkpoint_id']
            elif fault == 'pin':
                pins[-49]['manifest_sha256'] = 'e' * 64
            elif fault == 'missing-pin':
                del pins[48]
            elif fault == 'duplicate':
                pins[48] = pins[47]
            elif fault == 'extra':
                pins.append(dict(checkpoint_id='f'*32, manifest_sha256='e'*64))
            elif fault == 'malformed':
                pins[0]['manifest_sha256'] = 'not a digest'
            elif fault == 'order':
                pins.reverse()
            elif fault == 'chain':
                command['successor']['manifest']['version'] = 999
            values['report_raw'] = json.dumps(report).encode()
            with self.subTest(fault=fault):
                with self.assertRaisesRegex(ValueError, 'checkpoint collection'):
                    validate_cycle_count(report, 100)
                with self.assertRaisesRegex(ValueError, 'checkpoint collection'):
                    validate_acceptance(**values, expected_cycles=100)

    def test_collection_result_must_match_command_and_ownership(self):
        raw = fixture()['report_raw']
        for field, value in (
                ('version', True), ('command.target.source_exit', {}),
                ('command.resume.command.identity.command_sha256', 'f' * 64),
                ('collection.version', 2), ('collection.integrity', {}),
                ('collection.resume_disposals', [{}]), ('collection.manifest', {}),
                ('collection.ownership.version', 1.0), ('collection.ownership.phase', 'resume_running'),
                ('collection.ownership.checkpoint_id', 'a' * 32),
                ('collection.ownership.manifest_sha256', 'a' * 64),
                ('collection.ownership.source_exit', {}), ('collection.ownership.runtime', {}),
                ('collection.ownership.resume_exit', {}), ('collection.ownership.resume.assignment_epoch', True),
                ('collection.ownership.resume.command_sha256', '')):
            report = json.loads(raw)
            row = report['linux_product_candidate']['managed_checkpoint']['cycles'][1]['previous_collection']
            *parents, key = field.split('.')
            for parent in parents:
                row = row[parent]
            row[key] = value
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'checkpoint collection'):
                validate_cycle_count(report, 2)

    def test_padding_cannot_supply_a_hundred_cycles(self):
        values = fixture()
        report = json.loads(values['report_raw'])
        for name in ('managed_checkpoint', 'checkpoint_network'):
            report['linux_product_candidate'][name]['cycles'][1:1] = [{} for _ in range(98)]
        report['linux_product_candidate']['checkpoint_network']['verified_cycles'] = 100
        values['report_raw'] = json.dumps(report).encode()
        values['summary']['checkpoint_network_cycles'] = 100
        with self.assertRaises(ValueError):
            validate_cycle_count(report, 100)
        with self.assertRaises(ValueError):
            validate_acceptance(**values, expected_cycles=100)

    def test_incomplete_middle_fails_before_acceptance(self):
        values = fixture(100)
        raw = values['report_raw']
        for flaw in ('verified', 'ordinal', 'missing', 'generation', 'duplicate', 'receipt', 'rebind', 'runtime'):
            report = json.loads(raw)
            product = report['linux_product_candidate']
            network = product['checkpoint_network']
            row = network['cycles'][49]
            managed = product['managed_checkpoint']['cycles']
            if flaw == 'verified':
                network['verified_cycles'] = 99
            elif flaw == 'ordinal':
                row['cycle'] = 49
            elif flaw == 'missing':
                del row['after']
            elif flaw == 'generation':
                row['machine_generation'] += 1
            elif flaw == 'duplicate':
                managed[49]['checkpoint_id'] = managed[48]['checkpoint_id']
            elif flaw == 'receipt':
                row['after']['receipt']['run_id'] = 'f' * 32
            elif flaw == 'rebind':
                row['network_restore']['acknowledgement']['generation'] += 1
            elif flaw == 'runtime':
                managed[49]['source_exit']['runtime']['pid'] += 1
            values['report_raw'] = json.dumps(report).encode()
            with self.subTest(flaw=flaw), self.assertRaises(ValueError):
                validate_acceptance(**values, expected_cycles=100)

    def test_joint_host_runtime_continuity(self):
        for count in (2, 100):
            values = fixture(count)
            raw = values['report_raw']
            for fault in ('stopped', 'missing', 'initial', 'previous', 'first_resume', 'boot', 'ticks', 'earlier_start', 'owner', 'source_digest'):
                report = json.loads(raw)
                cycles = report['linux_product_candidate']['managed_checkpoint']['cycles']
                final = cycles[-1]
                runtime = final['resume_runtime']
                if fault == 'stopped':
                    final['machine']['observed_state'] = 'stopped'
                elif fault == 'missing':
                    del final['machine']['observed_state']
                elif fault == 'boot':
                    runtime['host_boot_id'] = '22222222-2222-4222-8222-222222222222'
                elif fault == 'owner':
                    final['machine']['operation_id'] = runtime['operation_id']
                elif fault == 'source_digest':
                    final['source_exit']['receipt_sha256'] = 'broken'
                    collection = final['previous_collection']
                    collection['command']['successor']['source_exit'] = final['source_exit']
                    collection['collection']['ownership']['resume_exit'] = final['source_exit']
                elif fault == 'ticks':
                    runtime['start_ticks'] = True
                elif fault == 'earlier_start':
                    runtime['start_ticks'] = final['source_exit']['runtime']['start_ticks'] - 1
                else:
                    prior = {'initial': cycles[0]['source_exit']['runtime'],
                             'previous': cycles[-2]['resume_runtime'],
                             'first_resume': cycles[0]['resume_runtime']}[fault]
                    runtime.update(pid=prior['pid'], start_ticks=prior['start_ticks'])
                values['report_raw'] = json.dumps(report).encode()
                with self.subTest(count=count, fault=fault):
                    with self.assertRaisesRegex(ValueError, 'joint runtime'):
                        validate_cycle_count(report, count)
                    with self.assertRaisesRegex(ValueError, 'joint runtime'):
                        validate_acceptance(**values, expected_cycles=count)

    def test_joint_runtime_distinct_pid_same_tick(self):
        values = fixture()
        report = json.loads(values['report_raw'])
        final = report['linux_product_candidate']['managed_checkpoint']['cycles'][-1]
        final['resume_runtime']['start_ticks'] = final['source_exit']['runtime']['start_ticks']
        values['report_raw'] = json.dumps(report).encode()
        validate_acceptance(**values)

    def test_joint_runtime_pid_reuse_with_new_start(self):
        values = fixture()
        report = json.loads(values['report_raw'])
        cycles = report['linux_product_candidate']['managed_checkpoint']['cycles']
        cycles[-1]['resume_runtime']['pid'] = cycles[0]['resume_runtime']['pid']
        values['report_raw'] = json.dumps(report).encode()
        validate_acceptance(**values)

    def test_joint_process_startup(self):
        values = fixture()
        raw = values['report_raw']
        for field, value in (('pid', 78), ('pid', 79), ('start_ticks', 86), ('start_ticks', 91)):
            report = json.loads(raw)
            for cycle in report['linux_product_candidate']['checkpoint_network']['cycles']:
                for phase in ('before', 'after'):
                    cycle[phase][field] = value
            values['report_raw'] = json.dumps(report).encode()
            with self.subTest(field=field, value=value), self.assertRaisesRegex(ValueError, 'joint process startup'):
                validate_acceptance(**values)

    def test_joint_clock_order(self):
        # Both individual streams stay ordered and within their own brackets.
        # Only the interleaving contradicts the managed fixture.
        values = fixture()
        raw = values['report_raw']
        for fault in ('baseline', 'before_resume', 'after_resume', 'next_cycle', 'guest'):
            report = json.loads(raw)
            product = report['linux_product_candidate']
            counter = product['managed_checkpoint']['cycles'][0]
            for disk in (product['checkpoint_io_reliability'], product['checkpoint_network']['disk_workload']):
                before, after = (disk['cycles'][0][phase] for phase in ('before', 'after'))
                if fault == 'baseline':
                    before['host_before'] = counter['before']['host_before']
                elif fault == 'before_resume':
                    before['host_after'] = counter['after']['host_after']
                elif fault == 'after_resume':
                    after['host_before'] = counter['after']['host_before']
                elif fault == 'next_cycle':
                    after['host_after'] = disk['cycles'][1]['before']['host_after']
                else:
                    after['unix_time'] = counter['after']['unix_time'] - 1
            values['report_raw'] = json.dumps(report).encode()
            with self.subTest(fault=fault), self.assertRaisesRegex(ValueError, 'managed probe order'):
                validate_acceptance(**values)

    def test_managed_counter_must_continue_through_every_resume(self):
        values = fixture(100)
        raw = values['report_raw']
        for fault in ('missing', 'pid', 'ticks', 'boot', 'stalled', 'boolean', 'clock', 'bracket',
                      'reversed', 'infinite', 'gap', 'process', 'peer'):
            report = json.loads(raw)
            managed = report['linux_product_candidate']['managed_checkpoint']
            cycle = managed['cycles'][49]
            before, after = cycle['before'], cycle['after']
            if fault == 'missing':
                del cycle['before']
            elif fault == 'pid':
                after['pid'] += 1
            elif fault == 'ticks':
                after['start_ticks'] += 1
            elif fault == 'boot':
                after['boot_id'] = '12345678-1234-1234-1234-123456789abc'
            elif fault == 'stalled':
                after['value'] = before['value']
            elif fault == 'boolean':
                managed['cycles'][0]['before']['value'] = True
            elif fault == 'clock':
                # Still inside its own observation bracket, but before the last guest time.
                after.update(unix_time=before['unix_time']-1, host_before=before['host_before'],
                             host_after=before['host_after'])
            elif fault == 'bracket':
                after['unix_time'] += 4
            elif fault == 'reversed':
                after['host_before'], after['host_after'] = after['host_after'], after['host_before']
            elif fault == 'infinite':
                after['host_after'] = float('inf')
            elif fault == 'gap':
                before['host_before'] -= 0.5
            elif fault == 'process':
                managed['same_ram_process_all_resumes'] = False
            else:
                managed['peer_preserved'] = 1
            values['report_raw'] = json.dumps(report).encode()
            with self.subTest(fault=fault), self.assertRaisesRegex(ValueError, 'managed'):
                validate_acceptance(**values, expected_cycles=100)

    def test_two_cannot_satisfy_100_and_counts_cannot_disagree(self):
        with self.assertRaises(ValueError):validate_acceptance(**fixture(),expected_cycles=100)
        for managed,network in ((100,2),(2,100),(99,100),(100,101)):
            report={'linux_product_candidate':{name:{'completed':True,'cycles':[{}]*count} for name,count in (('managed_checkpoint',managed),('checkpoint_network',network))}}
            with self.subTest(managed=managed,network=network),self.assertRaises(ValueError):validate_cycle_count(report,100)
        values=fixture();values['summary']['checkpoint_network_cycles']=100
        with self.assertRaises(ValueError):validate_acceptance(**values,expected_cycles=2)

    def test_only_explicit_supported_integer_counts(self):
        for count in (True,1,99,101,'100'):
            with self.assertRaises(ValueError):validate_cycle_count({},count)

class NetworkBudgetTests(unittest.TestCase):
    def test_end_to_end_defaults_cover_fixture_and_cleanup(self):
        self.assertEqual(run_budgets(100),dict(fixture=37800,launcher=39600,controller=40200,sampler=40320))
        self.assertEqual(run_budgets(2),dict(fixture=2520,launcher=4320,controller=4920,sampler=5040))
        self.assertEqual(MAX_WITNESS_SAMPLE_ROWS,403201)
        self.assertLess(MAX_SAMPLER_SECONDS,43200)
        self.assertGreaterEqual(MAX_NETWORK_REQUESTS,43200*4+1)
        self.assertLess(388*MAX_NETWORK_REQUESTS,MAX_NETWORK_LEDGER_BYTES)
        from checkpoint_network_two_cycle_launcher import run_budgets as launcher_budget
        self.assertEqual(launcher_budget(100),run_budgets(100))
