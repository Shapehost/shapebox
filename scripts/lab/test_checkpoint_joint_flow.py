"""Compose both real workload strategies with synthetic guest and witness replies."""
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

import checkpoint_io_reliability_fixture as io
import checkpoint_joint_capacity as capacity
from checkpoint_network_cycle_count import validate_cycle_count
from checkpoint_network_fixture import NetworkCheckpointCycles
import checkpoint_network_witness_replay as replay
import test_checkpoint_network_witness_controller as controller


def generate(directory, count):
    values = controller.fixture(count)
    report = json.loads(values['report_raw'])
    product = report['linux_product_candidate']
    # Keep the managed CLI and network responses. Discard both hand-built
    # workload summaries so acceptance depends on the fields emitted below.
    responses = product.pop('checkpoint_network')['cycles']
    del product['checkpoint_io_reliability']
    ack = 0

    def execute(argv):
        nonlocal ack
        if argv[0] == '/bin/cat':
            return json.dumps(dict(version=1, interface='eth0', capability='network-rebind-v1',
                                   dns='1.1.1.1', ipv6_disabled=True, initial_rebind_sequence=0))
        if argv[-1] == capacity.BEFORE_PROBE_SCRIPT:
            return '10 128000 4096\n11 112000 4096\n'
        if argv[-1].endswith(capacity.PROBE_SCRIPT):
            return '10 128000 4096\n11 110000 4096\n'
        if argv[0] == '/usr/bin/stat':
            return '10\n11\n'
        if argv[-1] == io.NETWORK_PROBE_SCRIPT:
            ack += 1
            digest = io.expected_digest(ack)
            return '\n'.join(map(str, (79, 90, controller.BOOT, ack, digest, digest, int(time.time()),
                                       disk.progress['max_records'], io.WRITER_SCRIPT_SHA256, 90)))
        return ''

    binary, key = directory / 'client', directory / 'key'
    binary.write_bytes(b'fixture')
    key.write_bytes(b'00' * 32)
    key.chmod(0o600)
    disk = io.CheckpointIOCycles(cycles=count, execute=execute,
                                 progress=product.setdefault('checkpoint_io_reliability', {}))
    net = NetworkCheckpointCycles(disk_cycles=disk, execute=execute, vmctl='/unused', common=[],
                                  binary=binary, credential_file=key, project='project', machine='machine',
                                  endpoint='https://witness.example', run_id=controller.RUN,
                                  progress=product.setdefault('checkpoint_network', {}))
    net.progress['disk_workload'] = disk.progress
    net.upload = Mock(side_effect=['/data/workspace/client', '/data/workspace/key'])

    # Match the order of the managed fixture around the real disk strategy.
    def counter(sample):
        now = time.time()
        return dict(sample, unix_time=int(now), host_before=now, host_after=now)

    prior = None
    for i, cycle in enumerate(product['managed_checkpoint']['cycles']):
        row = responses[i]
        net.observe = Mock(side_effect=[controller.client(row['before']['sequence'] - 1),
                                       row['before'], row['after']])
        proof = row['network_restore']
        request = proof['request']
        source = dict(network=dict(config=request['source_config'], rebind_sequence=i,
                                   agent_epoch=request['agent_epoch'], ifindex=2),
                      source=dict(guest_boot_id=controller.BOOT))

        def cli(action, *args, **kwargs):
            if action == 'checkpoint':
                return dict(resume_receipt=dict(status=dict(
                    state='running', network_mode='restricted_ipv4_egress',
                    command_sha256=request['resume_command_sha256'], evidence=dict(checkpoint_network=proof))))
            return dict(checkpoint=dict(id=cycle['checkpoint_id'], resume_command={},
                                        suspend_receipt=dict(manifest=source)))

        cycle['before'] = prior or counter(cycle['before'])
        suspended = net.suspend(i, cli, {})
        net.resume(i, cli, suspended)
        prior = cycle['after'] = counter(cycle['after'])
        net.after_resume(i, cycle['machine'])

    values['report_raw'] = json.dumps(report, indent=2).encode()
    return values


class JointFlowTests(unittest.TestCase):
    def test_managed_loop_timing_through_disk_and_network_acceptance(self):
        from checkpoint_disk_cycle_launcher import validate_result
        from test_checkpoint_disk_cycle_launcher import report as disk_report
        from test_checkpoint_historical_loop import HistoricalLoopTests

        _, _, _, saved = HistoricalLoopTests().run_loop()
        disk = disk_report(2)
        values = controller.fixture()
        network = json.loads(values['report_raw'])
        for report in (disk, network):
            rows = report['linux_product_candidate']['managed_checkpoint']['cycles']
            for row, source in zip(rows, saved['managed_checkpoint']['cycles'], strict=True):
                for key in ('timing_seconds', 'verification_seconds'):
                    row[key] = source[key].copy()

        def validate_disk():
            validate_result(disk, disk, 2, disk['binary_sha256'])

        def validate_network():
            values['report_raw'] = json.dumps(network).encode()
            controller.validate_acceptance(**values)

        for report, validate in ((disk, validate_disk), (network, validate_network)):
            validate()
            rows = report['linux_product_candidate']['managed_checkpoint']['cycles']
            rows[-1]['verification_seconds']['counter'] += 2e-6
            with self.assertRaises(ValueError):
                validate()
            del rows[-1]['verification_seconds']
            with self.assertRaises(ValueError):
                validate()
            del rows[0]['verification_seconds']
            validate()

    def test_strategy_outputs_survive_serialization_and_offline_replay(self):
        for count in (2, 100):
            with self.subTest(count=count), tempfile.TemporaryDirectory() as tmp:
                values = generate(Path(tmp), count)
                report = json.loads(values['report_raw'])
                self.assertEqual(validate_cycle_count(report, count), count)
                disk = report['linux_product_candidate']['checkpoint_io_reliability']
                self.assertEqual(disk['cycles'][-1]['after']['ack'], count * 3)
                output = Path(tmp) / 'controller'
                with patch.object(controller, 'fixture', return_value=values):
                    controller.ControllerTests().run_controller(output, expected_cycles=count)
                pin = replay.digest((output / 'acceptance.json').read_bytes())
                result = replay.verify(output, pin, controller.RUN, count)
                self.assertIs(result['authority'], False)

                # Both serialized copies agree on the wrong digest. Checking
                # only equality of the two summaries would accept this report.
                network = report['linux_product_candidate']['checkpoint_network']
                for workload in (disk, network['disk_workload']):
                    workload['cycles'][-1]['after']['root_sha256'] = '0' * 64
                (output / 'lab-result.json').write_bytes(json.dumps(report, indent=2).encode())
                with self.assertRaisesRegex(ValueError, 'joint disk evidence'):
                    replay.verify(output, pin, controller.RUN, count)


if __name__ == '__main__':
    unittest.main()
