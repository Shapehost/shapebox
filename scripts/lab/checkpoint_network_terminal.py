"""Derive client termination from completed typed VM cleanup, never quiet traffic.

Also usable with retained a0 controller artifacts: input bytes are unchanged and
acceptance must bind the exact complete report. This is an evidence adapter, not
an independent authentication or process-exit-code assertion.
"""
import hashlib
import json
import re


def require(value):
    if not value:
        raise ValueError('Terminal network client evidence is incomplete')


def terminal_client(report_raw, acceptance):
    require(type(report_raw) is bytes and 0 < len(report_raw) <= 32 << 20)
    require(acceptance.get('completed') is True and acceptance.get('report_sha256') == hashlib.sha256(report_raw).hexdigest())
    return typed_cleanup(report_raw, report_id=acceptance["report_id"], count=acceptance["requested_cycles"], observed_cycles=acceptance["observed_cycles"])


def typed_cleanup(report_raw, *, report_id, count, observed_cycles):
    """Validate guest cleanup only. This does not establish external acceptance."""
    require(type(report_raw) is bytes and 0 < len(report_raw) <= 32 << 20)
    report = json.loads(report_raw)
    require(report.get('passed') is True and report.get('cleanup_verified') is True and report.get('id') == report_id)
    product = report['linux_product_candidate']
    managed, network = product['managed_checkpoint'], product['checkpoint_network']
    require(type(count) is int and count in (2, 100) and observed_cycles == count)
    require(all(managed.get(k) is True for k in ('completed', 'source_and_successor_exited', 'artifacts_removed', 'reservations_released')))
    require(managed.get('stage') == 'complete' and network.get('completed') is True and network.get('same_ram_network_process') is True)
    require(len(managed['cycles']) == len(network['cycles']) == count)
    run = network['run_id']; require(re.fullmatch('[0-9a-f]{32}', run) is not None)
    current, net = managed['cycles'][-1], network['cycles'][-1]
    runtime, client = current['resume_runtime'], net['after']
    binding = net['network_restore']['request']
    require(binding['resume_operation_id'] == runtime['operation_id'] and binding['resume_command_sha256'] == runtime['command_sha256'])
    require(binding['guest_boot_id'] == client['boot_id'])
    for key in ('pid', 'start_ticks'):
        require(type(runtime[key]) is int and runtime[key] > 0 and type(client[key]) is int and client[key] > 0)
    receipt = client.get('receipt')
    require(type(client['sequence']) is int and client['sequence'] > 0 and type(receipt) is dict and
            receipt.get('run_id') == run and type(receipt.get('sequence')) is int and
            receipt['sequence'] == client['sequence'])
    cleanup = managed['cleanup_receipt']; command, deleted = cleanup['command'], cleanup['deleted']
    require(cleanup['version'] == 1 and cleanup['artifacts_removed'] is True and deleted['runtime_stopped'] is True and deleted['disks_removed'] is True)
    require(deleted['scope'] == 'persistent_linux_delete' and deleted['delete_operation_id'] == command['operation_id'])
    require(deleted['original_operation_id'] == command['start_operation_id'] and deleted['command_sha256'] == command['start_command_sha256'])
    machine = current['machine']
    require(command['machine_id'] == machine['id'] and machine['current_operation_id'] == runtime['operation_id'])
    require(command['node_id'] == machine['node_id'] and command['node_generation_sha256'] == machine['node_generation_sha256'])
    require(any(pin['checkpoint_id'] == current['checkpoint_id'] for pin in command['checkpoints']))
    return dict(version=1, scope='network_client_terminated_with_owned_vmm', run_id=run,
                report_id=report['id'], report_sha256=hashlib.sha256(report_raw).hexdigest(), requested_cycles=count,
                termination_basis='exact_final_vmm_exit_and_completed_typed_checkpoint_cleanup',
                runtime=runtime, client={k:client[k] for k in ('pid','start_ticks','boot_id','process_started_at')},
                last_acknowledged_sequence=client['sequence'], cleanup_operation_id=command['operation_id'])
