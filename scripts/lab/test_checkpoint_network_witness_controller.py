import copy
import contextlib
from functools import lru_cache
import subprocess
import signal
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from checkpoint_network_gate_artifacts import archive_released_marker
from checkpoint_network_witness_controller import orchestrate, validate_acceptance, final_summary, MAX_REPORT
from checkpoint_network_fixture import payload
import checkpoint_network_witness_replay as replay
import test_checkpoint_network_witness_observer as witness_tests


RUN = 'a' * 32
BOOT = '01234567-89ab-cdef-0123-456789abcdef'


@lru_cache(maxsize=512)
def fixture_digest(seq, direction, size):
    return replay.digest(payload(RUN, seq, direction, size))


def client(seq, size=32768):
    receipt = dict(version=1, mac='1'*64, committed_at='2026-11-15T00:00:01.123Z', run_id=RUN, sequence=seq, payload_bytes=size,
                   payload_sha256=fixture_digest(seq, 'request', size),
                   response_sha256=fixture_digest(seq, 'response', size))
    # The synthetic witness commits every row with the same timestamp width.
    # Group earlier receipts by decimal width rather than generating payloads.
    ledger_bytes = 0
    start = 1
    while start <= seq:
        rows = min(seq + 1, start * 10) - start
        ledger_bytes += rows * len(replay.wire(dict(receipt, sequence=start)))
        start *= 10
    return dict(pid=77, start_ticks=88, boot_id=BOOT, process_started_at='2026-11-15T00:00:00Z',
                sequence=seq, receipt=receipt, pinned_ipv4='8.8.8.8', ledger_bytes=ledger_bytes,
                ledger_sha256=replay.digest(str(seq).encode()), verified_request_payload_bytes=size*seq,
                verified_response_payload_bytes=size*seq)


def restore(runtime, i):
    def config(slot):
        return dict(slot=slot, guest_cidr=f'10.252.0.{slot*4+2}/30', gateway=f'10.252.0.{slot*4+1}',
                    mac=f'06:00:fc:00:{slot:02x}:02', gateway_mac=f'02:00:00:00:00:{slot:02x}')

    op, target = runtime['operation_id'], config(2-i%2)
    request = dict(version=1, resume_operation_id=op, resume_command_sha256=runtime['command_sha256'],
                   runtime_id=op, guest_boot_id=BOOT, agent_epoch='f'*32, generation=i+1,
                   claim_sha256='e'*64, source_config=config(1+i%2), target_config=target)
    stage = dict(version=1, operation_id=op, claim_sha256=request['claim_sha256'], gateway_mac=target['gateway_mac'],
                 config=dict(guest_cidr=target['guest_cidr'], guest_ip=target['guest_cidr'].split('/')[0],
                             gateway=target['gateway'], mac=target['mac'], dns_server='1.1.1.1', tap_name='tap0'))
    ack = dict(version=1, request_sha256=replay.digest(replay.wire(request)[:-1]), guest_boot_id=BOOT,
               agent_epoch=request['agent_epoch'], generation=i+1,
               observed=dict(config=target.copy(), ifindex=2, up=True, ipv6_disabled=True, dns='1.1.1.1'))
    return dict(version=1, stage=stage, request=request, acknowledgement=ack,
                activation=dict(version=1, stage=copy.deepcopy(stage)))


def joint_disk_fixture(product, count):
    from checkpoint_io_reliability_fixture import RECORD_BYTES, WRITER_SCRIPT_SHA256, record
    from checkpoint_joint_capacity import joint_limit, RESERVE, MAX_NETWORK_LEDGER_BYTES

    net = product['checkpoint_network']
    before = dict(root=dict(device=10, available_bytes=1 << 30, block_bytes=4096),
                  data=dict(device=11, available_bytes=512 << 20, block_bytes=4096))
    after = copy.deepcopy(before)
    after['data']['available_bytes'] -= 8 << 20
    client_bytes = 8 << 20
    cap = joint_limit(before, after, client_bytes)
    net['joint_capacity'] = dict(before=before, after=after, client_bytes=client_bytes, max_records=cap)
    net['ledger_disk_preflight'] = dict(root_available_bytes=before['root']['available_bytes'],
                                        data_available_bytes=before['data']['available_bytes'],
                                        max_bytes_per_ledger=MAX_NETWORK_LEDGER_BYTES,
                                        reserve_bytes_per_filesystem=RESERVE)
    disk = dict(completed=True, requested_cycles=count, verified_cycles=count,
                same_writer_all_cycles=True, acknowledged_prefixes_verified=True,
                filesystem_devices=dict(root=10, data=11), disk_activity=True, network_activity=False,
                max_records=cap, max_bytes_per_disk=cap * RECORD_BYTES, cycles=[])
    digest = hashlib.sha256(record(1))
    for i, cycle in enumerate(net['cycles']):
        writer = dict(cycle=i+1, machine_generation=cycle['machine_generation'])
        for j, phase in enumerate(('before', 'after')):
            ack = 2*i+j+2
            digest.update(record(ack))
            now = 1794700800 + i*10 + (4 if j == 0 else 12)
            writer[phase] = dict(pid=79, start_ticks=90, boot_id=BOOT, ack=ack,
                                 unix_time=now, host_before=now - 0.1, host_after=now + 0.1,
                                 root_sha256=digest.hexdigest(), data_sha256=digest.hexdigest(),
                                 max_records=cap, acknowledged_bytes_per_disk=ack * RECORD_BYTES,
                                 writer_script_sha256=WRITER_SCRIPT_SHA256)
        disk['cycles'].append(writer)
    disk.update(stage='cycle_verified', before=writer['before'])
    product['checkpoint_io_reliability'] = net['disk_workload'] = disk


def fixture(count=2):
    from test_network_endpoint_rotation import completed_fixture
    gate, samples = witness_tests.WitnessGateTests().fixture()
    gate.update(version=1, command_sha256='c'*64)
    raw = json.dumps(gate).encode()
    report_id = 'service-split-' + 'd'*12
    terminal = completed_fixture()['linux_product_candidate']['managed_checkpoint']
    base = terminal['cycles'][-1]
    managed = dict(completed=True, cycles=[], same_ram_process_all_resumes=True, peer_preserved=True)
    managed.update({k:v for k,v in terminal.items() if k != 'cycles'})
    managed.update(backing_check='sha256-v1', machine_id=base['machine']['id'], peer_id='9' * 32)
    network = dict(completed=True, run_id=RUN, cycles=[], same_ram_network_process=True,
                   authenticated_receipt_progress=True, durable_ledger_prefixes_verified=True, verified_cycles=count)
    report = dict(id=report_id, passed=True, cleanup_verified=True,
                  checkpoint_gate_released_artifact=dict(file='checkpoint-gate-released.json', bytes=len(raw),
                                                         sha256=hashlib.sha256(raw).hexdigest()),
                  linux_product_candidate=dict(first_generation=1, managed_checkpoint=managed, checkpoint_network=network,
                                               machine_id=managed['machine_id'], machine_ids=[managed['machine_id'], managed['peer_id']],
                                               completed=True, stage='complete', deleted=True,
                                               reservations_released=True, source_images_unchanged=True))
    def counter(index):
        now = 1794700800 + index * 10
        return dict(pid=78, start_ticks=87, boot_id=BOOT, value=100001 + index,
                    unix_time=now, host_before=now - 0.1, host_after=now + 0.1)

    for i in range(count):
        cycle = copy.deepcopy(base)
        cycle.update(before=counter(i), after=counter(i+1))
        runtime = cycle['resume_runtime']
        runtime.update(pid=123+i, start_ticks=456+i, cgroup_device=10, cgroup_inode=500+i,
                       host_boot_id='11111111-1111-4111-8111-111111111111')
        if i:
            runtime.update(operation_id=f'{i:032x}', command_sha256=f'{i:064x}')
            cycle['source_exit'] = dict(runtime=copy.deepcopy(managed['cycles'][-1]['resume_runtime']))
        else:
            initial = dict(runtime, operation_id='e'*32, command_sha256='f'*64, pid=122,
                           start_ticks=455, cgroup_inode=499)
            cycle['source_exit'] = dict(runtime=initial)
        cycle['source_exit']['receipt_sha256'] = f'{4000+i:064x}'
        cycle['machine']['operation_id'] = 'e'*32
        cycle['checkpoint_id'] = f'{1000-i:032x}'
        cycle['machine'].update(generation=i+2, assignment_id=f'{500+i:032x}', observed_state='running',
                                current_operation_id=runtime['operation_id'])
        cycle['current_backing'] = {
            'checkpoint-memory.bin': dict(device=3, inode=200+i, bytes=4096, mode=0o444),
            'checkpoint-state.bin': dict(device=3, inode=400+i, bytes=512, mode=0o444),
        }
        cycle['backing_rehashed'] = True
        cycle.setdefault('timing_seconds', {})['backing_rehash'] = 1.0
        managed['cycles'].append(cycle)
        network['cycles'].append(dict(cycle=i+1, machine_generation=i+2, network_restore=restore(runtime, i),
                                      before=client(6+i*2), after=client(7+i*2)))
    pins = managed['cleanup_receipt']['command']['checkpoints'] = []
    for i, row in enumerate(managed['cycles']):
        pins.append(dict(checkpoint_id=row['checkpoint_id'], manifest_sha256=f'{2000+i:064x}'))
        if i:
            prior = managed['cycles'][i-1]
            target = dict(checkpoint_id=prior['checkpoint_id'])
            machine, runtime = prior['machine'], prior['resume_runtime']
            identity = dict(operation_id=runtime['operation_id'], command_sha256='',
                            machine_generation=machine['generation'], assignment_id=machine['assignment_id'],
                            assignment_epoch=1, node_generation_sha256=machine['node_generation_sha256'])
            command = dict(version=1, machine_id=machine['id'],
                           target=dict(manifest=target, source_exit=prior['source_exit']),
                           resume=dict(runtime=prior['resume_runtime'], command=dict(
                               identity=identity, manifest=target, manifest_sha256=pins[i-1]['manifest_sha256'])),
                           successor=dict(manifest=dict(checkpoint_id=row['checkpoint_id']),
                                          source_exit=row['source_exit']))
            owner = dict(version=1, phase='retired', revision=5, **pins[i-1],
                         source_exit=prior['source_exit'], runtime=runtime, resume_exit=row['source_exit'],
                         resume=dict(identity, command_sha256=runtime['command_sha256']))
            collection = dict(version=1, manifest=target, ownership=owner)
            row['previous_collection'] = dict(version=1, command=command, collection=collection,
                                              artifacts_removed=True, backing_removed=True)
    # Normal checkpoint deletion follows the last successful resume.
    runtime = managed['cycles'][-1]['resume_runtime']
    cleanup = managed['cleanup_receipt']
    cleanup['command'].update(start_operation_id=runtime['operation_id'], start_command_sha256=runtime['command_sha256'],
                              profile_sha256='7' * 64)
    cleanup['deleted'].update(version=1, original_operation_id=runtime['operation_id'],
                              command_sha256=runtime['command_sha256'], profile_sha256='7' * 64)
    # Cleanup sorts pins by ID, independently of cycle order.
    pins.sort(key=lambda pin: pin['checkpoint_id'])
    joint_disk_fixture(report['linux_product_candidate'], count)
    samples[0]['sequence'] = 0
    samples[-1]['sequence'] = 7+count*2
    return dict(report_raw=replay.wire(report), gate_raw=raw, samples_raw=b''.join(map(replay.wire, samples)),
                summary=dict(id=report_id, passed=True, cleanup_verified=True, checkpoint_network_cycles=count),
                run_id=RUN, clocks=dict(before=dict(witness=(0,0),lab=(0,0)),after=dict(witness=(0,0),lab=(0,0))))


class Process:
    def __init__(self,pid,code=None):self.pid,self.code=pid,code
    def poll(self):return self.code
    def wait(self,timeout):
        if self.code is None:self.code=0
        return self.code


class Reader:
    def __init__(self,values):self.values=values
    def clock(self):return 0
    def command(self,script,args):return ['read-only-sampler']
    def report_file(self,identifier,name,bound):
        if name=='checkpoint-gate-released.json':
            if self.values.get('missing_marker'):raise FileNotFoundError('missing marker')
            return self.values['gate_raw']
        return self.values['report_raw']


class ControllerTests(unittest.TestCase):
    def test_oversized_run_output_refused_before_json_parsing(self):
        with self.assertRaises(ValueError):final_summary(b'x'*(MAX_REPORT+1))

    def test_exact_cp_identity_and_marker_required(self):
        self.assertTrue(validate_acceptance(**fixture())['completed'])
        for fault in ('operation','command','run','missing','archive','run-failed'):
            values=fixture();gate=json.loads(values['gate_raw']);report=json.loads(values['report_raw'])
            if fault=='operation':gate['operation_id']='f'*32
            elif fault=='command':gate['command_sha256']='f'*64
            elif fault=='run':gate['run_id']='f'*32
            elif fault=='missing':values['gate_raw']=b''
            elif fault=='archive':report['checkpoint_gate_released_artifact']['sha256']='f'*64
            else:report['passed']=False
            if fault in ('operation','command','run'):
                values['gate_raw']=json.dumps(gate).encode()
                report['checkpoint_gate_released_artifact'].update(bytes=len(values['gate_raw']),sha256=hashlib.sha256(values['gate_raw']).hexdigest())
            values['report_raw']=json.dumps(report).encode()
            with self.subTest(fault=fault),self.assertRaises(ValueError):validate_acceptance(**values)

    def run_controller(self,directory,fault=None,expected_cycles=2):
        values=fixture();events=[];processes=[]
        if fault=='missing-marker':values['missing_marker']=True
        def factory(argv,**kwargs):
            if not processes:
                events.append('sampler')
                kwargs['stdout'].write(values['samples_raw']);kwargs['stdout'].flush()
                process=Process(100,None if fault!='sampler-failed' else 1)
            else:
                events.append('run')
                kwargs['stdout'].write(json.dumps(values['summary']).encode()+b'\n');kwargs['stdout'].flush()
                process=Process(101,1 if fault=='run-failed' else 0)
                if fault=='terminated':
                    process.wait=lambda timeout: (_ for _ in ()).throw(RuntimeError('Controller terminated'))
                if fault=='periodic-clock':
                    calls=[]
                    def wait(timeout):
                        calls.append(timeout)
                        if len(calls)==1:raise subprocess.TimeoutExpired(argv,timeout)
                        return 0
                    process.wait=wait
            processes.append(process);return process
        def probe(call):events.append('clock');return (0,0)
        from checkpoint_network_witness_observer import utc
        gate=json.loads(values['gate_raw']); captures=[]
        def capture(witness,lab,measure):
            if fault=='periodic-clock' and len(captures)==1:
                captures.append(None)
                raise ValueError('Invalid periodic clock')
            start=utc(gate['held_start_utc'])-5 if not captures else utc(gate['released_utc'])+5
            row=dict(version=1,started=start,completed=start+.1,mono_started=start-100,mono_completed=start-99.9,
                     witness=measure(witness.clock),lab=measure(lab.clock))
            captures.append(row)
            if fault=='clock-drift' and len(captures)==2:row['lab']=(.08,.1)
            return row
        with patch('checkpoint_network_witness_controller.capture_clock_window',side_effect=capture),patch('checkpoint_network_witness_controller.measure_clock',side_effect=probe),patch('checkpoint_network_witness_controller.os.killpg',side_effect=OSError('cleanup failed') if fault=='cleanup' else None):
            proof=orchestrate(witness=Reader(values),lab=Reader(values),run_id=values['run_id'],directory=directory,command=['operator-command'],timeout=30,process_factory=factory,expected_cycles=expected_cycles)
        self.assertEqual(events[:4],['clock','clock','sampler','run'])
        self.assertEqual(events[4:],['clock','clock'])
        return proof

    def test_sampler_starts_before_run_and_proof_is_saved(self):
        with tempfile.TemporaryDirectory() as d:
            out=Path(d)/'result';proof=self.run_controller(out)
            self.assertTrue(proof['completed'])
            self.assertEqual(json.loads((out/'acceptance.json').read_text())['operation_id'],'b'*32)
            self.assertEqual((out/'acceptance.json').stat().st_mode&0o777,0o600)
            self.assertTrue((out/'validated-witness-samples.jsonl').is_file())
            self.assertTrue((out/'clock-windows.jsonl').is_file())
            self.assertEqual(proof['clock_windows_sha256'],hashlib.sha256((out/'clock-windows.jsonl').read_bytes()).hexdigest())

    def test_missing_marker_nonzero_command_sampler_failure_fail_closed(self):
        for fault in ('missing-marker','run-failed','sampler-failed','terminated','cleanup'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d:
                out=Path(d)/'result'
                with self.assertRaises((ValueError,FileNotFoundError,RuntimeError,OSError)):self.run_controller(out,fault)
                self.assertFalse((out/'acceptance.json').exists())
                self.assertIs(json.loads((out/'failure.json').read_text())['completed'],False)

    def test_clock_failures_preserve_terminal_workload_evidence(self):
        for fault in ('periodic-clock','clock-drift'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d:
                out=Path(d)/'result'
                with self.assertRaises(ValueError):self.run_controller(out,fault)
                self.assertFalse((out/'acceptance.json').exists())
                self.assertIs(json.loads((out/'failure.json').read_text())['command_running'],False)
                self.assertEqual((out/'lab-result.json').read_bytes(),fixture()['report_raw'])
                self.assertEqual((out/'gate-released.json').read_bytes(),fixture()['gate_raw'])
                self.assertTrue((out/'collected-witness-samples.jsonl').exists())

    def test_sigterm_handler_records_failure_and_restores_handler(self):
        from checkpoint_network_witness_controller import main
        previous=signal.getsignal(signal.SIGTERM)
        with tempfile.TemporaryDirectory() as d:
            out=Path(d)/'result'
            args=['controller','--lab-ssh-alias','lab','--run-id','a'*32,'--output-directory',str(out),'--','launcher']
            def interrupted(**kwargs):os.kill(os.getpid(),signal.SIGTERM)
            with patch('sys.argv',args),patch('checkpoint_network_witness_controller.SSHReader.warm',lambda reader:contextlib.nullcontext(reader)),patch('checkpoint_network_witness_controller.orchestrate',side_effect=interrupted):
                with self.assertRaises(RuntimeError):main()
            self.assertFalse((out/'acceptance.json').exists())
            self.assertFalse(json.loads((out/'failure.json').read_text())['completed'])
            self.assertEqual(signal.getsignal(signal.SIGTERM),previous)

    def test_actual_marker_archived_exactly_and_symlinks_refused(self):
        with tempfile.TemporaryDirectory() as d:
            work=Path(d)/'work';report=Path(d)/'report';(work/'checkpoint-gate-observer').mkdir(parents=True);report.mkdir()
            source=work/'checkpoint-gate-observer'/'released.json';raw=fixture()['gate_raw'];source.write_bytes(raw);source.chmod(0o600)
            record=archive_released_marker(work,report)
            self.assertEqual((report/record['file']).read_bytes(),raw)
            self.assertEqual(record['sha256'],hashlib.sha256(raw).hexdigest())
            source.unlink();source.symlink_to(report/record['file'])
            with self.assertRaises(OSError):archive_released_marker(work,report)


if __name__=='__main__':unittest.main()

class EndpointCapPreflightTests(unittest.TestCase):
    def test_old_endpoint_cap_refused_before_launch(self):
        from checkpoint_network_witness_controller import first_sample
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'sample.jsonl';path.write_text(json.dumps(dict(version=1,run_id='a'*32,max_sequence=100000))+'\n')
            sampler=type('Sampler',(),{'poll':lambda self:None})()
            with self.assertRaisesRegex(ValueError,'endpoint sequence cap'):first_sample(path,sampler,'a'*32)
