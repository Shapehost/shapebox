import copy
import contextlib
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
import test_checkpoint_network_witness_observer as witness_tests


def fixture():
    gate, rows = witness_tests.WitnessGateTests().fixture()
    gate.update(version=1, command_sha256='c'*64)
    raw = json.dumps(gate).encode()
    report_id='service-split-'+'d'*12
    operation=dict(operation_id='b'*32,command_sha256='c'*64)
    request=dict(resume_operation_id='b'*32,resume_command_sha256='c'*64)
    report=dict(id=report_id,passed=True,cleanup_verified=True,
                checkpoint_gate_released_artifact=dict(file='checkpoint-gate-released.json',bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest()),
                linux_product_candidate=dict(managed_checkpoint=dict(completed=True,cycles=[dict(resume_runtime=operation),{}]),
                  checkpoint_network=dict(completed=True,run_id='a'*32,cycles=[dict(network_restore=dict(request=request)),{}])))
    from test_network_endpoint_rotation import completed_fixture
    terminal_fixture = completed_fixture()['linux_product_candidate']
    managed = report['linux_product_candidate']['managed_checkpoint']
    network = report['linux_product_candidate']['checkpoint_network']
    managed.update({k:v for k,v in terminal_fixture['managed_checkpoint'].items() if k != 'cycles'})
    managed['cycles'][-1] = terminal_fixture['managed_checkpoint']['cycles'][-1]
    network['same_ram_network_process'] = True
    network['cycles'][-1] = terminal_fixture['checkpoint_network']['cycles'][-1]
    return dict(report_raw=json.dumps(report).encode(),gate_raw=raw,samples_raw=b''.join(json.dumps(row).encode()+b'\n' for row in rows),
                summary=dict(id=report_id,passed=True,cleanup_verified=True,checkpoint_network_cycles=2),run_id='a'*32,
                clocks=dict(before=dict(witness=(0,0),lab=(0,0)),after=dict(witness=(0,0),lab=(0,0))))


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

    def run_controller(self,directory,fault=None):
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
            proof=orchestrate(witness=Reader(values),lab=Reader(values),run_id=values['run_id'],directory=directory,command=['operator-command'],timeout=30,process_factory=factory)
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
