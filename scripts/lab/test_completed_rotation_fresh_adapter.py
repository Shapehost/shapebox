import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from contextlib import ExitStack

import completed_rotation_fresh_adapter as adapter
import prepare_network_endpoint_rotation as prepare
import test_activate_fresh_failed_witness as fresh_tests
import test_network_endpoint_rotation as rotation_tests
from network_endpoint_transition import json_bytes,digest


class AdapterTests(unittest.TestCase):
    def fixture(self,root):
        helper=fresh_tests.FreshTests();host,r,u=helper.fixture(root/'endpoint')
        with helper.environment(r,u),patch('activate_fresh_failed_witness.secrets.token_hex',side_effect=['1'*32,'2'*64]):
            p=host.prepare('1'*32);active=host.activate('1'*32,p['new_run_id'],p['new_unit_sha256'])
        archive=host.transition();prior=archive/'fresh'
        source=root/'source.json';source.write_bytes(json_bytes(dict(source_commit=adapter.SOURCE_COMMIT,implementation_sha256=adapter.SOURCE_PINS)))
        proof=root/'proof.json';proof.write_bytes(json_bytes(dict(receipt=active,observed_state=dict(run_id='1'*32,sequence=0),runtime=dict(active=True,pid=51,start_ticks='17',binary_path=adapter_path(),binary_sha256=adapter.ENDPOINT_BINARY),archive_preserved=True)))
        baseline=root/'baseline.json';baseline.write_bytes(json_bytes(dict(machine_id='1'*32)))
        controller=root/'controller';controller.mkdir(mode=0o700)
        report=rotation_tests.completed_fixture();report['linux_product_candidate']['checkpoint_network']['run_id']='1'*32
        for cycle in report['linux_product_candidate']['checkpoint_network']['cycles']:cycle['after']['receipt']['run_id']='1'*32
        raw,accepted=rotation_tests.evidence(report)
        (controller/'lab-result.json').write_bytes(raw);(controller/'acceptance.json').write_bytes(json_bytes(accepted))
        return dict(prior=prior,controller=controller,baseline=baseline,archive=archive,source=source,proof=proof,report_sha=r,unit_sha=u)

    def environment(self,f):
        stack=ExitStack();stack.enter_context(patch.object(adapter,'protected_package_path'));stack.enter_context(patch.object(prepare,'protected_package_path'))
        stack.enter_context(patch.object(adapter,'REPORT_SHA',f['report_sha']));stack.enter_context(patch.object(adapter,'ENDPOINT_UNIT',f['unit_sha']))
        return stack

    def execute(self,f,output):
        return prepare.prepare(f['prior'],f['controller'],f['baseline'],output,failed_archive=f['archive'],deployment_source_manifest=f['source'],deployment_verification=f['proof'])

    def test_complete_active_deployment_and_two_cycle_evidence_adapt(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();f=self.fixture(root)
            with self.environment(f),patch.object(prepare.secrets,'token_hex',side_effect=['3'*32,'4'*64]) as random:
                result=self.execute(f,root/'new')
            self.assertEqual(random.call_count,2);self.assertEqual(result['old_run_id'],'1'*32)
            p=json.loads((root/'new/plan.json').read_bytes())
            self.assertEqual(p['binary_path'],adapter_path());self.assertEqual(p['old_credential_path'],'/etc/agents-cloud-network-witness/runs/'+'1'*32+'/credential')
            self.assertTrue((f['archive']/'old-state/state.json').exists())

    def test_invalid_phase_acceptance_and_bindings_never_generate(self):
        faults=('phase','archive_phase','source','source_hash','verification','runtime_binary','machine','archive_hash','old_unit','incomplete_cycles','failed_report','wrong_run','missing_adapter_input')
        for fault in faults:
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d:
                root=Path(d).resolve();f=self.fixture(root)
                def change(path,edit):
                    value=json.loads(path.read_bytes());edit(value);path.chmod(0o600);path.write_bytes(json_bytes(value))
                if fault=='phase':change(f['prior']/'phase.json',lambda v:v.update(phase='configured'))
                if fault=='archive_phase':change(f['archive']/'phase.json',lambda v:v.update(phase='stopped'))
                if fault=='source':change(f['source'],lambda v:v.update(source_commit='0'*40))
                if fault=='source_hash':change(f['source'],lambda v:v['implementation_sha256'].update({'activate_fresh_failed_witness.py':'0'*64}))
                if fault=='verification':change(f['proof'],lambda v:v.update(archive_preserved=False))
                if fault=='runtime_binary':change(f['proof'],lambda v:v['runtime'].update(binary_sha256='0'*64))
                if fault=='machine':change(f['baseline'],lambda v:v.update(machine_id='2'*32))
                if fault=='archive_hash':change(f['prior']/'plan.json',lambda v:v.update(archive_receipt_sha256='0'*64))
                if fault=='old_unit':(f['archive']/'old.service').write_bytes(b'foreign')
                if fault in ('incomplete_cycles','failed_report','wrong_run'):
                    path=f['controller']/'lab-result.json';v=json.loads(path.read_bytes())
                    if fault=='incomplete_cycles':v['linux_product_candidate']['managed_checkpoint']['cycles'].pop()
                    if fault=='failed_report':v['passed']=False
                    if fault=='wrong_run':v['linux_product_candidate']['checkpoint_network']['run_id']='9'*32
                    raw=json_bytes(v);path.write_bytes(raw)
                    change(f['controller']/'acceptance.json',lambda a:a.update(report_sha256=digest(raw)))
                if fault=='missing_adapter_input':f['source']=None
                with self.environment(f),patch.object(prepare.secrets,'token_hex') as random,self.assertRaises((ValueError,RuntimeError)):
                    self.execute(f,root/'new')
                random.assert_not_called();self.assertFalse((root/'new').exists())


def adapter_path():return '/usr/local/lib/ac-net-fixture/releases/'+adapter.ENDPOINT_BINARY+'/lab-network-endpoint'

if __name__=='__main__':unittest.main()
