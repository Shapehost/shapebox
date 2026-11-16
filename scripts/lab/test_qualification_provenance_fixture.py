import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import qualification_provenance_fixture as fixture

class ProvenanceFixtureTests(unittest.TestCase):
    def values(self):
        configuration=dict(resource_envelope=True,resource_policy={'version':1},runtime=dict(capacity={'vcpus':2},qualification_reserve={'vcpus':1}))
        envelope=dict(policy=configuration['resource_policy'],fleet=configuration['runtime']['capacity'],qualification_reserve=configuration['runtime']['qualification_reserve'])
        lane={'resource_envelope':envelope};receipt=dict(host_generation=lane,operation_id='a'*32)
        qualification=dict(generation='b'*64,challenge={'id':'a'*32},accepted={'challenge_id':'a'*32},receipt=receipt)
        value=dict(version=1,scope='fresh_qualification_provenance_observation',node_id='c'*32,provenance_sha256='d'*64,root_to_lane_binding_sha256='e'*64,capture=dict(receipt=receipt,root={'resource_envelope':copy.deepcopy(envelope)},lane=lane),accepted=qualification['accepted'],authority=False)
        return configuration,qualification,value
    def test_exact_non_authority_binding_and_policy(self):
        c,q,v=self.values();self.assertEqual(fixture.validate_observation(v,'c'*32,q,c),v)
        for fault in ('authority','node','receipt','lane','policy','capacity','hash','extra'):
            c,q,v=self.values();v=copy.deepcopy(v)
            if fault=='authority':v['authority']=True
            if fault=='node':v['node_id']='f'*32
            if fault=='receipt':v['capture']['receipt']['operation_id']='f'*32
            if fault=='lane':v['capture']['lane']={}
            if fault=='policy':v['capture']['root']['resource_envelope']['policy']={}
            if fault=='capacity':v['capture']['root']['resource_envelope']['fleet']={}
            if fault=='hash':v['provenance_sha256']='bad'
            if fault=='extra':v['grant']='not-authority'
            with self.subTest(fault=fault),self.assertRaises(RuntimeError):fixture.validate_observation(v,'c'*32,q,c)
    def test_observer_pin_missing_or_foreign_bundle_refused(self):
        for config in ({},{'qualification_observer':{'path':'/foreign/bin','binary_sha256':'a'*64}}):
            with patch.object(fixture,'verify_root_executable') as verify,self.assertRaises(RuntimeError):fixture.verify_binary(config,Path('/bundle/bin'))
            verify.assert_not_called()
    def test_failed_observer_never_credits_capture_or_exposes_error(self):
        c,q,v=self.values()
        with tempfile.TemporaryDirectory() as d,patch.object(fixture,'verify_binary',return_value={'path':'/fixture/observer'}),patch.object(fixture,'process',return_value=(1,b'',b'private-error')):
            with self.assertRaisesRegex(RuntimeError,'capture observation failed'):
                fixture.observe(work=Path(d),workspace='/workspace',node_id='c'*32,qualification=q,configuration=c,network_config={},binary_directory=Path('/bin'))
            self.assertEqual((Path(d)/'qualification-provenance-expected.json').stat().st_mode&0o777,0o600)
    def test_success_preserves_raw_capture_and_rechecks_binary(self):
        c,q,v=self.values()
        with tempfile.TemporaryDirectory() as d,patch.object(fixture,'verify_binary',return_value={'path':'/fixture/observer'}) as verify,patch.object(fixture,'process',return_value=(0,json.dumps(v).encode(),b'')):
            result=fixture.observe(work=Path(d),workspace='/workspace',node_id='c'*32,qualification=q,configuration=c,network_config={},binary_directory=Path('/bin'))
            self.assertIs(result['authority'],False);self.assertEqual(result['capture'],v['capture']);self.assertEqual(verify.call_count,2)

if __name__=='__main__':unittest.main()
