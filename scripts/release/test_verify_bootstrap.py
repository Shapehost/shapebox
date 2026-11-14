import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location('bootstrap',Path(__file__).with_name('verify-bootstrap.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class BootstrapTests(unittest.TestCase):
    def inputs(self):
        payload=b'nonexecuted verifier bytes'
        manifest={'key_id':hashlib.sha256(bytes.fromhex('302a300506032b6570032100')+b'k'*32).hexdigest(),'format':1,'product':'agents-cloud','version':'v1.2.3','os':'linux','arch':'amd64','files':[{'path':'bin/vmctl','size':len(payload),'sha256':hashlib.sha256(payload).hexdigest(),'mode':493}]}
        return payload,manifest
    def test_signature_precedes_parsing_and_exact_domain(self):
        args=SimpleNamespace(trusted_key='key',manifest='manifest',signature='signature',companion='companion',version='v1.2.3',openssl='/trusted/openssl')
        payload,manifest=self.inputs();raw=json.dumps(manifest).encode()+b'\n'
        inputs={'key':b'key','manifest':raw,'signature':b'x'*64,'companion':payload}
        def openssl(argv,**kwargs):
            if argv[1]=='pkey':return SimpleNamespace(returncode=0,stdout=bytes.fromhex('302a300506032b6570032100')+b'k'*32)
            self.assertEqual(Path(argv[argv.index('-in')+1]).read_bytes(),m.DOMAIN+raw)
            self.assertIn('-rawin',argv)
            return SimpleNamespace(returncode=0)
        with patch.object(m,'read_input',side_effect=lambda p,n:inputs[p]),patch.object(m.subprocess,'run',side_effect=openssl):
            self.assertFalse(m.verify(args)['executed'])
            inputs['companion']=b'changed'
            with self.assertRaisesRegex(ValueError,'mismatch'):m.verify(args)
        inputs['manifest']=b'not JSON'
        with patch.object(m,'read_input',side_effect=lambda p,n:inputs[p]),patch.object(m.subprocess,'run',side_effect=lambda argv,**kw: SimpleNamespace(returncode=0,stdout=bytes.fromhex('302a300506032b6570032100')+b'k'*32) if argv[1]=='pkey' else SimpleNamespace(returncode=1)),patch.object(m.json,'loads') as parse:
            with self.assertRaisesRegex(ValueError,'signature refused'):m.verify(args)
            parse.assert_not_called()
    def test_duplicate_authenticated_fields_rejected(self):
        with self.assertRaises(ValueError):m.unique([('version',1),('version',2)])
    def test_unprotected_ancestry_and_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'input';p.write_bytes(b'x');p.chmod(0o600)
            with self.assertRaises(ValueError):m.read_input(str(p),10)
            with self.assertRaises(ValueError):m.read_input('relative',10)

if __name__=='__main__':unittest.main()
