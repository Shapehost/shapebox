import hashlib,json,unittest
from file_stream_replay_fixture import verify_read,SIZE
class ReplayTests(unittest.TestCase):
 def sample(self):
  d={'version':2,'transfer_id':'owned','command_sha256':'a'*64,'size':SIZE,'content_sha256':'b'*64}
  proof={'state':'streamed','transfer_id':'owned','command_sha256':'a'*64,'descriptor_sha256':hashlib.sha256(json.dumps(d,separators=(',',':')).encode()).hexdigest()}
  return d,{'stage':'streamed','transfer_id':'owned','bytes':SIZE,'sha256':'b'*64,'status':{'state':'streamed','descriptor':d,'receipt':proof}}
 def test_exact_verified_replay(self):
  d,v=self.sample();verify_read(v,'owned',d,'b'*64)
 def test_changed_payload_or_receipt_rejected(self):
  for field in ('bytes','sha256','transfer_id'):
   d,v=self.sample();v[field]=0
   with self.subTest(field=field),self.assertRaises(RuntimeError):verify_read(v,'owned',d,'b'*64)
  d,v=self.sample();v['status']['receipt']['descriptor_sha256']='bad'
  with self.assertRaises(RuntimeError):verify_read(v,'owned',d,'b'*64)

from unittest.mock import patch
from types import SimpleNamespace
from file_stream_fault_fixture import database_reader
class AttachmentMetadataTests(unittest.TestCase):
 def test_reader_adds_bounded_attachment_observation_without_changing_body(self):
  value={'body':{'phase':'prepared'},'session':'session','project':'project','machine':'machine','attachment_active':False}
  with patch('file_stream_fault_fixture.private_read',return_value=b'postgres://fixture:unused@127.0.0.1/agents_cloud_test?search_path=node_smoke_aaaaaaaaaaaa'),patch('file_stream_fault_fixture.subprocess.run',return_value=SimpleNamespace(returncode=0,stdout=json.dumps(value).encode())) as run:
   got=database_reader('/owned')('a'*32)
   self.assertEqual(got,value)
   self.assertIn('COALESCE(attachment_expires_at>clock_timestamp(),false)',run.call_args.args[0][-1])

if __name__=='__main__':unittest.main()
