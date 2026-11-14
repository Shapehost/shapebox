import unittest
from file_stream_integrity_fixture import verify_unverified,verify_release
class IntegrityTests(unittest.TestCase):
 def test_only_exact_unverified_state_accepted(self):
  c={'transfer_id':'owned'};d={'size':128}
  v={'id':'owned','phase':'allocated','command':c,'descriptor':d}
  verify_unverified(v,'owned',c,d)
  for key,value in [('phase','prepared'),('id','foreign'),('receipt',{'state':'committed'}),('command',{})]:
   changed=dict(v,**{key:value})
   with self.subTest(key=key),self.assertRaises(RuntimeError):verify_unverified(changed,'owned',c,d)
 def test_release_cannot_invent_verified_stage(self):
  c={'transfer_id':'owned'};v={'id':'owned','phase':'released','command':c,'receipt':{'state':'released','transfer_id':'owned','descriptor_sha256':''}}
  verify_release(v,'owned',c)
  v['receipt']['descriptor_sha256']='invented'
  with self.assertRaises(RuntimeError):verify_release(v,'owned',c)
if __name__=='__main__':unittest.main()
