import importlib.util, pathlib, struct, unittest
spec=importlib.util.spec_from_file_location('builder',pathlib.Path(__file__).with_name('build-guest-initramfs.py'))
builder=importlib.util.module_from_spec(spec);spec.loader.exec_module(builder)
class BuildTests(unittest.TestCase):
 def test_deterministic_and_entries(self):
  b=bytearray(64);b[:6]=b'\x7fELF\x02\x01';struct.pack_into('<H',b,18,62);struct.pack_into('<H',b,54,56)
  one=builder.archive(bytes(b));self.assertEqual(one,builder.archive(bytes(b)));self.assertEqual(len(one)%512,0);self.assertIn(b'init\0',one);self.assertIn(b'TRAILER!!!\0',one)
 def test_reject_dynamic_and_wrong_arch(self):
  with self.assertRaises(ValueError):builder.archive(b'bad')
  b=bytearray(120);b[:6]=b'\x7fELF\x02\x01';struct.pack_into('<H',b,18,62);struct.pack_into('<Q',b,32,64);struct.pack_into('<HH',b,54,56,1);struct.pack_into('<I',b,64,3)
  with self.assertRaises(ValueError):builder.archive(bytes(b))
if __name__=='__main__':unittest.main()
