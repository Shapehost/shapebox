import subprocess
import sys
import unittest
from pathlib import Path

class IntegrityModeTests(unittest.TestCase):
    def test_integrity_mode_rejects_nonisolated_combinations_before_host_access(self):
        script=Path(__file__).with_name('service_split_smoke.py')
        for flags in [['--runtime-install-policy','--linux-product-candidate','/tmp/candidate','--file-stream-replay'],['--runtime-install-policy','--linux-product-candidate','/tmp/candidate','--file-stream-retention'],['--runtime-install-policy','--linux-product-candidate','/tmp/candidate','--file-stream-faults'],[], ['--runtime-install-policy'], ['--runtime-install-policy','--linux-product-candidate','/tmp/candidate','--browser-file-stream'], ['--runtime-install-policy','--linux-product-candidate','/tmp/candidate','--file-stream']]:
            with self.subTest(flags=flags):
                result=subprocess.run([sys.executable,str(script),'--file-stream-integrity',*flags],capture_output=True,text=True,timeout=5)
                self.assertEqual(result.returncode,2)
                self.assertIn('requires isolated fresh runtime mode',result.stderr)

if __name__=='__main__':unittest.main()
