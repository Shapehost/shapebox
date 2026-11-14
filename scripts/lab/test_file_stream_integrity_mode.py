import ast
import subprocess
import sys
import unittest
from pathlib import Path

class IntegrityModeTests(unittest.TestCase):
    def test_fixture_mode_flags_are_not_rebound_by_transfer_results(self):
        tree=ast.parse(Path(__file__).with_name('file_stream_fixture.py').read_text())
        run=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='run')
        modes={'faults','retention','replay','integrity'}
        rebound={n.id for n in ast.walk(run) if isinstance(n,ast.Name) and isinstance(n.ctx,ast.Store) and n.id in modes}
        self.assertEqual(rebound,set(), 'A transfer result must not overwrite an opt-in mode')

    def test_integrity_mode_rejects_nonisolated_combinations_before_host_access(self):
        script=Path(__file__).with_name('service_split_smoke.py')
        for flags in [['--runtime-install-policy','--linux-product-candidate','/tmp/candidate','--file-stream-replay'],['--runtime-install-policy','--linux-product-candidate','/tmp/candidate','--file-stream-retention'],['--runtime-install-policy','--linux-product-candidate','/tmp/candidate','--file-stream-faults'],[], ['--runtime-install-policy'], ['--runtime-install-policy','--linux-product-candidate','/tmp/candidate','--browser-file-stream'], ['--runtime-install-policy','--linux-product-candidate','/tmp/candidate','--file-stream']]:
            with self.subTest(flags=flags):
                result=subprocess.run([sys.executable,str(script),'--file-stream-integrity',*flags],capture_output=True,text=True,timeout=5)
                self.assertEqual(result.returncode,2)
                self.assertIn('requires isolated fresh runtime mode',result.stderr)

if __name__=='__main__':unittest.main()
