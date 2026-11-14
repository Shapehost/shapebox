import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import runtime_install_fixture as fixture

class PreviewModeTests(unittest.TestCase):
    def test_conflicts_rejected_before_host_access(self):
        script=Path(__file__).with_name('service_split_smoke.py')
        basic=['--runtime-install-policy','--linux-product-candidate','/unused']
        for flags in [[],['--runtime-install-policy'],*[basic+[flag] for flag in ('--file-stream','--browser-file-stream','--resource-envelope','--file-stream-faults','--file-stream-retention')]]:
            with self.subTest(flags=flags):
                r=subprocess.run([sys.executable,str(script),'--preview-helper',*flags],capture_output=True,text=True,timeout=5)
                self.assertEqual(r.returncode,2)
                self.assertIn('--preview-helper requires isolated fresh runtime mode',r.stderr)

    def test_installed_profile_exact_optional_ports(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            for name in ('node.json','helper.json','runtime-trust.json'):
                (root/name).write_text('{}')
            with patch.object(fixture,'CONFIG',root),patch.object(fixture,'validate_installed_runtime'):
                for actual,expected,passes in [(None,None,True),([8080],[8080],True),([8080],None,False),(None,[8080],False),([8081],[8080],False)]:
                    (root/'smoke-profile.json').write_text(json.dumps({} if actual is None else {'preview_ports':actual}))
                    with self.subTest(actual=actual,expected=expected):
                        if passes:fixture.verify_installed_runtime('node',expected_preview_ports=expected)
                        else:
                            with self.assertRaisesRegex(RuntimeError,'preview ports'):
                                fixture.verify_installed_runtime('node',expected_preview_ports=expected)

if __name__=='__main__':unittest.main()
