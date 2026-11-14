import ast
import subprocess
import sys
import unittest
from pathlib import Path

class GatewayModeTests(unittest.TestCase):
    def test_invalid_modes_rejected_before_host_access(self):
        script=Path(__file__).with_name('service_split_smoke.py')
        base=['--runtime-install-policy','--linux-product-candidate','/unused']
        for flags in [[],['--runtime-install-policy'],*[base+[flag] for flag in ('--preview-helper','--file-stream','--browser-file-stream','--resource-envelope','--file-stream-faults','--desktop-candidate=/unused')]]:
            with self.subTest(flags=flags):
                result=subprocess.run([sys.executable,str(script),'--preview-gateway',*flags],capture_output=True,text=True,timeout=5)
                self.assertEqual(result.returncode,2)
                self.assertIn('--preview-gateway requires isolated fresh runtime mode',result.stderr)

    def test_explicit_mode_configuration_and_callback(self):
        source=Path(__file__).with_name('service_split_smoke.py').read_text()
        tree=ast.parse(source)
        # Required config writes stay inside the explicit opt-in branch.
        guarded=[]
        for node in ast.walk(tree):
            if isinstance(node,ast.If) and ast.unparse(node.test)=='options.preview_gateway':
                guarded.append(ast.unparse(node))
        joined='\n'.join(guarded)
        self.assertIn("node_cfg['preview_relay'] = True",joined)
        self.assertIn("cfg['preview']",joined)
        self.assertIn('hosts_guard.install()',joined)
        self.assertIn("DNS:console.control.test,DNS:*.preview.test",source)
        self.assertIn("if options.preview_helper or options.preview_gateway:",source)
        product=Path(__file__).with_name('linux_product_fixture.py').read_text()
        ast.parse(product)
        self.assertIn('2400 if preview_gateway else',product)
        self.assertIn('expected_preview_ports=[8080] if preview_helper or preview_gateway else None',product)
        self.assertIn('verify_gateway_cold(second)',product)
        self.assertIn("preview_callback_method(verify_gateway_cold,'cleanup')",product)

if __name__=='__main__':unittest.main()
