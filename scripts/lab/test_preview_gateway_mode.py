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

    def test_existing_gateway_mode_reaches_host_guard_and_rejects_mixed_modes(self):
        from test_checkpoint_ack_fixture import ArgumentTests
        parser=ArgumentTests()
        valid=['--preview-gateway','--runtime-install-policy',
               '--linux-product-candidate=/unused/candidate']
        # The actual parser accepts the existing mode. The mocked wrong-host
        # check must stop it before any filesystem or infrastructure action.
        with self.assertRaisesRegex(RuntimeError,'Wrong host or user'):
            parser.invoke(valid)
        for extra in (
            ['--preview-idle'],
            ['--idle-wake','--managed-checkpoint','--snapshot-initrd=/unused/initrd'],
            ['--checkpoint-resume-ack','--managed-checkpoint','--snapshot-initrd=/unused/initrd'],
            ['--preview-helper'],['--terminal-relay'],['--file-stream'],
            ['--resource-envelope'],['--paired-snapshots','--snapshot-initrd=/unused/initrd'],
        ):
            with self.subTest(extra=extra),self.assertRaises(SystemExit):
                parser.invoke(valid+extra)

if __name__=='__main__':unittest.main()
