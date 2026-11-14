import pathlib
import subprocess
import tempfile
import unittest

class PreviewCandidateTests(unittest.TestCase):
    def test_candidate_service_is_explicit_and_legacy_unchanged(self):
        source=pathlib.Path(__file__).with_name('build-linux-rootfs.sh').read_text()
        stanza=source.split('# Explicit candidate-only policy, never an implicit product port allowlist.\n',1)[1].split('# Guest agent owns interface/DNS configuration;',1)[0]
        for mode in ('','--preview'):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                root=pathlib.Path(directory)
                units=root/'etc/systemd/system'
                (units/'multi-user.target.wants').mkdir(parents=True)
                subprocess.run(['bash','-eu','-c',stanza],env={'root':str(root),'preview_mode':mode,'PATH':'/usr/bin:/bin'},check=True)
                service=units/'guest-preview.service'
                if not mode:
                    self.assertFalse(service.exists())
                    self.assertEqual(list((units/'multi-user.target.wants').iterdir()),[])
                else:
                    self.assertIn('ExecStart=/usr/local/bin/guest-agent --preview --preview-ports=8080\n',service.read_text())
                    self.assertEqual(service.stat().st_mode&0o777,0o644)
                    self.assertEqual((units/'multi-user.target.wants/guest-preview.service').resolve(),service.resolve())

if __name__=='__main__':unittest.main()
