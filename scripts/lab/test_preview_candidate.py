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

    def test_fixture_copy_is_explicit_without_service_start(self):
        source=pathlib.Path(__file__).with_name('build-linux-rootfs.sh').read_text()
        # Do not split on the word fixture inside the conditional.
        stanza=source.split('# Optional lab executable only; deliberately has no unit or automatic startup.\n',1)[1].split('\nfi',1)[0]+'\nfi\n'
        for mode,present in (('',False),('',True),('--preview',False),('--preview',True)):
            with self.subTest(mode=mode,present=present),tempfile.TemporaryDirectory() as directory:
                work=pathlib.Path(directory);root=work/'root';(root/'usr/local/bin').mkdir(parents=True)
                if present:(work/'preview-http-fixture').write_bytes(b'nonsecret fixture input')
                subprocess.run(['bash','-eu','-c',stanza],cwd=work,env={'root':str(root),'preview_mode':mode,'PATH':'/usr/bin:/bin'},check=True)
                target=root/'usr/local/bin/preview-http-fixture'
                self.assertEqual(target.exists(),mode=='--preview' and present)
                if target.exists():
                    self.assertEqual(target.stat().st_mode&0o777,0o755)
                    self.assertEqual(target.read_bytes(),b'nonsecret fixture input')
                self.assertFalse((root/'etc/systemd/system/preview-http-fixture.service').exists())

    def test_fixture_argument_requires_preview_and_exact_shape(self):
        source=pathlib.Path(__file__).with_name('build-linux-rootfs.sh').read_text()
        condition=next(line.strip().split(' || fail ',1)[0] for line in source.splitlines() if '[[ $# == 1 ||' in line)
        for args,allowed in ((['agent'],True),(['agent','--preview'],True),(['agent','--preview','--preview-fixture','fixture'],True),(['agent','--preview-fixture','fixture'],False),(['agent','--preview','--anything','fixture'],False)):
            completed=subprocess.run(['bash','-u','-c',condition,'check',*args],capture_output=True)
            self.assertEqual(completed.returncode==0,allowed,args)

if __name__=='__main__':unittest.main()
