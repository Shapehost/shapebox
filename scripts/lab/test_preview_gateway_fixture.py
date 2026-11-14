import json
from pathlib import Path
import tempfile
import unittest
from preview_gateway_fixture import HostsGuard, validate_receipt, COLD

class PreviewGatewayFixtureTests(unittest.TestCase):
    def test_hosts_exact_restore_preserves_unrelated_content(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory); hosts=root/'hosts'; original=b'127.0.0.1 localhost\n192.0.2.4 unrelated.test\n'
            hosts.write_bytes(original);hosts.chmod(0o644)
            guard=HostsGuard(root,'service-split-'+'a'*12,hosts)
            guard.install()
            self.assertTrue(hosts.read_bytes().startswith(original))
            self.assertIn(b'127.0.0.1 console.control.test',hosts.read_bytes())
            self.assertEqual((root/'preview-hosts-original').read_bytes(),original)
            guard.close();guard.close()
            self.assertTrue(guard.restored)
            self.assertEqual(hosts.read_bytes(),original)
            self.assertEqual(hosts.stat().st_mode&0o777,0o644)

    def test_hosts_drift_retained_without_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);hosts=root/'hosts';hosts.write_text('127.0.0.1 localhost\n');hosts.chmod(0o644)
            guard=HostsGuard(root,'service-split-'+'b'*12,hosts);guard.install()
            foreign=hosts.read_bytes()+b'192.0.2.5 concurrent.test\n';hosts.write_bytes(foreign)
            with self.assertRaisesRegex(RuntimeError,'Hosts drift'):guard.close()
            self.assertFalse(guard.restored)
            self.assertEqual(hosts.read_bytes(),foreign)
            self.assertTrue((root/'preview-hosts-original').exists())

    def test_existing_domain_and_symlink_are_not_adopted(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);hosts=root/'hosts';original=b'127.0.0.1 console.control.test\n';hosts.write_bytes(original);hosts.chmod(0o644)
            with self.assertRaisesRegex(RuntimeError,'must not be adopted'):HostsGuard(root,'service-split-'+'c'*12,hosts).install()
            self.assertEqual(hosts.read_bytes(),original)
            link=root/'link';link.symlink_to(hosts)
            with self.assertRaises(OSError):HostsGuard(root,'service-split-'+'d'*12,link).install()

    def test_browser_receipt_requires_exact_scope_and_every_observation(self):
        binding={'machine_id':'a'*32,'generation':2,'phase':'cold_restart'}
        value=dict(binding,checks={name:True for name in COLD},route_id='b'*32,preview_host='c'*32+'.preview.test')
        validate_receipt(value,binding,COLD)
        for change in ({'generation':1},{'checks':{}},{'preview_host':'evil.test'},{'route_id':'not-an-id'}):
            with self.subTest(change=change),self.assertRaises(RuntimeError):validate_receipt(dict(value,**change),binding,COLD)

if __name__=='__main__':unittest.main()
