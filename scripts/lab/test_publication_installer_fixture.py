"""Installer-input tests use synthetic credentials; never open the lab secret."""
import json
import os
from pathlib import Path
import stat
import tempfile
import types
import unittest
from unittest.mock import patch

import linux_product_fixture as product
import runtime_install_fixture as runtime


class PublicationInstallerFixtureTests(unittest.TestCase):
    def prepare(self, work, metadata=None, raw=None):
        source=Path('/opt/agents-cloud-lab/secrets/local-object-store.env')
        fake_fd=100000
        raw=raw if raw is not None else b'AWS_ACCESS_KEY_ID=synthetic-access\nAWS_SECRET_ACCESS_KEY=synthetic-secret\nS3_BUCKET=fixture-bucket\n'
        metadata=metadata or types.SimpleNamespace(st_mode=stat.S_IFREG|0o600,st_uid=0,st_size=len(raw))
        original_open,original_read,original_close,original_fstat=os.open,os.read,os.close,os.fstat
        writes=[]
        def open_file(path,flags,*args,**kwargs):
            path=Path(path)
            if path==source:
                self.assertEqual(flags,os.O_RDONLY|os.O_NOFOLLOW)
                return fake_fd
            self.assertEqual(path.parent,work,'Unexpected write outside private installer inputs')
            self.assertIn(path.name,('publication-backend.json','publication-credentials.json'))
            self.assertEqual(flags,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW)
            self.assertEqual(args,(0o600,))
            writes.append(path)
            return original_open(path,flags,*args,**kwargs)
        with patch.object(product.os,'open',side_effect=open_file),patch.object(product.os,'read',side_effect=lambda fd,n:raw if fd==fake_fd else original_read(fd,n)),patch.object(product.os,'fstat',side_effect=lambda fd:metadata if fd==fake_fd else original_fstat(fd)),patch.object(product.os,'close',side_effect=lambda fd:None if fd==fake_fd else original_close(fd)),patch.object(product.os,'fchown') as chown:
            result=product.prepare_publication_backend({'bucket':'fixture-bucket'},None,work)
            chown.assert_not_called()
        return result,writes

    def test_fresh_installer_inputs_are_private_fixed_and_work_bound(self):
        with tempfile.TemporaryDirectory() as directory:
            work=Path(directory)
            result,writes=self.prepare(work)
            self.assertEqual(result,str(work/'publication-backend.json'))
            self.assertEqual(set(writes),{work/'publication-backend.json',work/'publication-credentials.json'})
            self.assertEqual(set(work.iterdir()),set(writes))
            for path in writes:self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o600)
            backend=json.loads((work/'publication-backend.json').read_text())
            self.assertEqual(backend,{'destination':{'bucket':'fixture-bucket'},'credentials_file':str(work/'publication-credentials.json')})
            self.assertEqual(json.loads((work/'publication-credentials.json').read_text()),{'access_key_id':'synthetic-access','secret_access_key':'synthetic-secret'})
            with self.assertRaises(FileExistsError):self.prepare(work)
            self.assertEqual(json.loads((work/'publication-backend.json').read_text()),backend)

    def test_unsafe_or_wrong_bucket_source_fails_before_any_inputs(self):
        variants=[types.SimpleNamespace(st_mode=stat.S_IFREG|0o644,st_uid=0,st_size=100),types.SimpleNamespace(st_mode=stat.S_IFREG|0o600,st_uid=61002,st_size=100),types.SimpleNamespace(st_mode=stat.S_IFDIR|0o700,st_uid=0,st_size=100),types.SimpleNamespace(st_mode=stat.S_IFREG|0o600,st_uid=0,st_size=16385)]
        for info in variants:
            with self.subTest(info=info),tempfile.TemporaryDirectory() as directory:
                work=Path(directory)
                with self.assertRaises(RuntimeError):self.prepare(work,metadata=info)
                self.assertEqual(list(work.iterdir()),[])
        with tempfile.TemporaryDirectory() as directory:
            work=Path(directory)
            with self.assertRaises(RuntimeError):self.prepare(work,raw=b'AWS_ACCESS_KEY_ID=fake\nAWS_SECRET_ACCESS_KEY=fake\nS3_BUCKET=wrong\n')
            self.assertEqual(list(work.iterdir()),[])

    def test_installed_secret_identity_never_reads_content_and_rejects_weakened_protection(self):
        good=dict(st_mode=stat.S_IFREG|0o600,st_uid=0,st_gid=0,st_nlink=1,st_dev=12,st_ino=34)
        root=Path('/fixture-config')
        with patch.object(runtime,'CONFIG',root),patch.object(Path,'lstat',autospec=True,return_value=types.SimpleNamespace(**good)) as observed,patch.object(Path,'read_bytes',side_effect=AssertionError('Secret content read')),patch.object(Path,'read_text',side_effect=AssertionError('Secret content read')):
            self.assertEqual(runtime.publication_credential_identity(),{'device':12,'inode':34,'uid':0,'gid':0,'mode':'0600','content_hash_recorded':False})
            observed.assert_called_once_with(root/'publication-credentials.json')
        for change in ({'st_mode':stat.S_IFLNK|0o600},{'st_mode':stat.S_IFREG|0o640},{'st_uid':61002},{'st_gid':61002},{'st_nlink':2}):
            with self.subTest(change=change),patch.object(runtime,'CONFIG',root),patch.object(Path,'lstat',return_value=types.SimpleNamespace(**dict(good,**change))):
                with self.assertRaises(RuntimeError):runtime.publication_credential_identity()


if __name__=='__main__':unittest.main()
