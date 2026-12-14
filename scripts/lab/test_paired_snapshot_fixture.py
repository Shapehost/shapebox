import copy
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from paired_snapshot_fixture import ForkQueue, validate_manifest, prepare_initrd


class ForkQueueTests(unittest.TestCase):
    def setUp(self):
        if not shutil.which('sha256sum'):
            self.skipTest('sha256sum required')
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.base = Path(workspace.name)
        self.source = self.base / 'source'
        for volume in ('root', 'data'):
            (self.source / volume).mkdir(parents=True)
        self.progress = {}
        self.queue = ForkQueue(self.progress)
        self.queue.observe(self.guest(self.source), 'before_stop', 'captured', write=True)

    @staticmethod
    def guest(tree):
        def execute(script):
            prefix = 'umask 077; queue=/var/lib/fork-queue; uploads=/data/fork-uploads\n'
            if not script.startswith(prefix):
                raise AssertionError('unexpected guest fixture paths')
            script = script.replace('/var/lib/fork-queue', '"$1/fork-queue"')
            script = script.replace('/data/fork-uploads', '"$2/fork-uploads"')
            return subprocess.run(['/bin/sh', '-c', 'set -eu; ' + script, 'test', tree/'root', tree/'data'],
                                  check=True, capture_output=True, text=True, timeout=10).stdout
        return execute

    def test_detect_mixed_disks_and_coherent_wrong_generation(self):
        fork = self.base / 'fork'
        shutil.copytree(self.source, fork)
        self.queue.observe(self.guest(self.source), 'source_changed', 'source', write=True)
        with self.assertRaisesRegex(RuntimeError, 'Fork queue differs'):
            self.queue.observe(self.guest(self.source), 'restore', 'captured')
        shutil.copyfile(self.source/'data/fork-uploads/upload.bin', fork/'data/fork-uploads/upload.bin')
        with self.assertRaises(subprocess.CalledProcessError):
            self.queue.observe(self.guest(fork), 'restore', 'captured')
        self.assertEqual(len(self.progress['application_queue']), 2)

    @unittest.skipUnless(shutil.which('mke2fs') and shutil.which('debugfs'), 'ext4 tools required')
    def test_two_ext4_images_preserve_queue_after_source_and_local_fork_diverge(self):
        def capture(tree, name):
            for volume in ('root', 'data'):
                subprocess.run(['mke2fs', '-q', '-t', 'ext4', '-d', tree/volume, '-F',
                                self.base / (name + '-' + volume), '16M'],
                               check=True, capture_output=True, timeout=30)

        def restore(tree, name):
            for volume in ('root', 'data'):
                out = tree/volume
                out.mkdir(parents=True)
                subprocess.run(['debugfs', '-R', 'rdump / .', self.base / (name + '-' + volume)],
                               cwd=out, check=True, capture_output=True, timeout=30)

        capture(self.source, 'snapshot')
        self.queue.observe(self.guest(self.source), 'source_changed', 'source', write=True)
        local = self.base/'local'
        restore(local, 'snapshot')
        self.queue.observe(self.guest(local), 'local_restore', 'captured')
        self.queue.observe(self.guest(local), 'local_changed', 'local', write=True)
        self.queue.observe(self.guest(self.source), 'source_after_local_write', 'source')
        capture(local, 'restart')
        shutil.rmtree(local)
        restore(local, 'restart')
        self.queue.observe(self.guest(local), 'local_restarted', 'local')
        shutil.rmtree(local)
        shutil.rmtree(self.source)
        published = self.base/'published'
        restore(published, 'snapshot')
        self.queue.observe(self.guest(published), 'publication_restore', 'captured')
        self.queue.observe(self.guest(published), 'publication_changed', 'published', write=True)
        capture(published, 'published-restart')
        shutil.rmtree(published)
        restore(published, 'published-restart')
        self.queue.observe(self.guest(published), 'publication_restarted', 'published')
        rows = self.progress['application_queue']
        self.assertEqual(len(rows), 9)
        for key in ('upload_sha256', 'index_sha256'):
            self.assertEqual(len({row[key] for row in rows}), 4)
            self.assertEqual(rows[0][key], rows[-3][key])


class SnapshotEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.value={'manifest':{'consistency':'offline','durability':'local_ready',
            'command':{'source_machine_id':'a'*32,'initrd_sha256':'b'*64},
            'root':{'bytes':2147483648,'sha256':'c'*64},
            'data':{'bytes':1073741824,'sha256':'d'*64}}}

    def test_exact_pair(self):
        self.assertEqual(validate_manifest(self.value,'a'*32,'b'*64),self.value['manifest'])

    def test_rejects_wrong_role_size_and_hash(self):
        for role,field,value in [('root','bytes',1073741824),('data','sha256','z'*64)]:
            bad=copy.deepcopy(self.value);bad['manifest'][role][field]=value
            with self.assertRaises(RuntimeError):validate_manifest(bad,'a'*32,'b'*64)

    def test_rejects_wrong_authority(self):
        for source,initrd in [('e'*32,'b'*64),('a'*32,'e'*64)]:
            with self.assertRaises(RuntimeError):validate_manifest(self.value,source,initrd)

    def test_rejects_remote_durability_claim(self):
        self.value['manifest']['durability']='durable'
        with self.assertRaises(RuntimeError):validate_manifest(self.value,'a'*32,'b'*64)

    def test_initrd_rejects_relative_and_symlink(self):
        with self.assertRaises(RuntimeError):prepare_initrd(None,'relative')
        with tempfile.TemporaryDirectory() as directory:
            link=Path(directory)/'link';link.symlink_to('/bin/sh')
            with self.assertRaises(RuntimeError):prepare_initrd(None,str(link))


if __name__=='__main__':unittest.main()
