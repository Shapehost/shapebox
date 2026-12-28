import copy
import hashlib
import sys
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from paired_snapshot_fixture import ForkQueue, validate_manifest, prepare_initrd


RUN = '1' * 32


class MarkerTests(unittest.TestCase):
    @staticmethod
    def output(root=b'1'*32+b'-snapshot-old-root\n', data=b'1'*32+b'-snapshot-old-data\n', devices=(10, 11, 10, 11)):
        return ('%d\n%d\n%d\n%d\n' % devices + hashlib.sha256(root).hexdigest() + '  /snapshot-root\n' +
                hashlib.sha256(data).hexdigest() + '  /data/snapshot-data\n')

    def test_restart_checks_both_records_before_writing(self):
        from paired_snapshot_fixture import diverge_source
        from unittest.mock import Mock
        queue = Mock(run_id=RUN)
        def read_only(script):
            self.assertNotIn('printf', script)
            return self.output(data=b'prior-run')
        with self.assertRaisesRegex(RuntimeError, 'Wrong data marker'):
            diverge_source(read_only, {}, queue)
        queue.observe.assert_not_called()
        queue.observe.side_effect = RuntimeError('wrong queue')
        def valid(script):
            self.assertNotIn('printf', script)
            return self.output()
        with self.assertRaisesRegex(RuntimeError, 'wrong queue'):
            diverge_source(valid, {}, queue)
        queue.observe.assert_called_once_with(valid, 'source_restarted', 'captured')

    def test_sync_and_separate_reads(self):
        from paired_snapshot_fixture import observe_markers
        progress = {}
        def source(script):
            self.assertLess(script.index(f"printf '{RUN}-snapshot-old-data\\n'"), script.index('sync /snapshot-root /data/snapshot-data'))
            self.assertLess(script.index('sync /snapshot-root'), script.index('sha256sum'))
            return self.output()
        def restored(script):
            self.assertNotIn('printf', script)
            self.assertNotIn('sync ', script)
            self.assertIn('stat -c %d / /data /snapshot-root /data/snapshot-data', script)
            return self.output(devices=(12, 14, 12, 14))
        observe_markers(source, progress, 'before_stop', run_id=RUN, write=True)
        observe_markers(restored, progress, 'publication_restore', run_id=RUN)
        observe_markers(lambda _: self.output(b'1'*32+b'-source-new-root\n', b'1'*32+b'-source-new-data\n'),
                        progress, 'source_changed', run_id=RUN, diverged=True, write=True)
        source_row, target_row, changed = progress['marker_observations']
        for row in (source_row, target_row, changed):
            self.assertEqual(row['challenge_sha256'], hashlib.sha256(RUN.encode()).hexdigest())
        self.assertTrue(source_row['synced'])
        self.assertFalse(target_row['synced'])
        for role, mount in [('root', '/'), ('data', '/data')]:
            self.assertEqual(target_row[role]['mount'], mount)
            self.assertEqual(target_row[role]['sha256'], source_row[role]['sha256'])
            self.assertNotEqual(target_row[role]['sha256'], changed[role]['sha256'])
            self.assertNotEqual(target_row[role]['device'], source_row[role]['device'])

    def test_rejects_coherent_previous_run_before_recording_success(self):
        from paired_snapshot_fixture import observe_markers
        progress = {}
        for stage in ('local_restore', 'publication_restore', 'publication_restarted'):
            with self.subTest(stage=stage), self.assertRaisesRegex(RuntimeError, 'Wrong root marker'):
                observe_markers(lambda _: self.output(), progress, stage, run_id='2'*32)
        for bad in (None, '', RUN + '\n', 'x'*32, "'"*32):
            with self.subTest(bad=bad), self.assertRaisesRegex(RuntimeError, 'Invalid fork challenge'):
                observe_markers(self.fail, progress, 'before_stop', write=True, run_id=bad)
        self.assertEqual(progress, {})

    def test_rejects_split_content_and_wrong_mounts_without_recording_success(self):
        from paired_snapshot_fixture import observe_markers
        progress = {}
        for result in (self.output(b'snapshot-old-root\nsnapshot-old-data\n', b''),
                       self.output(data=b''), self.output(devices=(10, 10, 10, 10)),
                       self.output(devices=(10, 11, 11, 10)), self.output(devices=(10, 11, 10, 12)),
                       self.output().replace('/snapshot-root', '/wrong'), self.output() + 'extra\n'):
            with self.subTest(result=result), self.assertRaises(RuntimeError):
                observe_markers(lambda _: result, progress, 'publication_restarted', run_id=RUN)
            self.assertEqual(progress, {})


@unittest.skipUnless(sys.platform.startswith('linux'), 'Linux guest stat and sync semantics required')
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
            script = script.replace('stat -c %d /)', 'stat -c %d "$1")')
            script = script.replace('stat -c %d /data)', 'stat -c %d "$2")')
            return subprocess.run(['/bin/sh', '-c', 'set -eu; ' + script, 'test', tree/'root', tree/'data'],
                                  check=True, capture_output=True, text=True, timeout=10).stdout
        return execute

    def test_restored_index_is_data_only(self):
        index = self.source / 'root/fork-queue/pending'
        index.write_text('0' * 64 + '  unexpected-path\n')
        def read(script):
            self.assertNotIn('sha256sum -c', script)
            self.assertNotIn('sync ', script)
            return self.guest(self.source)(script)
        with self.assertRaisesRegex(RuntimeError, 'Fork queue differs'):
            self.queue.observe(read, 'local_restore', 'captured')
        self.assertEqual(len(self.progress['application_queue']), 1)

    def test_queue_rejects_aliases_before_read_or_write(self):
        for relative in ('root/fork-queue/pending', 'data/fork-uploads/upload.bin'):
            original = self.source / relative
            saved = original.with_suffix('.saved')
            original.rename(saved)
            content = saved.read_bytes()
            for link in (original.symlink_to, original.hardlink_to):
                link(saved)
                for write in (False, True):
                    with self.subTest(relative=relative, link=link.__name__, write=write):
                        with self.assertRaises(subprocess.CalledProcessError):
                            self.queue.observe(self.guest(self.source), 'alias',
                                               'source' if write else 'captured', write=write)
                        self.assertEqual(saved.read_bytes(), content)
                original.unlink()
            saved.rename(original)
        self.assertEqual(len(self.progress['application_queue']), 1)

    def test_detect_mixed_disks_and_coherent_wrong_generation(self):
        fork = self.base / 'fork'
        shutil.copytree(self.source, fork)
        self.queue.observe(self.guest(self.source), 'source_changed', 'source', write=True)
        with self.assertRaisesRegex(RuntimeError, 'Fork queue differs'):
            self.queue.observe(self.guest(self.source), 'restore', 'captured')
        shutil.copyfile(self.source/'data/fork-uploads/upload.bin', fork/'data/fork-uploads/upload.bin')
        with self.assertRaisesRegex(RuntimeError, 'Fork queue differs'):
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
        self.assertEqual({row["challenge_sha256"] for row in rows}, {hashlib.sha256(self.queue.run_id.encode()).hexdigest()})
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
