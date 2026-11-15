"""Pre-warm in-place execution artifact fault with original inode provenance."""
import hashlib
import os
from pathlib import Path
import stat

from checkpoint_ack_fixture import read_private, process_identity
from cold_recovery_fixture import ColdRecovery
from helper_crash_fixture import ready_node
from managed_checkpoint_fixture import check, owned_id
from prelaunch_refusal_fixture import artifact_pins, call


def inode_record(value):
    return dict(device=value.st_dev, inode=value.st_ino, bytes=value.st_size,
                mode=value.st_mode, uid=value.st_uid, gid=value.st_gid, links=value.st_nlink)


def stream_digest(stream):
    digest = hashlib.sha256()
    for chunk in iter(lambda: stream.read(65536), b''):
        digest.update(chunk)
    return digest.hexdigest()


def corrupt_original(path, expected, expected_sha):
    """Change one byte only after proving the original published file identity."""
    path = Path(path)
    check(path.name in ('memory.bin', 'state.bin'), 'Not an execution artifact')
    check(expected['mode'] == stat.S_IFREG | 0o600 and expected['uid'] == os.geteuid()
          and expected['links'] == 1 and expected['bytes'] > 0, 'Unsafe original artifact')
    check(inode_record(path.lstat()) == expected, 'Published artifact identity changed')
    fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'r+b', buffering=0) as stream:
        check(inode_record(os.fstat(fd)) == expected, 'Opened artifact identity differs')
        before = stream_digest(stream)
        check(before == expected_sha and inode_record(os.fstat(fd)) == expected,
              'Original execution bytes differ')
        offset = expected['bytes'] // 2
        original = os.pread(fd, 1, offset)
        check(len(original) == 1, 'Execution artifact read was incomplete')
        check(os.pwrite(fd, bytes([original[0] ^ 1]), offset) == 1, 'Execution fault write incomplete')
        os.fsync(fd)
        stream.seek(0)
        after = stream_digest(stream)
        check(after != before and inode_record(os.fstat(fd)) == expected
              and inode_record(path.lstat()) == expected, 'Fault replaced or resized the artifact')
    return dict(artifact=path.name, offset=offset, expected_sha256=before,
                observed_sha256=after, **expected)


class ExecutionArtifactFault:
    classification = 'execution_artifact_corrupt_preclaim'

    def __init__(self, *, work, progress, workspace, checkpoint_id, manifest, pins, artifact):
        self.work, self.progress, self.workspace = Path(work), progress, Path(workspace)
        self.cid, self.manifest, self.original_pins = owned_id(checkpoint_id), manifest, pins
        self.artifact = artifact
        check(artifact in ('memory', 'state'), 'Invalid execution artifact selection')
        self.before_services = self.identities()
        self.expected_pins = None

    def identities(self):
        return {name: process_identity(int(call('systemctl', 'show', name, '--property=MainPID', '--value').strip()))
                for name in ('agents-cloud-helper.service', 'agents-cloud-node.service')}

    def install(self):
        directory = self.workspace / 'checkpoint-artifacts' / self.cid
        ledger_path = directory.parent / (self.cid + '.provenance.json')
        ledger = read_private(ledger_path)
        raw = ledger_path.read_bytes()
        check(raw.endswith(b'\n') and not raw.endswith(b'\n\n'), 'Noncanonical publication ledger')
        check(ledger['version'] == 1 and ledger['manifest'] == self.manifest,
              'Publication ledger does not bind source manifest')
        actual = inode_record(directory.lstat())
        check(all(actual[k] == ledger['directory'][k] for k in ('device', 'inode', 'mode', 'uid', 'gid')),
              'Publication directory identity changed')
        names = ('root.ext4', 'data.ext4', 'memory.bin', 'state.bin', 'manifest.json')
        check(len(ledger['files']) == len(names), 'Incomplete publication inode inventory')
        for name, expected in zip(names, ledger['files']):
            check(inode_record((directory / name).lstat()) == expected, 'Publication inode differs: ' + name)
        self.ledger_sha = hashlib.sha256(b'agents-cloud/checkpoint-publication/v1\0' + raw[:-1]).hexdigest()
        index = 2 if self.artifact == 'memory' else 3
        mutation = corrupt_original(directory / names[index], ledger['files'][index], self.original_pins[names[index]])
        self.expected_pins = dict(self.original_pins, **{names[index]: mutation['observed_sha256']})
        check(artifact_pins(self.workspace, self.cid) == self.expected_pins, 'Fault changed another artifact')
        check(ledger_path.read_bytes() == raw, 'Fault changed publication ledger')
        self.mutation = mutation
        self.progress.update(fault_scope='original published execution inode before first warm attempt',
                             selected_artifact=self.artifact, mutation=mutation,
                             publication_provenance_sha256=self.ledger_sha,
                             damaged_artifact_pins=self.expected_pins, services_before=self.before_services,
                             same_process_services=True)

    def validate_proof(self, proof):
        evidence = proof['integrity']
        observed = evidence[self.artifact]
        check(evidence['checkpoint_id'] == self.cid and evidence['provenance_sha256'] == self.ledger_sha,
              'Integrity refusal does not bind publication provenance')
        for key in ('expected_sha256', 'observed_sha256', 'bytes', 'device', 'inode'):
            check(observed[key] == self.mutation[key], 'Integrity refusal changed artifact observation')
        other = evidence['state' if self.artifact == 'memory' else 'memory']
        check(other['expected_sha256'] == other['observed_sha256'], 'Unexpected second damaged artifact')
        check(proof['current_compatibility'] == self.manifest['compatibility'],
              'Integrity test introduced a compatibility fault')

    def restore(self):
        # Keep the corrupt bytes: recovery and collection must handle them honestly.
        if self.expected_pins is not None:
            check(artifact_pins(self.workspace, self.cid) == self.expected_pins, 'Damaged source changed before recovery')
        check(self.identities() == self.before_services, 'Integrity fault restarted a service')
        self.progress.update(fault_retained_for_typed_collection=True, services_after=self.before_services)


class IntegrityRecovery(ColdRecovery):
    def __init__(self, progress, command, work, artifact):
        super().__init__(progress, command, work)
        self.artifact = artifact

    def fault_factory(self, **kwargs):
        return ExecutionArtifactFault(**kwargs, artifact=self.artifact)

    def qualify_restored(self, *, request, wait, abort_receipt):
        node = abort_receipt['command']['resume']['manifest']['source']['node_id']
        def ready():
            identity = read_private('/var/lib/agents-cloud/service-agent/identity.json', uid=61002)
            check(identity['node_id'] == node, 'Integrity-test node identity changed')
            qualification = identity.get('qualification') or {}
            code, listing = request('/v1/nodes')
            return qualification if qualification.get('accepted') and code == 200 and ready_node(listing, node, qualification) else None
        wait(ready, 'Unchanged integrity-test node is not Ready', seconds=180)
        self.progress['node_qualification_unchanged'] = True

    def finish(self, **kwargs):
        super().finish(**kwargs)
        cleanup = self.progress['source_cleanup_receipt']
        check(cleanup['command']['abort']['command']['refusal']['integrity'],
              'Damaged collection lacks integrity refusal authority')
        collected = read_private(kwargs['source_workspace'] / 'checkpoint-artifacts' / (kwargs['checkpoint_id'] + '.collected.json'))
        check(collected['integrity'] == cleanup['command']['abort']['command']['refusal']['integrity'],
              'Collected receipt does not bind diagnosed damaged artifact')
        self.progress['damaged_collection_receipt'] = collected
        self.progress.update(corrupted_ram_tested=True, corrupted_execution_artifact=self.artifact,
                             corruption_before_warm_attempt=True, damaged_source_collected=True)
