"""Keep failed CLI output private; export only bounded, non-secret metadata."""
import base64
import hashlib
import json
import os
import stat

MAX_CAPTURE_BYTES = 65536


def record(work, sequence, result):
    if not isinstance(sequence, int) or not 1 <= sequence <= 100000:
        raise ValueError('Invalid CLI evidence sequence')
    if result.returncode == 0:
        raise ValueError('CLI failure evidence requires failure')
    streams = {'stdout': result.stdout or b'', 'stderr': result.stderr or b''}
    if any(not isinstance(value, bytes) for value in streams.values()):
        raise ValueError('CLI evidence requires byte streams')
    summary = {'exit_code': result.returncode, 'reason': 'unclassified', 'streams': {}}
    # Exact allowlist only: arbitrary server/CLI text can contain credentials.
    if streams['stderr'].strip() in (
            b'request history limit reached',
            b'request history limit reached; use another private state directory'):
        summary['reason'] = 'retained_request_budget_exhausted'
    private = {}
    for name, raw in streams.items():
        summary['streams'][name] = {
            'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'capture_truncated': len(raw) > MAX_CAPTURE_BYTES,
        }
        private[name] = base64.b64encode(raw[:MAX_CAPTURE_BYTES]).decode('ascii')
    encoded = (json.dumps({'version': 1, 'summary': summary, 'output_base64': private},
                          sort_keys=True) + '\n').encode()
    directory = os.open(work, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(directory)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError('CLI evidence directory must be private and owned')
        name = f'cli-failure-{sequence:06d}.json'
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=directory)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        os.fsync(directory)
        summary['private_evidence_file'] = name
        summary['private_evidence_sha256'] = hashlib.sha256(encoded).hexdigest()
    finally:
        os.close(directory)
    return summary
