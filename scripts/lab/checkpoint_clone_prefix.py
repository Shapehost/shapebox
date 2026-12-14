"""Verify the acknowledged part of a checkpoint writer log from a binary stream."""
import hashlib
import re

from checkpoint_io_reliability_fixture import MAX_RECORDS, RECORD_BYTES, record


def verify_prefix(stream, ack, expected_sha256):
    """Read from the first record through ack, leaving any later bytes unread.

    Supply the last confirmed pre-fault acknowledgment and its digest, never
    values inferred from the clone. The caller owns stream and its lifetime.
    """
    if type(ack) is not int or not 0 < ack < MAX_RECORDS:
        raise ValueError('invalid writer acknowledgment')
    if type(expected_sha256) is not str or not re.fullmatch('[0-9a-f]{64}', expected_sha256):
        raise ValueError('invalid acknowledged digest')
    read = getattr(stream, 'read', None)
    if not callable(read):
        raise ValueError('binary log reader required')

    digest = hashlib.sha256()
    for sequence in range(1, ack + 1):
        # A pipe from an offline filesystem reader can yield short reads.
        data = bytearray()
        while len(data) < RECORD_BYTES:
            remaining = RECORD_BYTES - len(data)
            chunk = read(remaining)
            if not isinstance(chunk, bytes) or not 0 < len(chunk) <= remaining:
                raise ValueError('incomplete or invalid writer record')
            data.extend(chunk)
        if data != record(sequence):
            raise ValueError('writer record differs from expected sequence')
        digest.update(data)
    actual = digest.hexdigest()
    if actual != expected_sha256:
        raise ValueError('writer prefix differs from acknowledged digest')
    return dict(ack=ack, acknowledged_bytes=ack * RECORD_BYTES, sha256=actual)
