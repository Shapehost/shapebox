#!/usr/bin/env python3
"""Offline streaming verification of the M0 ReDroid Docker archive. Never load or unpack it."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tarfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import android_producer_check as producer  # noqa: E402

ARCHIVE_BYTES = 2097311744
LAYER_BYTES = 2097304576
META_LIMIT = 16384
REPO = 'docker.io/library/redroid-m0'
TAG = '14-pinned'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'duplicate JSON field')
        result[key] = value
    return result


class Archive:
    """Consume only seven plain USTAR headers, with one expected legacy link.

    Read the physical headers directly so extended names, PAX, sparse metadata
    and compression never trigger implicit reads or allocations.
    """
    def __init__(self, stream):
        self.stream = stream
        self.digest = hashlib.sha256()

    def read(self, size):
        data = self.stream.read(size)
        require(len(data) == size, 'truncated archive')
        self.digest.update(data)
        return data

    def header(self, name, link=None):
        raw = self.read(512)
        require(raw[257:265] == b'ustar\x0000', 'expected USTAR')
        member = tarfile.TarInfo.frombuf(raw, 'ascii', 'strict')
        require(re.fullmatch(name, member.name), 'unexpected archive member')
        if link is not None:
            require(member.issym() and member.size == 0 and member.linkname == link, 'invalid legacy link')
        else:
            require(member.type == tarfile.REGTYPE and not member.linkname, 'expected regular file')
        return member

    def small(self, name):
        size = self.header(re.escape(name)).size
        require(0 < size <= META_LIMIT, 'invalid metadata size')
        data = self.read(size)
        padding = -size % 512
        require(self.read(padding) == bytes(padding), 'nonzero member padding')
        return data

    def metadata(self, name):
        return json.loads(self.small(name), object_pairs_hook=unique)


def inspect(stream, archive_sha, image_id):
    archive = Archive(stream)
    layer = archive.header(r'[0-9a-f]{64}\.tar')
    require(layer.size == LAYER_BYTES and layer.size % 512 == 0, 'unexpected layer size')
    digest = hashlib.sha256()
    remaining = layer.size
    while remaining:
        block = archive.read(min(remaining, 1 << 20))
        digest.update(block)
        remaining -= len(block)
    diff_id = 'sha256:' + digest.hexdigest()
    require(layer.name == digest.hexdigest() + '.tar', 'layer filename digest differs')

    require(re.fullmatch('sha256:[0-9a-f]{64}', image_id), 'invalid M0 image ID')
    config_name = image_id[7:] + '.json'
    raw = archive.small(config_name)
    require('sha256:' + hashlib.sha256(raw).hexdigest() == image_id, 'image configuration digest differs')
    config = json.loads(raw, object_pairs_hook=unique)
    require(config['os'] == 'linux' and config['architecture'] == 'amd64', 'wrong platform')
    require(config['rootfs'] == {'type': 'layers', 'diff_ids': [diff_id]}, 'configuration diff IDs differ')

    # Validate the serialized alias as metadata. Never resolve it or read it as a file.
    alias = archive.header(r'[0-9a-f]{64}/layer\.tar', link='../' + layer.name)
    legacy = alias.name.split('/')[0]
    require(archive.small(legacy + '/VERSION') == b'1.0', 'wrong legacy version')
    old = archive.metadata(legacy + '/json')
    require(old['id'] == legacy and all(old[key] == config[key] for key in ('architecture', 'os', 'config')),
            'legacy image metadata differs')
    require(archive.metadata('manifest.json') == [
        {'Config': config_name, 'RepoTags': [REPO + ':' + TAG], 'Layers': [layer.name]}], 'wrong Docker manifest')
    require(archive.metadata('repositories') == {REPO: {TAG: legacy}}, 'wrong Docker repository')
    require(archive.read(1024) == bytes(1024) and stream.read(1) == b'', 'unexpected archive trailer')
    require(archive.digest.hexdigest() == archive_sha, 'archive digest differs from M0')
    return {'scope': 'offline_docker_archive', 'archive_sha256': archive_sha, 'config_digest': image_id,
            'platform': 'linux/amd64', 'layers': [{'bytes': layer.size, 'diff_id': diff_id}]}


def verify(path):
    expected = producer.pins()['redroid']['redroid14.tar']
    image = producer.release.read_json(producer.RECEIPT)['image_acquisition']
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_size == ARCHIVE_BYTES, 'expected original Docker archive')
        result = inspect(stream, expected, image['expected_loaded_image_id'])
        after = path.lstat()
        require(os.path.samestat(info, after) and info.st_ctime_ns == after.st_ctime_ns
                and info.st_size == after.st_size, 'archive changed during verification')
        return dict(result, archive_bytes=info.st_size)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--archive', type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        result = verify(args.archive)
    except (producer.release.Refused, OSError, ValueError, tarfile.HeaderError, TypeError, KeyError,
            RecursionError, AttributeError):
        print(json.dumps({'verified': False}))
        return 1
    print(json.dumps(dict(result, verified=True), sort_keys=True, indent=2))
    return 0


if __name__ == '__main__':
    sys.exit(main())
