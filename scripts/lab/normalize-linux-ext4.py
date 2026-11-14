#!/usr/bin/env python3
"""Canonicalize new candidate inode times through pinned, checksum-aware debugfs.
Never edits existing published images or raw filesystem metadata directly.
"""
import hashlib
import json
import os
import pathlib
import re
import stat
import struct
import subprocess
import sys

EPOCH = 1794355200
PINS = {
    'debugfs': '1e83118cc9582afcad2711fbb7f40f56668adccb386d988cb6d9ad5c2d001049',
    'e2fsck': 'c69c6315f602d389821b3a1dab1308618616259400f2cf5d997243c4a83c284c',
}
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'TZ': 'UTC',
       'E2FSPROGS_FAKE_TIME': str(EPOCH)}


def require(value, message):
    if not value:
        raise RuntimeError(message)


def candidate_image_bytes(image):
    roots = {
        pathlib.Path('/var/lib/agents-cloud/linux-images'): 2 << 30,
        pathlib.Path('/var/lib/agents-cloud/desktop-images'): 4 << 30,
    }
    run = image.parent
    require(run.parent in roots and
            re.fullmatch(r'candidate-[A-Za-z0-9]+', run.name),
            'candidate directory required')
    require(image.name in ('root.ext4', 'data.ext4'), 'unexpected image name')
    return roots[run.parent] if image.name == 'root.ext4' else 1 << 30


def sha(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def command(args, timeout=180):
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            env=ENV, timeout=timeout)
    require(len(result.stdout) <= 32 * 1024 * 1024 and len(result.stderr) <= 1024 * 1024,
            'tool output exceeds bound')
    require(result.returncode == 0, f'tool failed ({result.returncode}): {result.stderr.decode(errors="replace")[:2048]}')
    return result.stdout.decode(), result.stderr.decode()


def geometry(image):
    with image.open('rb') as f:
        f.seek(1024)
        sb = f.read(1024)
        u16 = lambda n: struct.unpack_from('<H', sb, n)[0]
        u32 = lambda n: struct.unpack_from('<I', sb, n)[0]
        require(u16(56) == 0xEF53 and u32(24) == 2 and u16(88) == 256,
                'expected ext4 with 4096-byte blocks and 256-byte inodes')
        require(u32(20) == 0 and u32(4) * 4096 == image.stat().st_size and u32(336) == 0,
                'unexpected block geometry')
        require(not u32(96) & (0x400 | 0x10), 'EA inode and meta_bg features are unsupported')
        require(u16(58) == 1 and not u32(96) & 4, 'image must be clean without journal recovery')
        count, per_group, blocks_per_group = u32(0), u32(40), u32(32)
        require(11 <= count <= 131072 and 0 < per_group <= 32768 and blocks_per_group > 0,
                'inode geometry exceeds bound')
        first = u32(84)
        require(first == 11, 'unexpected first ordinary inode')
        desc_size = u16(254) if u32(96) & 0x80 else 32
        require(desc_size in (32, 64), 'unsupported descriptor size')
        groups = (count + per_group - 1) // per_group
        require(groups <= 128, 'too many inode groups')
        tables = []
        for group in range(groups):
            f.seek(4096 + group * desc_size)
            d = f.read(desc_size)
            block = struct.unpack_from('<I', d, 8)[0]
            if desc_size == 64:
                block |= struct.unpack_from('<I', d, 40)[0] << 32
            offset = block * 4096
            require(offset >= 8192 and offset + per_group * 256 <= image.stat().st_size,
                    'inode table outside image')
            tables.append(offset)
        return {'count': count, 'per_group': per_group, 'first': first, 'tables': tables,
                'superblock': sb}


def inode_offset(g, number):
    return g['tables'][(number - 1) // g['per_group']] + ((number - 1) % g['per_group']) * 256


def read_inode(image, offset):
    with image.open('rb') as f:
        f.seek(offset)
        value = f.read(256)
    require(len(value) == 256, 'short inode read')
    return value


def masked_digest(image, ranges):
    # Hash every other byte, including file data, allocation maps and backup SBs.
    ranges = sorted(ranges)
    require(all(a >= 0 and n > 0 for a, n in ranges), 'invalid mask')
    require(all(a + n <= b for (a, n), (b, _) in zip(ranges, ranges[1:])), 'overlapping metadata masks')
    h = hashlib.sha256()
    with image.open('rb') as f:
        position = 0
        for offset, length in ranges + [(image.stat().st_size, 0)]:
            require(offset >= position, 'mask order')
            remaining = offset - position
            while remaining:
                chunk = f.read(min(1024 * 1024, remaining))
                require(chunk, 'short image read')
                h.update(chunk)
                remaining -= len(chunk)
            f.seek(length, 1)
            position = offset + length
    return h.hexdigest()


def main():
    require(len(sys.argv) == 2 and os.geteuid() == 0, 'usage: normalize-linux-ext4.py NEW_IMAGE (root only)')
    image = pathlib.Path(sys.argv[1]).absolute()
    run = image.parent
    expected_bytes = candidate_image_bytes(image)
    require(pathlib.Path(__file__).absolute() == run / 'normalize-linux-ext4.py', 'isolated normalizer copy required')
    require(image.name in ('root.ext4', 'data.ext4') and image.resolve() == image,
            'expected non-symlink candidate image')
    require(run.resolve() == run and run.stat().st_uid == 0 and stat.S_IMODE(run.stat().st_mode) == 0o700,
            'root-owned private candidate directory required')
    require(not (run / 'SHA256SUMS').exists() and not (run / 'build-manifest.json').exists(),
            'published candidate must never be normalized')
    info = image.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1 and
            stat.S_IMODE(info.st_mode) == 0o600, 'unsafe image ownership/type')
    require(info.st_size == expected_bytes, 'unexpected image length')
    for backing in pathlib.Path('/sys/block').glob('loop*/loop/backing_file'):
        text = backing.read_text().strip()
        require(not text or pathlib.Path('/' + text.lstrip('/')).resolve() != image, 'image attached to loop device')
    report = run / (image.name + '.normalization.json')
    require(not report.exists(), 'normalization already attempted')
    tools = {}
    for name, digest in PINS.items():
        path = pathlib.Path('/usr/sbin') / name
        path = path.resolve(strict=True)
        require(sha(path) == digest, 'pinned tool mismatch: ' + name)
        tools[name] = str(path)
    before_hash = sha(image)
    # No repair flags: validate both before and after through checksum-aware tools.
    out, err = command([tools['e2fsck'], '-f', '-n', str(image)])
    (run / (image.name + '.fsck-before.log')).write_text(out + err)
    g = geometry(image)
    probe = run / (image.name + '.allocation.cmd')
    with probe.open('x') as f:
        for number in range(1, g['count'] + 1):
            f.write(f'testi <{number}>\n')
    out, err = command([tools['debugfs'], '-f', str(probe), str(image)])
    require(re.fullmatch(r'debugfs 1\.47\.0[^\n]*\n?', err), 'unexpected debugfs allocation diagnostic')
    allocation = {}
    for line in out.splitlines():
        if line.startswith('debugfs: testi <'):
            continue
        match = re.fullmatch(r'Inode ([0-9]+) is (marked in use|not in use)', line)
        require(match, 'unexpected allocation output')
        number = int(match[1])
        require(number not in allocation and 1 <= number <= g['count'], 'duplicate/invalid inode')
        allocation[number] = match[2] == 'marked in use'
    require(len(allocation) == g['count'] and allocation[2], 'incomplete allocation bitmap')
    selected = []
    masks = [(1024 + 48, 4), (1024 + 376, 8), (1024 + 1020, 4)]
    # Explicitly permit only documented write accounting in the primary SB.
    inode_masks = ((8, 8), (124, 2), (130, 2), (132, 4), (140, 12))
    for number, used in sorted(allocation.items()):
        if not used or (number != 2 and number < g['first']):
            continue
        offset = inode_offset(g, number)
        value = read_inode(image, offset)
        require(struct.unpack_from('<H', value, 0)[0] != 0, 'allocated ordinary inode has no mode')
        require(not struct.unpack_from('<I', value, 32)[0] & 0x200000, 'EA inode forbidden')
        require(struct.unpack_from('<H', value, 128)[0] >= 24, 'inode lacks creation time fields')
        selected.append((number, offset))
        masks.extend((offset + a, n) for a, n in inode_masks)
    require(1 <= len(selected) <= 131072, 'unexpected allocated inode count')
    preserved = masked_digest(image, masks)
    commands = run / (image.name + '.normalize.cmd')
    with commands.open('x') as f:
        f.write(f'set_current_time @{EPOCH}\n')
        for number, _ in selected:
            for field, value in (('atime_extra', '0'), ('atime', '@' + str(EPOCH)),
                                 ('ctime_extra', '0'), ('ctime', '@' + str(EPOCH)),
                                 ('crtime_extra', '0'), ('crtime', '@' + str(EPOCH))):
                f.write(f'set_inode_field <{number}> {field} {value}\n')
    out, err = command([tools['debugfs'], '-w', '-f', str(commands), str(image)])
    (run / (image.name + '.normalization.log')).write_text(out + err)
    require(re.fullmatch(r'debugfs 1\.47\.0[^\n]*\n?', err), 'unexpected debugfs write diagnostic')
    for _, offset in selected:
        value = read_inode(image, offset)
        require(struct.unpack_from('<I', value, 8)[0] == EPOCH and
                struct.unpack_from('<I', value, 140)[0] == 0 and
                struct.unpack_from('<I', value, 12)[0] == EPOCH and
                struct.unpack_from('<I', value, 132)[0] == 0 and
                struct.unpack_from('<I', value, 144)[0] == EPOCH and
                struct.unpack_from('<I', value, 148)[0] == 0, 'inode time readback mismatch')
    require(masked_digest(image, masks) == preserved, 'normalization changed unrelated image bytes')
    after_geometry = geometry(image)
    require(struct.unpack_from('<I', after_geometry['superblock'], 48)[0] == EPOCH,
            'superblock write time not canonical')
    out, err = command([tools['e2fsck'], '-f', '-n', str(image)])
    (run / (image.name + '.fsck-after.log')).write_text(out + err)
    report.write_text(json.dumps({'version': 1, 'epoch': EPOCH, 'allocated_inodes': sum(allocation.values()),
        'normalized_inodes': len(selected), 'image_before_sha256': before_hash, 'image_after_sha256': sha(image),
        'preserved_bytes_sha256': preserved, 'tools': PINS, 'fsck_clean': True,
        'kbytes_written_before': struct.unpack_from('<Q', g['superblock'], 376)[0],
        'kbytes_written_after': struct.unpack_from('<Q', after_geometry['superblock'], 376)[0],
        'reproducibility_verified': False}, indent=2) + '\n')


if __name__ == '__main__':
    main()
