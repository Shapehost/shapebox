#!/usr/bin/env python3
"""Regenerate the APK fixtures for the native-ABI pre-install check.

Run from this directory: python3 -I generate.py
Writes the *.apk fixtures and SHA256SUMS. Output is byte-for-byte reproducible
(fixed timestamps, fixed entry order), so a rerun must leave git clean.

Each fixture has the layout of a built APK: a binary AndroidManifest.xml (the
same chunk layout as manifestFixture in ../../apk_test.go, UTF-8 string pool),
classes.dex, resources.arsc, META-INF/MANIFEST.MF and, where named, native
libraries under lib/<abi>/. A library is a 64-byte ELF header stub whose
e_machine matches its ABI directory; uncompressed (stored) unless noted, as
the build tools emit for extractNativeLibs=false. No fixture is signed or
installable on a device: they exercise the archive parser only.
"""
import hashlib
import struct
import zipfile
from pathlib import Path

PACKAGE = 'org.example.abi'
STAMP = (2026, 11, 30, 0, 0, 0)
MACHINE = {'armeabi': 40, 'armeabi-v7a': 40, 'arm64-v8a': 183, 'x86': 3, 'x86_64': 62, 'arm64': 183}


def manifest(package):
    values = ['manifest', 'package', package]
    data, offsets = b'', []
    for s in values:
        offsets.append(len(data))
        raw = s.encode()
        data += bytes([len(s), len(raw)]) + raw + b'\0'
    data += b'\0' * (-len(data) % 4)
    pool = bytearray(40 + len(data))
    struct.pack_into('<HHIIIIII', pool, 0, 1, 28, len(pool), 3, 0, 0x100, 40, 0)
    for i, v in enumerate(offsets):
        struct.pack_into('<I', pool, 28 + i * 4, v)
    pool[40:] = data
    start = bytearray(56)
    struct.pack_into('<HHI', start, 0, 0x102, 16, 56)
    struct.pack_into('<I', start, 16, 0xffffffff)
    struct.pack_into('<HHH', start, 24, 20, 20, 1)
    struct.pack_into('<III', start, 36, 0xffffffff, 1, 2)
    struct.pack_into('<H', start, 48, 8)
    start[51] = 3
    struct.pack_into('<I', start, 52, 2)
    end = bytearray(24)
    struct.pack_into('<HHI', end, 0, 0x103, 16, 24)
    body = bytes(pool) + bytes(start) + bytes(end)
    return struct.pack('<HHI', 3, 8, 8 + len(body)) + body


def elf(abi):
    header = bytearray(64)
    header[:4] = b'\x7fELF'
    header[4] = 1 if MACHINE[abi] in (40, 3) else 2
    header[5] = 1
    header[6] = 1
    struct.pack_into('<HHI', header, 16, 3, MACHINE[abi], 1)
    return bytes(header)


def write(name, extra, deflate_libs=False, package=PACKAGE):
    path = Path(name)
    with zipfile.ZipFile(path, 'w') as z:
        def add(entry, data, compress):
            info = zipfile.ZipInfo(entry, STAMP)
            info.compress_type = zipfile.ZIP_DEFLATED if compress else zipfile.ZIP_STORED
            info.external_attr = 0o644 << 16
            z.writestr(info, data)
        add('AndroidManifest.xml', manifest(package), True)
        add('classes.dex', b'dex\n035\0' + b'\0' * 104, True)
        add('resources.arsc', b'\x02\x00\x0c\x00' + b'\0' * 8, False)
        for entry, data in extra:
            if data is None:
                data = elf(entry.split('/')[1])
            add(entry, data, deflate_libs and entry.endswith('.so'))
        add('META-INF/MANIFEST.MF', b'Manifest-Version: 1.0\r\nCreated-By: agents-cloud fixture\r\n\r\n', True)
    return path


FIXTURES = {
    'neutral.apk': ([], False),
    'x86_64.apk': ([('lib/x86_64/libnative.so', None)], False),
    'arm-only.apk': ([('lib/arm64-v8a/libnative.so', None), ('lib/armeabi-v7a/libnative.so', None)], False),
    'arm-only-deflated.apk': ([('lib/arm64-v8a/libnative.so', None), ('lib/armeabi-v7a/libnative.so', None)], True),
    'arm64-only.apk': ([('lib/arm64-v8a/libnative.so', None)], False),
    'armeabi-only.apk': ([('lib/armeabi/libnative.so', None)], False),
    'x86-only.apk': ([('lib/x86/libnative.so', None)], False),
    'fat.apk': ([(f'lib/{abi}/libnative.so', None) for abi in ('arm64-v8a', 'armeabi-v7a', 'x86', 'x86_64')], False),
    'arm-with-x86_64-asset.apk': ([('lib/arm64-v8a/libnative.so', None), ('assets/lib/x86_64/libnative.so', elf('x86_64'))], False),
    'lib-dir-without-libraries.apk': ([('lib/arm64-v8a/', b''), ('lib/arm64-v8a/README.txt', b'not a library\n'), ('lib/arm64-v8a/native.so', elf('arm64-v8a'))], False),
    'unknown-abi.apk': ([('lib/arm64/libnative.so', None)], False),
    'nested-x86_64.apk': ([('lib/x86_64/sub/libnative.so', elf('x86_64'))], False),
    # The managed text input method's package: never a tenant install.
    'reserved-package-arm.apk': ([('lib/arm64-v8a/libnative.so', None)], False, 'com.agentscloud.textime'),
}


def main():
    sums = []
    for name, (extra, deflate, *package) in FIXTURES.items():
        path = write(name, extra, deflate, *package)
        sums.append(hashlib.sha256(path.read_bytes()).hexdigest() + '  ' + name)
    Path('SHA256SUMS').write_text('\n'.join(sorted(sums, key=lambda s: s.split('  ')[1])) + '\n')


if __name__ == '__main__':
    main()
