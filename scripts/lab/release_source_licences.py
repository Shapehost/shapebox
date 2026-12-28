"""Verify Go notice text against local module ZIPs and the trusted toolchain."""
import base64
import hashlib
import re
import stat
import zipfile
import zlib

from release_source_go import _RULE, _STDLIB
from release_source_notices import BROWSER_PACKAGES

_MAX_ZIP = 500 << 20
_MAX_TEXT = 1 << 20
_NAME = re.compile(r'(licen[sc]e|copying|unlicense|notice)([-_.].*)?', re.I)


def _escape(value):
    if not re.fullmatch(r'[A-Za-z0-9._+~-]+', value) or value in ('.', '..'):
        raise ValueError('invalid module cache component')
    return re.sub('[A-Z]', lambda m: '!' + m[0].lower(), value)


def _texts(cache, path, version, expected):
    folder = (cache / 'cache' / 'download').joinpath(*map(_escape, path.split('/')))
    archive = folder / '@v' / (_escape(version) + '.zip')
    if not archive.is_file() or archive.stat().st_size > _MAX_ZIP:
        raise ValueError('missing or oversized module ZIP')
    prefix = f'{path}@{version}/'
    digest = hashlib.sha256()
    texts = {}
    seen = set()
    total = 0
    try:
        with zipfile.ZipFile(archive) as source:
            for entry in sorted(source.infolist(), key=lambda e: e.filename):
                name = entry.filename
                relative = name[len(prefix):]
                total += entry.file_size
                if (total > _MAX_ZIP or name in seen or name != entry.orig_filename
                        or not name.startswith(prefix) or any(c in name for c in '\\\r\n')
                        or any(p in ('', '.', '..') for p in relative.split('/'))
                        or stat.S_IFMT(entry.external_attr >> 16) not in (0, stat.S_IFREG)
                        or entry.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)):
                    raise ValueError('invalid module ZIP entry')
                seen.add(name)
                content = hashlib.sha256()
                with source.open(entry) as stream:
                    if '/' not in relative and _NAME.fullmatch(relative):
                        data = stream.read(_MAX_TEXT + 1)
                        if not data.strip() or len(data) > _MAX_TEXT:
                            raise ValueError('invalid module licence')
                        texts[relative] = data
                        content.update(data)
                    else:
                        for chunk in iter(lambda: stream.read(65536), b''):
                            content.update(chunk)
                # Go dirhash.Hash1 includes the full, unescaped path and version.
                digest.update(f'{content.hexdigest()}  {name}\n'.encode())
    except (zipfile.BadZipFile, RuntimeError, EOFError, zlib.error) as exc:
        raise ValueError('unreadable module ZIP') from exc
    if (not any(not name.lower().startswith('notice') for name in texts)
            or 'h1:' + base64.b64encode(digest.digest()).decode() != expected):
        raise ValueError('missing module licences or module checksum mismatch')
    return texts


def check_texts(notices, embedded, cache, go):
    if not cache.is_absolute():
        raise ValueError('supply an absolute module cache path')
    modules = {}
    for deps in embedded.values():
        for key, value in deps.items():
            if modules.setdefault(key, value) != value:
                raise ValueError('conflicting module checksums')
    with (go.resolve().parent.parent / 'LICENSE').open('rb') as stream:
        licence = stream.read(_MAX_TEXT + 1)
    if not licence.strip() or len(licence) > _MAX_TEXT:
        raise ValueError('invalid toolchain licence')
    expected = {licence: {f'  {_STDLIB[0]} {_STDLIB[1]} (LICENSE)'}}
    for (path, version), checksum in modules.items():
        for filename, text in _texts(cache, path, version, checksum).items():
            expected.setdefault(text, set()).add(f'  {path} {version} ({filename})')
    groups = {frozenset(rows): text for text, rows in expected.items()}
    for group in notices.split(b'\n' + _RULE + b'Applies to:\n')[1:]:
        heading, separator, body = group.partition(_RULE)
        rows = heading.decode().splitlines()
        if rows and rows[-1].startswith('Recognized as: '):
            rows.pop()
        if not separator or not rows or len(set(rows)) != len(rows):
            raise ValueError('invalid notice heading')
        go_rows = set()
        for row in rows:
            match = re.fullmatch(r'  (\S+) \S+ \(.+\)', row)
            if not match:
                raise ValueError('invalid notice attribution')
            if match[1] not in BROWSER_PACKAGES:
                go_rows.add(row)
        if go_rows:
            raw = groups.pop(frozenset(go_rows), None)
            if raw is None or body != raw + (b'' if raw.endswith(b'\n') else b'\n'):
                raise ValueError('Go notice differs from source')
    if groups:
        raise ValueError('missing Go notice text')
    return dict(module_zips=len(modules), attributions=sum(map(len, expected.values())),
                distinct_texts=len(expected))
