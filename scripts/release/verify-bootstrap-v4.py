#!/usr/bin/env python3
"""Authenticate a release verifier using independently trusted OpenSSL; never execute it.

Bootstrap helper for release manifest format 4 (rename slice R5,
docs/design/rename-shapebox.md section 4.3.2): product shapebox, signature domain
shapebox/release-manifest/v1, companion bin/shapebox (published beside the manifest as
<base>.shapebox). It accepts only format 4. Formats 1-3 are pre-rename releases signed
under another domain: verify them with verify-bootstrap-v3.py (or the pinned
verify-bootstrap.py for format 1), which stay byte-identical. Otherwise this is the same
check: same inputs, same path rules, signature before parsing, and the companion is never
executed. The format rules (SBOMs, licence files) are enforced by the authenticated
companion's `shapebox release verify`.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile

DOMAIN = b'shapebox/release-manifest/v1\x00'
# Signed manifest formats this helper accepts (internal/release: Format).
FORMATS = (4,)
PRODUCT = 'shapebox'
# The companion verifier's signed manifest entry.
COMPANION = 'bin/shapebox'

def read_input(path, limit):
    p = Path(path)
    if not p.is_absolute() or str(p) != path or os.path.normpath(path) != path:
        raise ValueError('noncanonical path')
    for parent in reversed(p.parents):
        st = parent.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid not in (0, os.geteuid()) or st.st_mode & 0o022:
            raise ValueError('unsafe ancestry')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid not in (0, os.geteuid()) or st.st_mode & 0o022 or st.st_nlink != 1 or st.st_size > limit:
            raise ValueError('unsafe input')
        with os.fdopen(fd, 'rb', closefd=False) as f:
            data = f.read(limit + 1)
        if len(data) != st.st_size or len(data) > limit:
            raise ValueError('input changed')
        return data
    finally:
        os.close(fd)

def unique(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError('duplicate field')
        value[key] = item
    return value

def public_key_der(key):
    # OpenSSL can select one key from a bundle. Require one headerless
    # PUBLIC KEY block and bind its entire body to the DER OpenSSL reads.
    lines = key.replace(b'\r\n', b'\n').lstrip(b'\n').rstrip(b' \t\n').split(b'\n')
    if (len(lines) < 3 or lines[0].rstrip(b' \t') != b'-----BEGIN PUBLIC KEY-----'
            or lines[-1] != b'-----END PUBLIC KEY-----'):
        raise ValueError('single public key PEM required')
    body = b''.join(lines[1:-1]).translate(None, b' \t')
    der = base64.b64decode(body, validate=True)
    if base64.b64encode(der) != body:
        raise ValueError('invalid public key encoding')
    return der

def verify(args):
    key = read_input(args.trusted_key, 16384)
    expected_der = public_key_der(key)
    manifest = read_input(args.manifest, 65536)
    signature = read_input(args.signature, 64)
    if len(signature) != 64:
        raise ValueError('signature size')
    # OpenSSL is a separately trusted local executable, not a release artifact.
    with tempfile.TemporaryDirectory(prefix='shapebox-release-bootstrap-') as directory:
        root = Path(directory)
        for name, data in [('key.pem',key),('message',DOMAIN+manifest),('signature',signature)]:
            p = root/name
            with p.open('xb') as f:
                os.chmod(p, 0o600)
                f.write(data)
        encoded_key = subprocess.run([args.openssl,'pkey','-pubin','-in',str(root/'key.pem'),'-outform','DER'],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15)
        der = encoded_key.stdout
        if (encoded_key.returncode or der != expected_der or len(der) != 44
                or not der.startswith(bytes.fromhex('302a300506032b6570032100'))):
            raise ValueError('Ed25519 public key required')
        key_id = hashlib.sha256(der).hexdigest()
        completed = subprocess.run([args.openssl,'pkeyutl','-verify','-pubin','-inkey',str(root/'key.pem'),'-rawin','-in',str(root/'message'),'-sigfile',str(root/'signature')],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15)
        if completed.returncode:
            raise ValueError('signature refused')
    # Parse only authenticated bytes. Full format/archive policy belongs to the companion.
    m = json.loads(manifest, object_pairs_hook=unique)
    if not isinstance(m,dict) or type(m.get('format')) is not int or m.get('key_id') != key_id:
        raise ValueError('manifest key or format')
    if m['format'] not in FORMATS:
        raise ValueError('manifest format')
    if (m.get('product'),m.get('version'),m.get('os'),m.get('arch')) != (PRODUCT,args.version,'linux','amd64'):
        raise ValueError('release identity')
    entries = m.get('files')
    if not isinstance(entries,list) or not 1 <= len(entries) <= 64:
        raise ValueError('entries')
    selected = [e for e in entries if isinstance(e,dict) and e.get('path') == COMPANION]
    if len(selected) != 1:
        raise ValueError('verifier entry')
    entry = selected[0]
    if type(entry.get('size')) is not int or not 0 < entry['size'] <= 128 << 20 or entry.get('mode') != 0o755:
        raise ValueError('verifier bounds')
    companion = read_input(args.companion, 128 << 20)
    if len(companion) != entry['size'] or hashlib.sha256(companion).hexdigest() != entry.get('sha256'):
        raise ValueError('verifier mismatch')
    return {'verified':True,'companion':args.companion,'format':m['format'],'sha256':entry['sha256'],'size':entry['size'],'version':args.version,'executed':False}

def main():
    p = argparse.ArgumentParser(description=__doc__)
    for option in ('trusted-key','manifest','signature','companion','version','openssl'):
        p.add_argument('--'+option,required=True)
    args = p.parse_args()
    if not os.path.isabs(args.openssl):
        p.error('--openssl must identify an independently trusted absolute executable')
    try:
        result = verify(args)
    except Exception:
        p.exit(1,'Release bootstrap verification failed; no artifact executed.\n')
    print(json.dumps(result,sort_keys=True))

if __name__ == '__main__':
    main()
