#!/usr/bin/env python3
"""Mac side: redeem the CP bootstrap token once over the owned tunnel.

Makes the same POST /v1/bootstrap call as the setup form (coordinator decision 3
of the lab02 installation review). Reads the token and the administrator
password only from owner-only 0600 files, verifies TLS against the supplied
server CA only, and prints only non-secret metadata (status, user, expiry,
relay flags). One request, no retry: a failure leaves the token as the CP left
it (inspect, then use only the documented `vmctl bootstrap --renew-expired`).
The request ignores every proxy setting (environment and macOS system proxies):
it goes only to the tunnel's loopback origin. The secret files are opened with
O_NOFOLLOW and must be the same file that was checked.

Usage (Python with TLS 1.3, e.g. uv python3.12, in isolated mode; the Xcode 3.9
LibreSSL build cannot reach the CP):
  python3.12 -I bootstrap_redeem.py TOKEN_FILE PASSWORD_FILE CA_FILE EMAIL PROJECT
Exit: 0 redeemed (HTTP 200), 2 refused before or by the request.
"""
import json
import os
import re
import ssl
import stat
import sys
import urllib.error
import urllib.request

ORIGIN = 'https://127.0.0.1:18443'
EMAIL = re.compile(r'[a-z0-9][a-z0-9.+-]{0,63}@[a-z0-9.-]{1,128}')
PROJECT = re.compile(r'[a-z0-9][a-z0-9-]{0,62}')


class Refused(Exception):
    pass


def private_file(path):
    info = os.lstat(path)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600:
        raise Refused('%s must be an owner-only 0600 regular file' % path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd) as stream:
        opened = os.fstat(stream.fileno())
        if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino) or not stat.S_ISREG(opened.st_mode):
            raise Refused('%s changed while it was opened' % path)
        return stream.read(65536)


def request(token_file, password_file, ca_file, email, project):
    if not ssl.HAS_TLSv1_3:
        raise Refused('this Python has no TLS 1.3 (use uv python3.12)')
    if not os.path.isabs(ca_file) or not os.path.isfile(ca_file):
        raise Refused('CA file must be an absolute path to the server CA')
    if not EMAIL.fullmatch(email) or not PROJECT.fullmatch(project):
        raise Refused('email or project name malformed')
    token = private_file(token_file).strip()
    password = private_file(password_file).rstrip('\n')
    if not token or len(password) < 12:
        raise Refused('token empty or password shorter than 12 characters')
    body = json.dumps({'token': token, 'email': email, 'password': password, 'project': project}).encode()
    del token, password
    req = urllib.request.Request(ORIGIN + '/v1/bootstrap', data=body, method='POST',
                                 headers={'Origin': ORIGIN, 'Content-Type': 'application/json'})
    return req, ssl.create_default_context(cafile=ca_file)


def opener(context):
    """Direct HTTPS only: an empty ProxyHandler disables environment and system proxies."""
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context))


def isolated():
    return bool(sys.flags.isolated)


def main(argv):
    if not isolated():
        print(json.dumps({'refused': 'run with python3 -I (isolated mode)'}))
        return 2
    if len(argv) != 5:
        print(json.dumps({'refused': 'usage: TOKEN_FILE PASSWORD_FILE CA_FILE EMAIL PROJECT'}))
        return 2
    try:
        req, context = request(*argv)
    except (Refused, OSError) as error:
        print(json.dumps({'refused': str(error)}))
        return 2
    try:
        with opener(context).open(req, timeout=60) as response:
            out = json.loads(response.read())
            out.pop('csrf', None)
            print(json.dumps({'status': response.status, 'user': out.get('user'), 'expires_at': out.get('expires_at'),
                              'relays': {k: out.get(k) for k in out if k.endswith('_enabled')}}, sort_keys=True))
            return 0 if response.status == 200 else 2
    except urllib.error.HTTPError as error:
        print(json.dumps({'status': error.code, 'error': error.read()[:200].decode(errors='replace')}))
        return 2
    except OSError as error:
        print(json.dumps({'refused': 'request failed before an answer: %s' % type(error).__name__}))
        return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
