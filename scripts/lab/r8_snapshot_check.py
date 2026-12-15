"""Check the three R8 Ubuntu InRelease downloads against reviewed content pins."""
import hashlib
import json
import subprocess
import sys

from compare_desktop import SNAPSHOT, SUITES, snapshot_pins


def probe(suite, pin):
    url = f'https://snapshot.ubuntu.com/ubuntu/{SNAPSHOT}/dists/{suite}/InRelease'
    try:
        result = subprocess.run(
            ['curl', '-q', '--silent', '--proto', '=https', '--connect-timeout', '5',
             '--max-time', '15', '--max-filesize', str(pin['bytes']),
             '--write-out', '%{http_code}', url],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=20, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return 'transport_error'
    if result.returncode:
        return 'transfer_failed'
    data, status = result.stdout[:-3], result.stdout[-3:]
    if status != b'200':
        return 'http_' + status.decode('ascii') if status.isdigit() else 'invalid_status'
    if len(data) != pin['bytes'] or hashlib.sha256(data).hexdigest() != pin['sha256']:
        return 'content_mismatch'
    return 'matched'


def main():
    try:
        pins = snapshot_pins()
    except (OSError, ValueError, KeyError, TypeError):
        print('Reviewed snapshot pins unavailable', file=sys.stderr)
        return 2
    checks = {suite: probe(suite, pins[suite + '.InRelease']) for suite in SUITES}
    print(json.dumps({'snapshot': SNAPSHOT, 'inrelease_content_only': checks}, sort_keys=True))
    return int(any(value != 'matched' for value in checks.values()))


if __name__ == '__main__':
    if len(sys.argv) != 1:
        sys.exit('usage: python3 scripts/lab/r8_snapshot_check.py')
    sys.exit(main())
