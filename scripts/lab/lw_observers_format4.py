"""Offline derivation of three read-only lab02 observers. Print digests only."""

import hashlib
from pathlib import Path
import sys

LAB = Path(__file__).resolve().parent
sys.path.insert(0, str(LAB))
from review_format4_payloads import ROOT, service_names  # noqa: E402

OPS = 'lw4-ops10-observe.sh'
NET = 'lw6-net-observe.sh'
MEM = 'lw7-observe.sh'
SOURCES = {
    OPS: '6eaebdd48ee7d4034e32b83fe6fbd34c3add2b7a7db6b8806927d74b1fa58054',
    NET: 'e0c103e28a6b356b5557deb63deafc78e35e39fe9320933aff89d869373b0479',
    MEM: '7458610232a90624424c68b0cfab3fcb3cc8dff6aba25cdcd2e53838178147bb',
}
HELPER = 'shapebox-helper.service'
NODE = 'shapebox-node.service'
CONFIG = '/etc/shapebox-services'


def derive(name, source):
    if name not in SOURCES or hashlib.sha256(source).hexdigest() != SOURCES[name]:
        raise ValueError('unreviewed observer')
    old = {now: before for before, now in service_names(ROOT).items()}
    text = source.decode('utf-8')

    def replace(before, after, count=1):
        nonlocal text
        if text.count(before) != count:
            raise ValueError('unexpected observer layout')
        text = text.replace(before, after)

    if name == OPS:
        replace(old[HELPER], HELPER, 2)
        # Keep both scrapes on the literal loopback origin, including on 3xx.
        replace('    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))',
                '''    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args):
            return None
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())''')
        replace('    h2 = host()', """    h2 = host()
    if h1['helper_pid'] != h2['helper_pid']:
        raise OSError('helper changed between samples')""")
        # Prometheus permits NaN and infinities. Preserve unknown readings as
        # JSON null and never let positive infinity satisfy a positive gauge.
        replace("            out[m.group(1) + (m.group(2) or '')] = float(m.group(3))",
                """            value = float(m.group(3))
            out[m.group(1) + (m.group(2) or '')] = value if math.isfinite(value) else None""")
        replace('        if x is None:', '        if series not in b:')
        replace('        elif math.isnan(x):', '        elif x is None:')
        replace('json.dumps(doc, sort_keys=True', 'json.dumps(doc, allow_nan=False, sort_keys=True')
    elif name == NET:
        replace(old[CONFIG], CONFIG)
        # Refuse a link back to a profile from another installation.
        replace("    with open(profile_path, 'rb') as f:",
                """    fd = os.open(profile_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= 1 << 20:
            raise ValueError('invalid profile')""")
        # Bound reads on the opened descriptor. A prefix cannot attest a claim.
        replace('os.open(path, os.O_RDONLY | os.O_NOFOLLOW)',
                'os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)')
        replace('            raw = os.read(fd, 1 << 16)', """            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= 1 << 16:
                raise ValueError('invalid claim')
            raw = os.read(fd, (1 << 16) + 1)
            if len(raw) != info.st_size:
                raise ValueError('incomplete claim')
        except (OSError, ValueError) as e:
            problems.append('claim %s%s: %s' % (cid, suffix, type(e).__name__))
            return None""")
    elif name == MEM:
        replace(old[HELPER], HELPER, 3)
        replace(old[NODE], NODE)
        # A failed or restarting service is observable. A missing unit is not.
        replace('def show(unit, props):', """def show(unit, props):
    props = ('LoadState',) + props""")
        replace('    return got', """    if got.get('LoadState') != 'loaded' or any(not got.get(k) for k in props):
        problems.append('incomplete unit observation: ' + unit)
    return got""")
        # Avoid buffering unbounded journals during a memory-pressure drill.
        # Apply one deadline to the pipe reads and child exit, and reap only
        # the observer's own command on overflow or timeout.
        replace('        r = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=TIMEOUT_S)',
                """        import select
        limit = 8 << 20
        data = bytearray()
        deadline = time.monotonic() + TIMEOUT_S
        with subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL) as r:
            try:
                while True:
                    left = deadline - time.monotonic()
                    if left <= 0 or not select.select([r.stdout], [], [], left)[0]:
                        raise TimeoutError()
                    chunk = os.read(r.stdout.fileno(), min(65536, limit + 1 - len(data)))
                    if not chunk:
                        break
                    data.extend(chunk)
                    if len(data) > limit:
                        problems.append(label + ': output over 8 MiB')
                        return None
                r.wait(timeout=max(0, deadline - time.monotonic()))
            finally:
                if r.poll() is None:
                    r.kill()""")
        replace('return r.stdout[:8 << 20].decode', 'return data.decode')
    return text.encode('utf-8')


def candidates():
    return {name: derive(name, (LAB / 'lw_lab02' / name).read_bytes()) for name in SOURCES}


if __name__ == '__main__':
    for filename, candidate in candidates().items():
        print(filename, hashlib.sha256(candidate).hexdigest())
