# CKP-22 G2 candidate. MUTATING. Offline review only pending independent pins.
# One phase per composed payload. Never retry after an ambiguous result.
set -eu
umask 077
exec /usr/bin/python3 -IB - "$RUN" "$MODE" "$NODE" "$DATA" "$BOOT_ID" \
    "$PLAN_SHA" "$SHAPEBOX_CLI_SHA" "$STACK_SHA" "$LAB_CONFIRM" <<'PY'
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

CLI = Path('/opt/shapebox/bin/shapebox')
PLAN = Path('/root/service-plan.json')
NODE_FILE = Path('/etc/shapebox-input/node.json')
ROOT = Path('/')
AGENT = 61002
HEX = r'[0-9a-f]{64}'
STACK_KEYS = ('version', 'architecture', 'host_id_sha256', 'kernel', 'cpu_fingerprint_sha256', 'firecracker_sha256',
              'jailer_sha256')
MODES = ('arm', 'unchanged', 'disarm', 'rearm')


def require(ok):
    if not ok:
        raise ValueError('check failed')


def unique(pairs):
    result = dict(pairs)
    require(len(pairs) == len(result))
    return result


def document(raw, limit=4096):
    require(len(raw) <= limit)
    try:
        value = json.loads(raw.decode('utf-8'), object_pairs_hook=unique,
                           parse_constant=lambda _: require(False))
    except RecursionError:
        raise ValueError('nested input') from None
    require(type(value) is dict)
    return value


def version(obj):
    require(type(obj.get('version')) is int and obj['version'] == 1)


def check_plan(plan_raw, node_raw, plan_sha, node, data):
    require(hashlib.sha256(plan_raw).hexdigest() == plan_sha)
    plan = document(plan_raw, 16384)
    version(plan)
    require(plan.get('automatic_qualification') is True)
    require(data in ('/var/lib/shapebox', '/var/lib/agents-cloud'))
    require(re.fullmatch(r'[0-9a-f]{32}', node))
    require(type(plan.get('config')) is dict)
    installer = plan['config'].get('installer')
    require(type(installer) is dict and installer.get('data_dir') == data
            and installer.get('node_config_file') == str(NODE_FILE))
    require(plan.get('node_config') == dict(path=str(NODE_FILE), sha256=hashlib.sha256(node_raw).hexdigest()))
    cfg = document(node_raw, 16384)
    require(cfg.get('expected_node_id') == node and cfg.get('auto_qualification') is True
            and cfg.get('state_directory') == data + '/service-agent')


def timestamp(value):
    require(isinstance(value, str) and re.fullmatch(r'[2-9][0-9]{3}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z', value))
    datetime.datetime.strptime(value, '%Y-%m-%dT%H:%M:%SZ')
    return value


def receipt(raw, mode, stack, data, prior_time):
    result = document(raw)
    version(result)
    require(mode in MODES and re.fullmatch(HEX, stack))
    require(data in ('/var/lib/shapebox', '/var/lib/agents-cloud'))
    expected = dict(version=1, baseline_path=data + '/service-agent/host-stack-baseline.json',
                    changed_fields=[], stack_sha256=stack, status='armed')
    if mode in ('arm', 'rearm'):
        require(prior_time is None)
        expected['sanctioned_at'] = timestamp(result.get('sanctioned_at'))
    else:
        expected.update(previous_stack_sha256=stack, sanctioned_at=timestamp(prior_time), status='unchanged')
        if mode == 'disarm':
            expected.update(status='disarmed', sanctioned_at='0001-01-01T00:00:00Z', stack_sha256='')
    require(result == expected)
    return result


def trusted(directory):
    for path in (directory, *directory.parents):
        if path != ROOT and ROOT not in path.parents:
            break
        st = path.lstat()
        require(stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022)


def read(path, limit, uid=0):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
        st = os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == uid)
        if uid == AGENT:
            require(st.st_gid == AGENT and stat.S_IMODE(st.st_mode) == 0o400)
        else:
            require(stat.S_IMODE(st.st_mode) in (0o400, 0o600))
        raw = f.read(limit + 1)
        require(len(raw) == st.st_size <= limit)
        return raw


# Keep the standalone payload aligned with ckp22-observe.sh and internal/hoststack.
def go_json_string(s):
    # encoding/json: HTML-safe escapes and U+2028/U+2029; otherwise as Python with ensure_ascii=False.
    out = json.dumps(s, ensure_ascii=False)
    for a, b in (('<', '\\u003c'), ('>', '\\u003e'), ('&', '\\u0026'), (chr(0x2028), '\\u2028'), (chr(0x2029), '\\u2029')):
        out = out.replace(a, b)
    return out


def stack_sha256(s):
    # internal/hoststack Stack.SHA256: json.Marshal of the struct (field order fixed), domain-separated.
    body = '{"version":%d,%s}' % (s['version'], ','.join('%s:%s' % (go_json_string(k), go_json_string(s[k])) for k in STACK_KEYS[1:]))
    return hashlib.sha256(b'agents-cloud-host-stack-v1\n' + body.encode('utf-8')).hexdigest()


def bounded_text(s, n):
    return (isinstance(s, str) and s != '' and len(s.encode('utf-8')) <= n and s.strip() == s
            and not any(ord(c) < 0x20 or 0x7f <= ord(c) <= 0x9f for c in s))


def baseline(data, stack, present):
    state = ROOT / data[1:] / 'service-agent'
    trusted(state.parent)
    st = state.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid == st.st_gid == AGENT and stat.S_IMODE(st.st_mode) == 0o700)
    path = state / 'host-stack-baseline.json'
    if not present:
        try:
            path.lstat()
        except FileNotFoundError:
            return None
        raise ValueError('unexpected baseline')
    b = document(read(path, 4096, AGENT))
    version(b)
    require(set(b) == {'version', 'source', 'stack', 'stack_sha256', 'sanctioned_at'})
    require(b['source'] == 'vmctl-node-host-stack-sanction' and b['stack_sha256'] == stack)
    s = b['stack']
    require(type(s) is dict and set(s) == set(STACK_KEYS))
    version(s)
    require(s['architecture'] == 'amd64' and bounded_text(s['kernel'], 512))
    require(all(re.fullmatch(HEX, s[k]) for k in STACK_KEYS if k.endswith('_sha256')))
    require(stack_sha256(s) == stack)
    return timestamp(b['sanctioned_at'])


def check_cli(pin):
    with os.fdopen(os.open(ROOT / CLI.relative_to('/'), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
        st = os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and st.st_nlink == 1
                and stat.S_IMODE(st.st_mode) in (0o755, 0o555, 0o700, 0o500))
        digest = hashlib.sha256()
        for block in iter(lambda: f.read(65536), b''):
            digest.update(block)
        require(digest.hexdigest() == pin)


def main(args):
    run, mode, node, data, boot, plan_sha, cli_sha, stack, confirm = args
    require(re.fullmatch(r'ckp22-20[0-9]{6}-[a-z0-9]{1,12}', run) and mode in MODES)
    require(confirm == '--lab-confirm=' + ':'.join((mode, node, run)))
    require(all(re.fullmatch(HEX, value) for value in (plan_sha, cli_sha, stack)))
    require(re.fullmatch(r'[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}', boot))
    require(os.geteuid() == 0 and (ROOT / 'etc/hostname').read_bytes() == b'agents-cloud-m0-02\n')
    require((ROOT / 'sys/class/dmi/id/product_uuid').read_bytes().lower() == b'cb9d447f-5fc1-4e42-9358-4db0d7925d83\n')
    require((ROOT / 'proc/sys/kernel/random/boot_id').read_bytes() == (boot + '\n').encode())
    cli, plan, config = (ROOT / p.relative_to('/') for p in (CLI, PLAN, NODE_FILE))
    for path in (cli, plan, config):
        trusted(path.parent)
    check_cli(cli_sha)
    check_plan(read(plan, 16384), read(config, 16384), plan_sha, node, data)
    prior = baseline(data, stack, mode in ('unchanged', 'disarm'))
    # A persistent marker survives the K reboot and uncertain CLI outcomes.
    marker = plan.parent / (run + '-' + mode + '.attempt')
    with marker.open('xb') as f:
        f.write((confirm + '\n').encode())
        f.flush()
        os.fsync(f.fileno())
    fd = os.open(plan.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    command = [str(cli), 'node', 'host-stack-sanction', '--plan', str(plan)]
    status = dict(arm='armed', rearm='armed', unchanged='unchanged', disarm='disarmed')[mode]
    command.extend(['--expect-status', status, '--expect-stack-sha256', stack])
    if mode == 'disarm':
        command.append('--disarm')
    try:
        result = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, env={}, timeout=200)
        require(result.returncode == 0 and not result.stderr)
        checked = receipt(result.stdout, mode, stack, data, prior)
        after = baseline(data, stack, mode != 'disarm')
        require(after == (None if mode == 'disarm' else checked['sanctioned_at']))
        print(json.dumps(dict(run=run, mode=mode, node=node, boot_id=boot, plan_file_sha256=plan_sha,
                              receipt=checked)), flush=True)
    except Exception:
        sys.exit('inconclusive after attempt, do not retry')


if __name__ == '__main__':
    try:
        main(sys.argv[1:])
    except Exception:
        print('refused before dispatch', file=sys.stderr)
        sys.exit(2)
PY
