#!/usr/bin/env python3
"""Inspect the isolated lab and test durable plans; never apply installation."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import stat
import subprocess
import time

BASE = Path('/opt/agents-cloud-lab')
VMCTL = BASE / 'installer-bin/vmctl'
RUNTIME = BASE / 'release-v1.16.0-x86_64'
DATA = Path('/var/lib/agents-cloud')


def require(value, message):
    if not value:
        raise RuntimeError(message)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def command(*args):
    result = subprocess.run(args, capture_output=True, timeout=40)
    return result.returncode, result.stdout


def baseline():
    # Exclude changing resource counters; compare the configuration we must preserve.
    result = {'mounts': Path('/proc/self/mountinfo').read_text(),
              'data_entries': sorted(p.name for p in DATA.iterdir()),
              'sysctls': {p: Path('/proc/sys/' + p).read_text() for p in (
                  'net/ipv4/ip_forward', 'net/ipv6/conf/all/forwarding', 'vm/overcommit_memory')}}
    for name, args in {'routes': ('ip', '-j', 'route', 'show', 'table', 'all'),
                       'enabled_units': ('systemctl', 'list-unit-files', '--state=enabled', '--no-legend', '--no-pager')}.items():
        code, output = command(*args)
        require(code == 0, 'Cannot capture preservation baseline')
        result[name] = output.decode()
    return result


def main():
    require(os.geteuid() == 0 and socket.gethostname() == 'agents-cloud-m0-01', 'Wrong host or user')
    ident = 'installer-preflight-' + secrets.token_hex(6)
    work = BASE / ident
    report = DATA / 'reports' / ident
    work.mkdir(mode=0o700)
    report.mkdir(mode=0o700)
    started = time.monotonic()
    result = {'id': ident, 'passed': False, 'scope': 'read-only host observation plus explicit private plan output; no apply or Ready qualification',
              'harness_sha256': sha(Path(__file__)), 'vmctl_sha256': sha(VMCTL)}
    try:
        artifacts = []
        for kind, path in [('node-agent', BASE / 'node-rotation-bin/node-agent'),
                           ('firecracker', RUNTIME / 'firecracker-v1.16.0-x86_64'),
                           ('jailer', RUNTIME / 'jailer-v1.16.0-x86_64')]:
            artifacts.append({'kind': kind, 'path': str(path), 'sha256': sha(path)})
        cfg = {'data_dir': str(DATA), 'artifacts': artifacts,
               'min_memory_bytes': 1024**3, 'min_disk_bytes': 4 * 1024**3}
        config = work / 'config.json'
        config.write_text(json.dumps(cfg))
        config.chmod(0o600)
        before = baseline()
        code, output = command(str(VMCTL), 'node', 'install', '--preflight', '--config', str(config))
        snapshot = json.loads(output)
        require(code in (0, 1), 'Unexpected preflight exit')
        result['preflight_exit_code'] = code
        result['snapshot'] = snapshot
        plan_path = work / 'plan.json'
        code, output = command(str(VMCTL), 'node', 'install', '--plan', '--config', str(config), '--output', str(plan_path))
        proposed = json.loads(output)
        require(plan_path.is_file() and json.loads(plan_path.read_text()) == proposed, 'Plan output mismatch')
        require(stat.S_IMODE(plan_path.stat().st_mode) == 0o600, 'Plan not private')
        result['plan_exit_code'] = code
        result['plan'] = proposed
        plan_hash = sha(plan_path)
        repeat, _ = command(str(VMCTL), 'node', 'install', '--plan', '--config', str(config), '--output', str(plan_path))
        require(repeat != 0 and sha(plan_path) == plan_hash, 'Existing plan overwritten')
        result['existing_plan_preserved'] = True
        cfg['artifacts'][0]['sha256'] = '0' * 64
        config.write_text(json.dumps(cfg))
        code, output = command(str(VMCTL), 'node', 'install', '--preflight', '--config', str(config))
        require(code != 0, 'Mismatched artifact accepted')
        result['mismatched_artifact_rejected'] = True
        result['mismatch_snapshot'] = json.loads(output)
        require(any(f['code'] == 'artifact.node-agent' and f['status'] == 'Blocked' and
                    'digest mismatch' in f['detail'] for f in result['mismatch_snapshot']['findings']),
                'Artifact mismatch did not produce its specific blocked finding')
        result['preservation_verified'] = baseline() == before
        require(result['preservation_verified'], 'Host configuration changed during preflight')
        result['passed'] = True
    except BaseException as error:
        result['error'] = str(error)
        raise
    finally:
        shutil.rmtree(work)
        result['cleanup_verified'] = not work.exists()
        result['total_seconds'] = round(time.monotonic() - started, 6)
        (report / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
        print(json.dumps({'id': ident, 'passed': result['passed'], 'cleanup_verified': result['cleanup_verified']}), flush=True)


if __name__ == '__main__':
    main()
