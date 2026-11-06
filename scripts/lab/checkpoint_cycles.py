#!/usr/bin/env python3
"""Serial checkpoint qualification with retained receipts and fail-fast cleanup checks."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import time
import uuid

from boot_smoke import BASE, digest, run


def resources():
    parent = Path('/sys/fs/cgroup/agents-cloud-m0')
    memory = {}
    for line in Path('/proc/meminfo').read_text().splitlines():
        key, value = line.split(':', 1)
        if key in ('MemAvailable', 'Slab', 'SUnreclaim'):
            memory[key + '_bytes'] = int(value.split()[0]) * 1024
    return {'namespaces': sorted(run('ip', 'netns', 'list').splitlines()),
            'cgroups': sorted(p.name for p in parent.iterdir() if p.is_dir()) if parent.exists() else [],
            'runs': sorted(p.name for p in (BASE / 'runs').iterdir()),
            'disk_used_bytes': shutil.disk_usage(BASE).used,
            'memory': memory}


def check_resources(before, after):
    for key in ('namespaces', 'cgroups', 'runs'):
        if after[key] != before[key]:
            raise RuntimeError('Resource inventory changed: ' + key)
    # Guest payloads must be gone; retained serial logs/receipts are expected growth.
    if after['disk_used_bytes'] - before['disk_used_bytes'] > 1024**3:
        raise RuntimeError('Disk growth exceeded 1 GiB retained-report budget')


def write_receipt(path, value):
    temporary = path.with_suffix('.tmp')
    with open(temporary, 'w') as stream:
        json.dump(value, stream, indent=2)
        stream.write('\n')
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)
    fd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--guest-agent', type=Path, required=True)
    parser.add_argument('--cycles', type=int, default=100)
    args = parser.parse_args()
    if not 1 <= args.cycles <= 100:
        parser.error('--cycles must be 1..100')
    if os.geteuid() != 0 or socket.gethostname() != 'agents-cloud-m0-01':
        raise RuntimeError('Only root on isolated M0 lab VM is allowed')
    lock = open(BASE / 'checkpoint-cycles.lock', 'a')
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    def interrupted(signum, frame):
        raise RuntimeError('Cycle runner interrupted')
    signal.signal(signal.SIGTERM, interrupted)
    harness = Path(__file__).with_name('checkpoint_smoke.py')
    inputs = [harness, Path(__file__), harness.with_name('boot_smoke.py'),
              harness.with_name('network.py'), harness.with_name('artifacts.json'),
              args.guest_agent, Path('/opt/agents-cloud-lab/lab-runtime')]
    pinned_inputs = {str(path): digest(path) for path in inputs}
    report = BASE / 'reports' / ('cycles-' + uuid.uuid4().hex[:12])
    report.mkdir(mode=0o700)
    result = {'requested_cycles': args.cycles, 'passed': False, 'cycles': [],
              'runner_sha256': digest(__file__), 'harness_sha256': digest(harness),
              'input_sha256': pinned_inputs}
    started = time.monotonic()
    receipt = report / 'result.json'
    try:
        baseline = resources()
        result['before'] = baseline
        write_receipt(receipt, result)
        for index in range(args.cycles):
            for path, expected in pinned_inputs.items():
                if digest(path) != expected:
                    raise RuntimeError('Qualification input changed: ' + path)
            check_resources(baseline, resources())
            existing = set((BASE / 'reports').glob('ck-*'))
            command = [sys.executable, str(harness), '--guest-agent', str(args.guest_agent)]
            if index:
                command.append('--skip-corruption-negatives')
            cycle = {'index': index + 1}
            result['cycles'].append(cycle)
            begin = time.monotonic()
            with open(report / ('cycle-%03d.log' % (index + 1)), 'wb') as log:
                completed = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT)
                try:
                    completed.wait(timeout=180)
                    cycle['exit_code'] = completed.returncode
                except BaseException:
                    completed.terminate()
                    try:
                        completed.wait(timeout=20)
                    except subprocess.TimeoutExpired:
                        completed.kill()
                        completed.wait(timeout=5)
                    cycle['interrupted_or_timed_out'] = True
                    raise
            cycle['seconds'] = round(time.monotonic() - begin, 6)
            created = set((BASE / 'reports').glob('ck-*')) - existing
            if len(created) != 1:
                raise RuntimeError('Expected exactly one checkpoint receipt; possible concurrent harness')
            child_report = created.pop()
            cycle['receipt'] = str(child_report / 'result.json')
            child = json.loads((child_report / 'result.json').read_text())
            cycle['phase_timings_seconds'] = child.get('phase_timings_seconds', {})
            if completed.returncode or not child.get('passed') or not child.get('cleanup_verified'):
                raise RuntimeError('Checkpoint cycle failed; stop without retry')
            for path, expected in pinned_inputs.items():
                if digest(path) != expected:
                    raise RuntimeError('Qualification input changed: ' + path)
            check_resources(baseline, resources())
            cycle['passed'] = True
            write_receipt(receipt, result)
            print(json.dumps({'cycle': index + 1, 'passed': True, 'seconds': cycle['seconds']}), flush=True)
        result['passed'] = True
    except BaseException as exc:
        result['error'] = repr(exc)
        raise
    finally:
        result['total_seconds'] = round(time.monotonic() - started, 6)
        try:
            result['after'] = resources()
            if 'before' in result:
                check_resources(result['before'], result['after'])
        except BaseException as exc:
            result['passed'] = False
            result['resource_error'] = repr(exc)
        write_receipt(receipt, result)
        print(json.dumps({'receipt': str(receipt), 'passed': result['passed']}), flush=True)
        if result.get('resource_error'):
            raise RuntimeError(result['resource_error'])


if __name__ == '__main__':
    main()
