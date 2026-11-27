#!/usr/bin/env python3
"""The LW7 guest memory fill (docs/runbooks/lw7-oom-drill.md B.1, C.1): prints the
exec-job JSON for `vmctl user exec-job-start --command-stdin` (docs/operator/guest-exec-jobs.md).

Run on the Mac (Python 3.9, standard library only, `python3 -I`):
  lw7_guest_fill.py fill --fill-mib F --memory-mib M > fill.json
  lw7_guest_fill.py release > release.json

`fill` mounts an explicit tmpfs of F MiB at /run/lw7 in the guest (the guest's
/dev/shm is capped at half of guest RAM by default) and writes F MiB of
/dev/urandom into it (so the host cannot share zero pages). The memory stays
held after the job ends, until `release` unmounts it. F must be 64..90 % of the
template's MemoryMiB M (the runbook asks for about 80 %). The fill refuses to
run when /run/lw7 is already mounted, so a resent job never mounts twice.
It only prints JSON; it sends nothing.
"""
import argparse
import json
import sys

MOUNT = '/run/lw7'
ENV = ['PATH=/usr/sbin:/usr/bin:/sbin:/bin']


def fill_job(fill_mib, memory_mib):
    if not 64 <= memory_mib <= 1 << 20:
        raise ValueError('--memory-mib must be 64..1048576')
    if not 64 <= fill_mib <= memory_mib * 9 // 10:
        raise ValueError('--fill-mib must be 64..90%% of --memory-mib (at most %d)' % (memory_mib * 9 // 10))
    script = ('set -eu; if grep -q " %(m)s " /proc/mounts; then echo "refused: %(m)s already mounted"; exit 2; fi; '
              'mkdir -p %(m)s; mount -t tmpfs -o size=%(f)dm lw7 %(m)s; '
              'dd if=/dev/urandom of=%(m)s/fill bs=1M count=%(f)d 2>&1 | tail -n 1; '
              'grep -E "^(MemTotal|MemAvailable|Shmem):" /proc/meminfo; echo "filled_mib=%(f)d"') % {'m': MOUNT, 'f': fill_mib}
    return {'argv': ['/bin/busybox', 'sh', '-c', script], 'env': ENV, 'cwd': '/', 'max_runtime_ms': 600000, 'tail_bytes': 4096}


def release_job():
    script = ('set -eu; if grep -q " %(m)s " /proc/mounts; then umount %(m)s; echo released; else echo not_mounted; fi; '
              'grep -E "^(MemAvailable|Shmem):" /proc/meminfo') % {'m': MOUNT}
    return {'argv': ['/bin/busybox', 'sh', '-c', script], 'env': ENV, 'cwd': '/', 'max_runtime_ms': 60000, 'tail_bytes': 4096}


def main(argv):
    p = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    sub = p.add_subparsers(dest='cmd', required=True)
    f = sub.add_parser('fill')
    f.add_argument('--fill-mib', type=int, required=True)
    f.add_argument('--memory-mib', type=int, required=True)
    sub.add_parser('release')
    a = p.parse_args(argv)
    try:
        job = fill_job(a.fill_mib, a.memory_mib) if a.cmd == 'fill' else release_job()
    except ValueError as e:
        print('refused: %s' % e, file=sys.stderr)
        return 2
    print(json.dumps(job, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
