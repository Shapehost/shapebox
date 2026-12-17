"""Offline comparison of one sanitized M0 boot summary with a reviewed checkout.

Run in the independently verified source revision used for staging:
  python3 -IB scripts/lab/boot_summary_review.py MODE RUN_ID EXIT_STATUS PYTHON_VERSION [AGENT_SHA256] <summary.json

MODE is plain, vsock or network. Supply the guest agent pin for the latter
two. Use the private run ledger for all arguments, including the three-part
Python version and process exit status. Never feed serial.log or result.json.
This compares claims only. It cannot authenticate a host, check the actual
prelaunch disk bytes, prove what Python loaded or authorize publication.
"""
import hashlib
import json
from pathlib import Path
import re
import sys


HERE = Path(__file__).resolve().parent
STAGED = ('boot_smoke.py', 'lab_identity.py', 'network.py', 'artifacts.json')
MAX_BYTES = 8192
# Independent runtime expectations for the reviewed v1.16.0 smoke profile.
RUNTIME = {
    'firecracker-v1.16.0-x86_64': '9b15fcdc63f95262c40c9eacfb510fca4353b567dd7624086f759982158efa61',
    'jailer-v1.16.0-x86_64': '86314fcb7754e21ab7c05704188985932c3688b2fe27976b1de4434373d8fc33',
}
BUSYBOX = 'dbac288c29ba568459550a2da9e7ae0ded6b1fc728ee9fad3044c44e62d6ac14'


def require(ok):
    if not ok:
        raise ValueError('inconsistent smoke evidence')


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def valid_pin(value):
    return isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value) and value != '0' * 64


def config_pin(mode):
    # The producer hashes json.dumps with default spacing and insertion order.
    config = {
        'boot-source': {'kernel_image_path': '/vmlinux',
                        'boot_args': 'console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda rw init=/init'},
        'machine-config': {'vcpu_count': 1, 'mem_size_mib': 256},
        'drives': [{'drive_id': name, 'path_on_host': '/' + name + '.ext4',
                    'is_root_device': name == 'root', 'is_read_only': False}
                   for name in ('root', 'data')],
    }
    if mode != 'plain':
        config['vsock'] = {'guest_cid': 3, 'uds_path': '/vsock.sock'}
    if mode == 'network':
        config['network-interfaces'] = [{'iface_id': 'eth0', 'guest_mac': '06:00:0a:fa:00:02',
                                         'host_dev_name': 'tap0'}]
    return digest(json.dumps(config).encode('ascii'))


def review(args, raw):
    require(len(args) in (4, 5))
    mode, ident, status, version = args[:4]
    require(mode in ('plain', 'vsock', 'network') and status == '0')
    require(len(args) == (4 if mode == 'plain' else 5))
    require(re.fullmatch('m0-[0-9a-f]{16}', ident))
    require(len(raw) <= MAX_BYTES)
    summary = json.loads(raw.decode('utf-8'), object_pairs_hook=unique)
    require(type(summary) is dict)
    python = summary.get('python_version')
    require(type(python) is list and len(python) == 3)
    require(all(type(n) is int and 0 <= n <= 255 for n in python))
    require(python[0] == 3 and python[1] >= 11 and '.'.join(map(str, python)) == version)

    files = {name: (HERE / name).read_bytes() for name in STAGED}
    staged = {name: digest(data) for name, data in files.items()}
    kernel = json.loads(files['artifacts.json'], object_pairs_hook=unique)['kernel']['sha256']
    require(valid_pin(kernel))
    launch = summary.get('prelaunch_sha256')
    require(type(launch) is dict and set(launch) == {'root.ext4', 'data.ext4', 'vmlinux', 'config.json'})
    require(all(valid_pin(value) for value in launch.values()) and len(set(launch.values())) == 4)
    require(launch['vmlinux'] == kernel and launch['config.json'] == config_pin(mode))

    pins = dict(id=ident, harness_sha256=staged['boot_smoke.py'], staged_sha256=staged,
                runtime_sha256=RUNTIME, busybox_sha256=BUSYBOX)
    flags = {'passed', 'cleanup_verified', 'jail_and_limits_verified', 'data_disk_write_verified'}
    if mode != 'plain':
        require(valid_pin(args[4]))
        pins['guest_agent_sha256'] = args[4]
        flags.add('vsock_roundtrip_verified')
    if mode == 'network':
        pins['network_helper_sha256'] = staged['network.py']
        flags.add('restricted_network_verified')
    require(set(summary) == set(pins) | flags | {'python_version', 'prelaunch_sha256'})
    require(all(summary[key] == expected for key, expected in pins.items()))
    require(all(summary[key] is True for key in flags))


def main(args, stream):
    try:
        review(args, stream.read(MAX_BYTES + 1))
    except (ValueError, KeyError, TypeError, RecursionError, OSError):
        print('Boot summary refused. Preserve the private evidence.', file=sys.stderr)
        return 1
    print('Boot summary matches the supplied expectations. Disk bytes remain unverified.')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:], sys.stdin.buffer))
