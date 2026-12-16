"""Synthetic public receipts only. No boot, mounts or host commands."""
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import boot_smoke as smoke  # noqa: E402
import boot_summary_review as check  # noqa: E402


def sha(data):
    return hashlib.sha256(data).hexdigest()


IDENT = 'm0-0123456789abcdef'
AGENT = sha(b'agent')
ARGS = ['plain', IDENT, '0', '3.12.13']


def fixture(mode='plain'):
    staged = {name: sha((HERE / name).read_bytes())
              for name in ('boot_smoke.py', 'network.py', 'lab_identity.py', 'artifacts.json')}
    row = dict(id=IDENT, python_version=[3, 12, 13], runtime_sha256=smoke.PINS.copy(),
               busybox_sha256=smoke.BUSYBOX_SHA, harness_sha256=staged['boot_smoke.py'],
               staged_sha256=staged, passed=True, cleanup_verified=True,
               jail_and_limits_verified=True, data_disk_write_verified=True)
    config = {
        'boot-source': {'kernel_image_path': '/vmlinux',
                        'boot_args': 'console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda rw init=/init'},
        'machine-config': {'vcpu_count': 1, 'mem_size_mib': 256},
        'drives': [{'drive_id': 'root', 'path_on_host': '/root.ext4', 'is_root_device': True, 'is_read_only': False},
                   {'drive_id': 'data', 'path_on_host': '/data.ext4', 'is_root_device': False, 'is_read_only': False}],
    }
    if mode != 'plain':
        config['vsock'] = {'guest_cid': 3, 'uds_path': '/vsock.sock'}
        row.update(guest_agent_sha256=AGENT, vsock_roundtrip_verified=True)
    if mode == 'network':
        config['network-interfaces'] = [{'iface_id': 'eth0', 'guest_mac': '06:00:0a:fa:00:02', 'host_dev_name': 'tap0'}]
        row.update(network_helper_sha256=staged['network.py'], restricted_network_verified=True)
    row['prelaunch_sha256'] = {
        'vmlinux': json.loads((HERE / 'artifacts.json').read_bytes())['kernel']['sha256'],
        'config.json': sha(json.dumps(config).encode()),
        'root.ext4': sha(b'root'), 'data.ext4': sha(b'data'),
    }
    return row


class BootSummaryReview(unittest.TestCase):
    def invoke(self, row, args=ARGS, expected=1):
        raw = row if isinstance(row, bytes) else (json.dumps(row, indent=2) + '\n').encode()
        with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            self.assertEqual(check.main(args, io.BytesIO(raw)), expected)
        if expected:
            self.assertEqual(out.getvalue(), '')
            self.assertEqual(err.getvalue(), 'Boot summary refused. Preserve the private evidence.\n')
        else:
            self.assertEqual(err.getvalue(), '')
            self.assertEqual(out.getvalue(), 'Boot summary matches the supplied expectations. Disk bytes remain unverified.\n')

    def test_exact_mode_and_receipt(self):
        for mode in ('plain', 'vsock', 'network'):
            args = [mode, *ARGS[1:]] + ([] if mode == 'plain' else [AGENT])
            for recorded in ('plain', 'vsock', 'network'):
                with self.subTest(mode=mode, recorded=recorded):
                    self.invoke(fixture(recorded), args, int(mode != recorded))
            for key, value in fixture(mode).items():
                row = fixture(mode)
                del row[key]
                with self.subTest(mode=mode, missing=key):
                    self.invoke(row, args)
                if value is True:
                    for invalid in (False, 1, 'true', None):
                        self.invoke(dict(fixture(mode), **{key: invalid}), args)

    def test_independent_inputs(self):
        for args in ([], ARGS[:-1], ARGS + [AGENT], ['unknown', *ARGS[1:]],
                     ['plain', 'm0-abcdef0123456789', *ARGS[2:]],
                     ['plain', IDENT, '1', ARGS[-1]], [*ARGS[:3], '3.11.13']):
            self.invoke(fixture(), args)
        for pin in ('0' * 64, 'f' * 64, 'private', AGENT.upper()):
            self.invoke(fixture('vsock'), ['vsock', *ARGS[1:], pin])
        self.invoke(dict(fixture(), id='private'), ['plain', 'private', *ARGS[2:]])
        for version in ([3, 10, 0], [3, 12, True], [3, 12, 13.0], [], '3.12.13'):
            self.invoke(dict(fixture(), python_version=version), [*ARGS[:3], '.'.join(map(str, version))])

    def test_changed_files_and_pins(self):
        args = ['network', *ARGS[1:], AGENT]
        changed = sha(b'different')
        for field in ('busybox_sha256', 'harness_sha256', 'network_helper_sha256', 'guest_agent_sha256'):
            self.invoke(dict(fixture('network'), **{field: changed}), args)
        for field in ('staged_sha256', 'runtime_sha256', 'prelaunch_sha256'):
            row = fixture('network')
            row[field]['unexpected'] = changed
            self.invoke(row, args)
            for name in fixture('network')[field]:
                row = fixture('network')
                del row[field][name]
                self.invoke(row, args)
                row[field][name] = '0' * 64 if name.endswith('.ext4') else changed
                self.invoke(row, args)
        row = fixture()
        row['prelaunch_sha256']['data.ext4'] = row['prelaunch_sha256']['root.ext4']
        self.invoke(row)
        row = fixture('network')
        row['prelaunch_sha256']['config.json'] = fixture('vsock')['prelaunch_sha256']['config.json']
        self.invoke(row, args)

    def test_reject_raw_or_ambiguous_evidence(self):
        raw = json.dumps(fixture()).encode()
        for value in (dict(fixture(), error='private'), b'private', b'\xff', b'[]', b'[' * 1200,
                      raw + raw, raw + b' ' * check.MAX_BYTES,
                      raw.replace(b'"passed":', b'"passed": true, "passed":'),
                      raw.replace(b'"root.ext4":', b'"root.ext4": "private", "root.ext4":')):
            self.invoke(value)


if __name__ == '__main__':
    unittest.main()
