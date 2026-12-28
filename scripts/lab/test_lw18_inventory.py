"""Synthetic data only. No live probe or system command."""
import contextlib
import copy
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import lw18_inventory as inv


class InventoryTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.packages = {name: ['1.0', 'amd64'] for name in
                         ('linux-image-6.8.0-1-generic', 'linux-modules-6.8.0-1-generic',
                          'linux-firmware', 'intel-microcode')}
        hashes = {}
        for file in [name + '.deb' for name in self.packages] + ['os.img', 'bios.bin']:
            (self.directory / file).write_bytes(file.encode())
            hashes[file] = inv.sha(file.encode())
        self.disk = dict(name='nvme1n1', kname='nvme1n1', type='disk', mountpoints=[None], size=500_000_000_000,
                         rota=False, ro=False, serial='serial', model='ssd', rev='v1', tran='nvme',
                         fstype=None, pttype=None, **{'maj:min': '259:1'})
        self.osdisk = dict(name='sda', type='disk', mountpoints=['/'], serial='os', **{'maj:min': '8:0'})
        host = dict(hostname='fixture', uuid='01234567-aaaa-bbbb-cccc-123456789abc',
                    boot='01234567-aaaa-bbbb-cccc-123456789abd', serial='serial', release='6.8.0-1-generic',
                    kernel_sha256='1'*64, cmdline_sha256='2'*64, bios_vendor='vendor', bios_version='1',
                    firmware_rev='v1', microcode='0x49')
        labs = patch.dict(inv.lab_identity.LABS, {'fixture': host['uuid']}, clear=True)
        labs.start()
        self.addCleanup(labs.stop)
        self.pins = dict(host=dict(host, pci_vendor='0x144d', model='ssd', disk_bytes=str(self.disk['size'])),
                         artifacts=hashes, packages=self.packages)
        self.raw = dict(host, arch='x86_64', disk='nvme1n1', dev='259:1', transport='pcie', model='ssd',
                        sectors='976562500', pci_vendor='0x144d', cgroup='cgroup2', memory='MemTotal: 1024000 kB', product='server', build='build',
                        bios_date='01/01/2026', os='ID=ubuntu\nVERSION_ID="24.04"\n',
                        topology=json.dumps({'lscpu': [
                            {'field': 'Architecture:', 'data': 'x86_64'},
                            {'field': 'Socket(s):', 'data': '1'},
                            {'field': 'Core(s) per socket:', 'data': '1'},
                            {'field': 'Thread(s) per core:', 'data': '1'},
                            {'field': 'NUMA node(s):', 'data': '1'}]}),
                        cpu='processor: 0\nvendor_id: GenuineIntel\ncpu family: 6\nmodel: 1\nmodel name: Xeon\n'
                            'stepping: 2\nmicrocode: 0x49\nflags: vmx sse\nbugs: bug_a bug_b\n'
                            'address sizes: 46 bits physical, 48 bits virtual',
                        packages=''.join(f'{name}\t1.0\tamd64\tinstall ok installed\n' for name in self.packages),
                        blocks=json.dumps(dict(blockdevices=[self.osdisk, self.disk])))

    def verify(self, raw):
        return inv.verify(inv.receipt(raw), self.pins, self.directory)

    def test_boot_review_reports_only_marker_and_inventory_binding(self):
        for line, marker in [(b'private root=value no-kvmapf\n', True),
                             (b'private "no_kvmapf" quiet', True),
                             (b'private arg=no-kvmapf-test', True),
                             (b'private quiet\n', False)]:
            data = json.dumps(inv.receipt(self.raw | {'cmdline_sha256': inv.sha(line)})).encode()
            path = self.directory / 'inventory.json'
            path.write_bytes(data)
            files = {'/proc/cmdline': line, inv.FILES['boot']: self.raw['boot'].encode()}
            with (self.subTest(line=line), patch.object(inv.lab_identity, 'require_lab', return_value='fixture'),
                  patch.object(inv, 'read', side_effect=lambda name: data if name == path else files[name])):
                result = inv.boot_review(path, inv.sha(data))
                self.assertEqual(result, dict(scope='boot-marker-only', inventory_sha256=inv.sha(data),
                                              no_kvmapf_marker=marker, admission=False))
                with self.assertRaisesRegex(ValueError, 'external digest'):
                    inv.boot_review(path, '0' * 64)

    def test_boot_review_cli_requires_private_output_and_isolation(self):
        for mode, pins in [('boot-review', ['a' * 64]), ('boot-template-review', ['a' * 64, 'b' * 64])]:
            args = ['lw18_inventory.py', mode, 'inventory.json', *pins]
            for isolated, no_bytecode, terminal in [(False, True, False), (True, False, False),
                                                      (True, True, True), (True, True, False)]:
                output = io.StringIO()
                with (self.subTest(mode=mode, isolated=isolated, no_bytecode=no_bytecode, terminal=terminal),
                      patch.object(inv.sys, 'argv', args), patch.object(inv.sys, 'flags', isolated=isolated),
                      patch.object(inv.sys, 'dont_write_bytecode', no_bytecode),
                      contextlib.redirect_stdout(output), patch.object(output, 'isatty', return_value=terminal),
                      patch.object(inv, mode.replace('-', '_'), return_value={'admission': False}) as review):
                    if isolated and no_bytecode and not terminal:
                        inv.main()
                        review.assert_called_once_with(*args[2:])
                        self.assertEqual(json.loads(output.getvalue()), {'admission': False})
                    else:
                        with self.assertRaisesRegex(ValueError, 'private output'):
                            inv.main()
                        review.assert_not_called()
                        self.assertFalse(output.getvalue())

    def test_boot_review_refuses_drift_and_unreviewed_host(self):
        line = b'private boot args'
        data = json.dumps(inv.receipt(self.raw | {'cmdline_sha256': inv.sha(line)})).encode()
        boot = self.raw['boot'].encode()
        for hosts, readings in [
                (['other'], []), (['fixture', 'other'], [boot, line, boot]),
                (['fixture'], [b'new-boot']), (['fixture'], [boot, line + b' changed']),
                (['fixture'], [boot, line, b'new-boot'])]:
            with (self.subTest(hosts=hosts, readings=readings),
                  patch.object(inv.lab_identity, 'require_lab', side_effect=hosts),
                  patch.object(inv, 'read', side_effect=[data, *readings]),
                  self.assertRaises(ValueError)):
                inv.boot_review(self.directory / 'inventory.json', inv.sha(data))

    ROOT_UUID = 'deadbeef-1234-4567-89ab-0123456789ab'
    OTHER_ROOT = 'ace01234-1234-4567-89ab-0123456789ab'

    def template_review(self, line, template, *, mounted=None, hosts=None, boots=None, recorded=None, pin=None):
        data = json.dumps(inv.receipt(self.raw | {'cmdline_sha256': inv.sha(recorded or line)})).encode()
        inventory = self.directory / 'inventory.json'
        roots = iter(mounted or [self.ROOT_UUID + '\n'] * 2)
        boot_ids = iter(boots or [self.raw['boot'].encode()] * 2)
        events = []

        def observation(path):
            if path == inventory:
                return data
            if path == inv.FILES['boot']:
                return next(boot_ids)
            self.assertEqual(path, '/proc/cmdline')
            events.append('cmdline')
            return line

        def findmnt(command):
            self.assertEqual(tuple(command), ('findmnt', '--noheadings', '--raw', '--output', 'UUID', '--mountpoint', '/'))
            events.append('mount')
            return next(roots)

        with (patch.object(inv.lab_identity, 'require_lab', side_effect=hosts or ['fixture'] * 2),
              patch.object(inv, 'read', side_effect=observation), patch.object(inv, 'run', side_effect=findmnt)):
            result = inv.boot_template_review(inventory, pin or inv.sha(data), template)
        self.assertEqual(events, ['mount', 'cmdline', 'mount'])
        return result, inv.sha(data)

    def test_boot_template_preserves_every_other_byte_and_discloses_only_match(self):
        template = b'private=value  root=UUID={ROOT_UUID} ro quiet\n'
        digest = inv.sha(template)
        for root in (self.ROOT_UUID, self.OTHER_ROOT):
            line = template.replace(b'{ROOT_UUID}', root.encode())
            for value, matches in [(line, True), (line.replace(b'  ', b' '), False),
                                   (line.replace(b'ro quiet', b'quiet ro'), False),
                                   (line.replace(b'value', b'changed'), False)]:
                with self.subTest(root=root, value=value):
                    result, pin = self.template_review(value, digest, mounted=[root + '\n'] * 2)
                    self.assertEqual(result, dict(scope='boot-template-only', inventory_sha256=pin,
                                                  template_sha256=digest, matches=matches, admission=False))

    def test_boot_template_refuses_ambiguous_arguments(self):
        root = b'root=UUID=' + self.ROOT_UUID.encode()
        for value in (b'quiet', b'root=/dev/sda1', root + b' ' + root, root + b' root=/dev/sda1',
                      b'other=' + root, b'root ' + root, root + b' other=root=x',
                      root + b'x', root.upper(), b'-- ' + root, root + b' -- init',
                      b'"x y" ' + root, b"'quoted' " + root, b'x\\y ' + root, root + b'\tquiet',
                      root + b'\r', root + b'\n', root + b'\x00', root + b'\x7f', root + b'\xc3\xa0'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.template_review(value + b'\n', 'a' * 64)
        with self.assertRaises(ValueError):
            self.template_review(root, 'a' * 64)

    def test_boot_template_refuses_unbound_or_changing_observations(self):
        root = self.ROOT_UUID + '\n'
        other = self.OTHER_ROOT + '\n'
        line = ('root=UUID=' + root).encode()
        nil = '00000000-0000-0000-0000-000000000000\n'
        with self.assertRaises(ValueError):
            self.template_review(('root=UUID=' + nil).encode(), 'a' * 64, mounted=[nil] * 2)
        for readings in ([root, other], [other, root], [other, other], [root + other] * 2,
                         [root.upper()] * 2, [root.strip()] * 2, [''] * 2):
            with self.subTest(readings=readings), self.assertRaises(ValueError):
                self.template_review(line, 'a' * 64, mounted=readings)
        for kwargs in (dict(pin='0' * 64), dict(recorded=b'other\n'), dict(hosts=['other', 'fixture']),
                       dict(hosts=['fixture', 'other']), dict(boots=[self.raw['boot'].encode(), b'new-boot'])):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                self.template_review(line, 'a' * 64, **kwargs)
        for digest in ('', 'a' * 63, 'A' * 64, 'a' * 64 + '\n', 'g' * 64):
            with self.subTest(digest=digest), self.assertRaises(ValueError):
                self.template_review(line, digest)

    def test_inventory_only(self):
        result = self.verify(self.raw)
        self.assertFalse(result['admission'])
        self.assertEqual(result['bytes'], 500_000_000_000)
        self.assertNotIn('serial', json.dumps(result))

    def test_storage(self):
        for change in [dict(tran='sata'), dict(size=499_999_999_999), dict(ro=True), dict(rota=True),
                       dict(serial='os'), dict(rev='v2'), dict(mountpoints=['/data']), dict(fstype='xfs'),
                       dict(pttype='gpt'), dict(children=[self.osdisk]), {'maj:min': '8:0'}]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.verify(dict(self.raw, blocks=json.dumps(dict(blockdevices=[self.osdisk, self.disk | change]))))
        for disks in [[self.disk], [self.disk | dict(mountpoints=['/'])], [self.disk, self.disk]]:
            with self.assertRaises(ValueError):
                self.verify(dict(self.raw, blocks=json.dumps(dict(blockdevices=disks))))

    def test_drift(self):
        for key, value in [('arch', 'arm64'), ('transport', 'tcp'), ('serial', 'other'), ('cgroup', 'v1'),
                           ('os', 'ID=ubuntu'), ('microcode', '0x48'),
                           ('cpu', self.raw['cpu'].replace('vmx sse', 'vmx sse hypervisor')),
                           ('packages', self.raw['packages'].replace('1.0', '2.0')),
                           ('packages', self.raw['packages'].replace('installed', 'config-files')),
                           ('boot', self.raw['uuid']), ('kernel_sha256', '3'*64), ('bios_version', '3'),
                           ('disk', '../nvme1n1'), ('cmdline_sha256', '3'*64)]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.verify(self.raw | {key: value})

    def test_integrity(self):
        doc = inv.receipt(self.raw.copy())
        doc['raw']['build'] = 'edited'
        with self.assertRaises(ValueError):
            inv.verify(doc, self.pins, self.directory)
        with self.assertRaises(ValueError):
            inv.decode('{"kernel":1,"kernel":2}')
        with self.assertRaises(ValueError):
            inv.pinned(self.directory / 'bios.bin', '0'*64)
        pins = copy.deepcopy(self.pins)
        pins['artifacts'].pop('bios.bin')
        with self.assertRaises(ValueError):
            inv.verify(inv.receipt(self.raw), pins, self.directory)
        (self.directory / 'linux-firmware.deb').write_bytes(b'changed')
        with self.assertRaises(ValueError):
            self.verify(self.raw)

    def test_artifact_hash_streams_and_refuses_a_replaced_path(self):
        image = self.directory / 'large.img'
        data = b'a' * (2 << 20) + b'end'
        image.write_bytes(data)
        self.assertEqual(inv.file_hash(image), inv.sha(data))
        # A parent directory can be exchanged without changing the open
        # file's ctime, size or content. The path must still identify it.
        old = self.directory / 'before'
        new = self.directory / 'after'
        old.mkdir()
        (old / 'image').write_bytes(data)
        fstat = inv.os.fstat

        def exchange(fd):
            if old.exists() and not new.exists():
                old.rename(new)
                old.mkdir()
                (old / 'image').write_bytes(data)
            return fstat(fd)

        with patch.object(inv.os, 'fstat', side_effect=exchange), self.assertRaisesRegex(ValueError, 'artifact changed'):
            inv.file_hash(old / 'image')

    def test_capture_stops_before_reading_unpinned_host(self):
        with patch.object(inv.lab_identity, 'require_lab', side_effect=RuntimeError), patch.object(inv, 'run') as run:
            with self.assertRaises(RuntimeError):
                inv.capture('nvme1n1')
            run.assert_not_called()

    def test_synthetic_capture_and_boot_change(self):
        fixture = {path: self.raw[k].encode() for k, path in inv.FILES.items()}
        for name in ('transport', 'serial', 'firmware_rev', 'model'):
            fixture['/sys/class/nvme/nvme1/' + name] = self.raw[name].encode()
        fixture['/sys/class/block/nvme1n1/dev'] = self.raw['dev'].encode()
        fixture['/sys/class/block/nvme1n1/size'] = self.raw['sectors'].encode()
        fixture['/sys/class/nvme/nvme1/device/vendor'] = self.raw['pci_vendor'].encode()
        fixture['/proc/cmdline'] = b'private boot args'
        commands = {cmd: self.raw[key] for key, cmd in inv.COMMANDS.items()}
        with (patch.object(inv.lab_identity, 'require_lab', return_value='fixture'),
              patch.object(inv.os, 'uname', return_value=inv.os.uname_result(
                  ('Linux', 'fixture', self.raw['release'], 'build', 'x86_64'))),
              patch.object(inv, 'file_hash', return_value=self.raw['kernel_sha256']),
              patch.object(inv, 'read', side_effect=lambda path: fixture[str(path)]),
              patch.object(inv.Path, 'samefile', return_value=True),
              patch.object(inv.Path, 'iterdir', return_value=[]),
              patch.object(inv, 'run', side_effect=commands.__getitem__)):
            doc = inv.capture('nvme1n1')
            self.assertNotIn('private boot args', json.dumps(doc))
            inv.inspect(doc)
            with patch.object(inv.Path, 'iterdir', return_value=['dm-1']), self.assertRaisesRegex(ValueError, 'holder'):
                inv.capture('nvme1n1')
            with patch.object(inv.Path, 'samefile', return_value=False), self.assertRaisesRegex(ValueError, 'controller'):
                inv.capture('nvme1n1')

            with patch.object(inv, 'file_hash', side_effect=[self.raw['kernel_sha256'], 'f' * 64]), self.assertRaisesRegex(ValueError, 'changed'):
                inv.capture('nvme1n1')

            def patch_microcode(cmd):
                fixture[inv.FILES['microcode']] = b'0x50'
                return commands[cmd]
            with patch.object(inv, 'run', side_effect=patch_microcode), self.assertRaisesRegex(ValueError, 'changed'):
                inv.capture('nvme1n1')
            fixture[inv.FILES['microcode']] = self.raw['microcode'].encode()

            def reboot(cmd):
                fixture[inv.FILES['boot']] = b'changed'
                return commands[cmd]
            with patch.object(inv, 'run', side_effect=reboot), self.assertRaises(ValueError):
                inv.capture('nvme1n1')

    def test_partitioned_root_and_dpkg(self):
        # lsblk -b --json reports integer sizes, booleans and [null] for an
        # unmounted namespace. A partition or LVM LV may carry the root mount.
        volume = dict(name='ubuntu--vg-ubuntu--lv', kname='dm-0', type='lvm', mountpoints=['/'],
                      serial=None, **{'maj:min': '253:0'})
        partition = dict(name='sda3', kname='sda3', type='part', mountpoints=[None],
                         children=[volume], serial=None, **{'maj:min': '8:3'})
        root = dict(self.osdisk, mountpoints=[None], children=[partition])
        blocks = json.dumps(dict(blockdevices=[root, dict(self.disk, model='ssd   ', rev=None)]))
        raw = dict(self.raw, blocks=blocks, sectors='976562500\n', pci_vendor='0x144d\n', model='ssd\n')
        raw['packages'] = raw['packages'].replace('install ok', 'hold ok') + 'old\t1\tamd64\tdeinstall ok config-files\n'
        self.assertFalse(self.verify(raw)['admission'])
        for status in ('install reinstreq installed', 'install ok half-configured', 'deinstall ok installed'):
            changed = raw['packages'].replace('hold ok installed', status)
            with self.subTest(status=status), self.assertRaises(ValueError):
                inv.inspect(inv.receipt(dict(raw, packages=changed)))
        with self.assertRaises(ValueError):
            inv.inspect(inv.receipt(dict(raw, packages=raw['packages'].replace('amd64', 'all'))))

    def test_foreign_identity_cannot_supply_own_pins(self):
        for changed in [dict(hostname='foreign'), dict(uuid=self.raw['boot'])]:
            pins = {**self.pins, 'host': self.pins['host'] | changed}
            with self.assertRaisesRegex(ValueError, 'unreviewed lab identity'):
                inv.verify(inv.receipt(self.raw | changed), pins, self.directory)

    def test_virtual_or_ambiguous_namespaces(self):
        for disk, root, raw in [
            (dict(kname='nvme2n1'), {}, {}),
            ({}, dict(serial=None), {}),
            (dict(serial='000000'), {}, dict(serial='000000')),
            ({}, dict(serial='SERIAL   '), {}),
            ({}, {}, dict(sectors='976562499')),
            ({}, {}, dict(pci_vendor='0x1b36')),
            ({}, {}, dict(product='Virtual Machine')),
            (dict(model='Amazon Elastic Block Store'), {}, dict(model='Amazon Elastic Block Store')),
            ({}, {}, dict(topology='{"lscpu":[{"field":"Architecture:","data":"x86_64"},'
                          '{"field":"Hypervisor vendor:","data":"KVM"}]}')),
        ]:
            blocks = json.dumps(dict(blockdevices=[self.osdisk | root, self.disk | disk]))
            with self.subTest(disk=disk, root=root, raw=raw), self.assertRaises(ValueError):
                inv.inspect(inv.receipt(dict(self.raw | raw, blocks=blocks)))
        with self.assertRaisesRegex(ValueError, 'reviewed identity'):
            self.verify(dict(self.raw, pci_vendor='0x8086'))

    def pair(self):
        changed = dict(hostname='second', uuid='01234567-aaaa-bbbb-cccc-123456789abe',
                       boot='01234567-aaaa-bbbb-cccc-123456789abf', serial='other')
        inv.lab_identity.LABS['second'] = changed['uuid']
        blocks = json.dumps(dict(blockdevices=[self.osdisk | dict(serial='other-os'),
                                               self.disk | dict(serial=changed['serial'])]))
        pins = copy.deepcopy(self.pins)
        pins['host'].update(changed)
        other = self.directory / 'second'
        other.mkdir()
        for name in pins['artifacts']:
            (other / name).write_bytes((self.directory / name).read_bytes())
        return inv.receipt(self.raw | changed | dict(blocks=blocks)), pins, other

    def test_pair_cli_checks_both_inputs_and_redacts_values(self):
        second = self.pair()

        def args(doc, pins, directory):
            values = []
            for name, value in [('receipt', doc), ('pins', pins)]:
                data = json.dumps(value).encode()
                (directory / name).write_bytes(data)
                values.extend([str(directory / name), inv.sha(data)])
            return [*values, str(directory)]

        first_args = args(inv.receipt(self.raw), self.pins, self.directory)
        second_args = args(*second)
        cmd = ['lw18_inventory.py', 'compare', '--first', *first_args, '--second', *second_args]
        output = io.StringIO()
        with patch.object(inv.sys, 'argv', cmd), contextlib.redirect_stdout(output):
            inv.main()
        self.assertEqual(json.loads(output.getvalue()), dict(
            scope='inventory-comparison-only', differences=[], kernel_packages_match=True,
            physical_independence_verified=False, checkpoint_class_verified=False, admission=False))
        for path in (self.directory / 'receipt', second[2] / 'pins', second[2] / 'linux-firmware.deb'):
            data = path.read_bytes()
            path.write_bytes(data + b' ')
            with self.subTest(path=path), patch.object(inv.sys, 'argv', cmd), self.assertRaises(ValueError):
                inv.main()
            path.write_bytes(data)

    def test_pair_rejects_repeated_identity_even_after_review(self):
        first = inv.receipt(self.raw), self.pins, self.directory
        doc, pins, other = self.pair()
        for key in ('hostname', 'uuid', 'boot', 'serial'):
            value = self.raw[key]
            if key == 'serial':
                value = value.upper()
            raw = doc['raw'] | {key: value}
            if key == 'hostname':
                raw['uuid'] = self.raw['uuid']
            if key == 'serial':
                raw['blocks'] = json.dumps(dict(blockdevices=[self.osdisk, self.disk | dict(serial=value)]))
            updated = pins | dict(host=pins['host'] | {key: value, 'uuid': raw['uuid']})
            with (self.subTest(key=key), patch.dict(inv.lab_identity.LABS, {raw['hostname']: raw['uuid']}),
                  self.assertRaisesRegex(ValueError, 'repeated host')):
                inv.compare(first, (inv.receipt(raw), updated, other))

    def test_pair_rejects_shared_controller_in_any_role(self):
        first = inv.receipt(self.raw), self.pins, self.directory
        doc, pins, other = self.pair()
        for os_serial, data_serial in [('OS ', 'other'), ('SERIAL', 'other'), ('other-os', 'OS')]:
            blocks = json.dumps(dict(blockdevices=[self.osdisk | dict(serial=os_serial),
                                                   self.disk | dict(serial=data_serial)]))
            raw = dict(doc['raw'], serial=data_serial, blocks=blocks)
            reviewed = pins | dict(host=dict(pins['host'], serial=data_serial))
            second = inv.receipt(raw), reviewed, other
            with self.subTest(os_serial=os_serial, data_serial=data_serial):
                inv.verify(*second)
                for pair in [(first, second), (second, first)]:
                    with self.assertRaisesRegex(ValueError, 'repeated host'):
                        inv.compare(*pair)

    def test_pair_includes_spare_disks_in_identity_check(self):
        first = inv.receipt(self.raw), self.pins, self.directory
        second = self.pair()

        def with_spare(host, serial, kind='disk'):
            doc, pins, directory = host
            blocks = json.loads(doc['raw']['blocks'])
            spare = dict(self.disk, name='nvme2n1', kname='nvme2n1', serial=serial, type=kind, **{'maj:min': '259:2'})
            blocks['blockdevices'].insert(0, spare)
            blocks['blockdevices'].append(dict(name='loop0', type='loop', serial=None,
                                                mountpoints=[None], **{'maj:min': '7:0'}))
            return inv.receipt(dict(doc['raw'], blocks=json.dumps(blocks))), pins, directory

        left = with_spare(first, 'private-spare')
        right = with_spare(second, 'distinct-spare')
        result = inv.compare(left, right)
        self.assertEqual(result['differences'], [])
        self.assertNotIn('spare', json.dumps(result))
        self.assertFalse(result['physical_independence_verified'])
        self.assertFalse(result['admission'])
        for value in ('OS ', ' serial', ' PRIVATE-SPARE '):
            peer = with_spare(second, value)
            for pair in ((left, peer), (peer, left)):
                with self.subTest(value=value), self.assertRaisesRegex(ValueError, 'repeated host storage'):
                    inv.compare(*pair)
        for value in (None, 123, '', ' Unknown ', '00000', ' OS ', ' SERIAL '):
            with self.subTest(value=value), self.assertRaises(ValueError):
                inv.verify(*with_spare(first, value))
        for change in (dict(name='nvme3n1'), {'maj:min': '259:3'}, dict(serial='private-spare')):
            doc, pins, directory = right
            blocks = json.loads(doc['raw']['blocks'])
            blocks['blockdevices'][-1].update(change)
            peer = inv.receipt(dict(doc['raw'], blocks=json.dumps(blocks))), pins, directory
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'block type'):
                inv.compare(left, peer)
        for kind in (None, '', ' ', 'disk ', 'DISK', 'unknown', 'part', 'loop'):
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, 'block type'):
                inv.verify(*with_spare(first, 'private-spare', kind))

    def test_pair_checks_per_processor_address_width_and_bugs(self):
        doc, pins, other = self.pair()
        cpu = self.raw['cpu']
        # A change on the second processor must not be hidden by the first.
        sibling = cpu.replace('processor: 0', 'processor: 1')
        first = inv.receipt(dict(self.raw, cpu=cpu + '\n\n' + sibling)), self.pins, self.directory

        def compare(value):
            raw = dict(doc['raw'], cpu=value + '\n\n' + cpu)
            return inv.compare(first, (inv.receipt(raw), pins, other))

        self.assertEqual(compare(sibling.replace('bug_a bug_b', 'bug_b bug_a'))['differences'], [])
        for change in (sibling.replace('46 bits', '45 bits'), sibling.replace('48 bits', '57 bits'),
                       sibling.replace('bug_a bug_b', 'private_bug'), sibling.replace('bug_a bug_b', '')):
            with self.subTest(change=change):
                result = compare(change)
                self.assertEqual(result['differences'], ['processors'])
                self.assertNotIn('private_bug', json.dumps(result))
                self.assertFalse(result['checkpoint_class_verified'])
        for bad in (sibling.replace('bugs:', 'omitted:'), sibling.replace('address sizes:', 'omitted:'),
                    sibling.replace('46 bits', '0 bits'), sibling.replace('48 bits', '65 bits'),
                    sibling.replace('46 bits physical', '46'), sibling.replace('bug_a bug_b', 'bug_a bug_a')):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                compare(bad)

    def test_pair_compares_vmx_controls_per_processor(self):
        doc, pins, other = self.pair()
        cpu = self.raw['cpu']
        sibling = cpu.replace('processor: 0', 'processor: 1')
        observed = cpu + '\n\n' + sibling + '\nvmx flags: ept vpid'
        first = inv.receipt(dict(self.raw, cpu=observed)), self.pins, self.directory

        def compare(left, right):
            raw = dict(doc['raw'], cpu=right + '\n\n' + left)
            return inv.compare(first, (inv.receipt(raw), pins, other))

        self.assertEqual(compare(cpu, sibling + '\nvmx flags: vpid ept')['differences'], [])
        for controls in ('', '\nvmx flags:', '\nvmx flags: ept private_control'):
            result = compare(cpu, sibling + controls)
            self.assertEqual(result['differences'], ['processors'])
            self.assertNotIn('private_control', json.dumps(result))
            self.assertFalse(result['admission'])
        with self.assertRaises(ValueError):
            compare(cpu, sibling + '\nvmx flags: ept ept')
        with self.assertRaises(ValueError):
            compare(cpu, sibling.replace('vmx sse', 'vmx vmx sse'))

    def test_pair_separates_microcode_and_storage_firmware(self):
        doc, pins, other = self.pair()
        first = inv.receipt(self.raw), self.pins, self.directory

        def compare(raw, **changes):
            reviewed = dict(pins, host=pins['host'] | changes)
            return inv.compare(first, (inv.receipt(raw | changes), reviewed, other))

        raw = doc['raw']
        for revision, expected in [('0x0049', []), ('0x50', ['microcode'])]:
            cpu = raw['cpu'].replace('0x49', revision)
            self.assertEqual(compare(dict(raw, cpu=cpu), microcode=revision)['differences'], expected)
        for revision in ('+0x49', '0x4_9', '0x100000049'):
            with self.subTest(revision=revision), self.assertRaises(ValueError):
                compare(dict(raw, cpu=raw['cpu'].replace('0x49', revision)), microcode=revision)
        sibling = raw['cpu'].replace('processor: 0', 'processor: 1').replace('0x49', '0x50')
        with self.assertRaises(ValueError):
            compare(dict(raw, cpu=raw['cpu'] + '\n\n' + sibling))
        blocks = json.loads(raw['blocks'])
        blocks['blockdevices'][1]['rev'] = 'v2'
        updated = dict(raw, blocks=json.dumps(blocks))
        self.assertEqual(compare(updated, firmware_rev='v2')['differences'], ['firmware_rev'])

    def test_pair_distinguishes_kernel_packages_from_cpu_and_boot(self):
        first = inv.receipt(self.raw), self.pins, self.directory
        doc, pins, directory = self.pair()
        raw = doc['raw']
        raw['cpu'] = raw['cpu'].replace('vmx sse', 'sse vmx') + '\ncpu MHz: 1111'
        self.assertEqual(inv.compare(first, (inv.receipt(raw), pins, directory))['differences'], [])
        raw['cpu'] = raw['cpu'].replace('0x49', '0x50').replace('stepping: 2', 'stepping: 3')
        raw.update(microcode='0x50', kernel_sha256='5'*64, build='other build')
        pins['host'].update(microcode='0x50', kernel_sha256='5'*64)
        pair = inv.receipt(raw), pins, directory
        result = inv.compare(first, pair)
        self.assertTrue(result['kernel_packages_match'])
        self.assertEqual(result['differences'], ['build', 'kernel_sha256', 'microcode', 'processors'])
        name = 'linux-modules-6.8.0-1-generic.deb'
        (directory / name).write_bytes(b'other package')
        pins['artifacts'][name] = inv.sha(b'other package')
        result = inv.compare(first, pair)
        self.assertFalse(result['kernel_packages_match'])
        self.assertIn('kernel_modules_package', result['differences'])
        self.assertFalse(result['admission'])

    def test_nested_inventory_identity(self):
        rows = json.loads(self.raw['topology'])['lscpu']
        for field, value in [('Hypervisor vendor:', 'KVM'), ('Architecture:', 'x86_64')]:
            section = {'field': 'Details:', 'children': [{'field': '  ' + field, 'data': value}]}
            raw = dict(self.raw, topology=json.dumps({'lscpu': rows + [section]}))
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'topology'):
                self.verify(raw)

    def test_memory_requires_one_complete_total(self):
        doc, pins, directory = self.pair()
        first = inv.receipt(self.raw), self.pins, self.directory
        valid = self.raw['memory']
        for memory in ('MemFree: 1 kB', valid + '\n' + valid, valid + '\nMemTotal: 0 kB',
                       'MemTotal:\n1024000 kB', 'MemTotal: 1\u0662 kB', 'MemTotal: 0 kB',
                       'MemTotal: 1024000 MB', 'MemTotal: 1024000 kB extra'):
            with self.subTest(memory=memory):
                with self.assertRaisesRegex(ValueError, 'memory inventory'):
                    self.verify(dict(self.raw, memory=memory))
                peer = inv.receipt(dict(doc['raw'], memory=memory)), pins, directory
                with self.assertRaisesRegex(ValueError, 'memory inventory'):
                    inv.compare(first, peer)

    def test_pair_compares_only_total_memory(self):
        doc, pins, directory = self.pair()
        first = inv.receipt(self.raw), self.pins, self.directory
        for total, differences in [(1024000, []), (2048000, ['memory_kib'])]:
            memory = f'MemTotal:       {total} kB\nMemFree: 123 kB\n'
            peer = inv.receipt(dict(doc['raw'], memory=memory)), pins, directory
            self.assertEqual(inv.compare(first, peer)['differences'], differences)

    def test_pair_observed_topology(self):
        first = inv.receipt(self.raw), self.pins, self.directory
        doc, pins, directory = self.pair()
        rows = json.loads(doc['raw']['topology'])['lscpu']

        def compare(entries):
            raw = dict(doc['raw'], topology=json.dumps({'lscpu': entries}))
            return inv.compare(first, (inv.receipt(raw), pins, directory))

        # Formatting, lscpu section nesting and frequency are immaterial.
        nested = [rows[0], {'field': 'Vendor ID:', 'data': 'GenuineIntel', 'children': [
            dict(row, data=1) for row in reversed(rows[1:])]}, {'field': 'CPU MHz:', 'data': '1234.5'}]
        self.assertEqual(compare(nested)['differences'], [])
        for i, label in enumerate(('sockets', 'cores_per_socket', 'threads_per_core', 'numa_nodes'), 1):
            # Do not infer the reported counts from the online /proc/cpuinfo rows.
            changed = rows.copy()
            changed[i] = dict(rows[i], data='2')
            with self.subTest(label=label):
                result = compare(changed)
                self.assertEqual(result['differences'], [label])
                self.assertTrue(result['kernel_packages_match'])
                self.assertFalse(result['admission'])

    def test_pair_refuses_missing_or_ambiguous_topology(self):
        first = inv.receipt(self.raw), self.pins, self.directory
        doc, pins, directory = self.pair()
        rows = json.loads(doc['raw']['topology'])['lscpu']
        for field in rows[1:]:
            rest = [r for r in rows if r != field]
            for entries in [rest, rows + [field], rows + [
                    {'field': 'Topology:', 'data': '', 'children': [dict(field, data='2')]}],
                    *[rest + [dict(field, data=v)] for v in (None, '', 0, -1, True, 1.5, '2 or 4', '01')]]:
                with self.subTest(field=field, entries=entries), self.assertRaisesRegex(ValueError, 'topology'):
                    raw = dict(doc['raw'], topology=json.dumps({'lscpu': entries}))
                    inv.compare(first, (inv.receipt(raw), pins, directory))

    def test_pair_compares_complete_package_bytes_without_exposing_them(self):
        first = inv.receipt(self.raw), self.pins, self.directory
        doc, pins, directory = self.pair()
        original = doc['raw']['packages']
        for packages in (original + 'private-package\t1.2\tamd64\tinstall ok installed\n',
                         ''.join(reversed(original.splitlines(keepends=True))),
                         original.replace('install ok', 'hold ok')):
            raw = dict(doc['raw'], packages=packages)
            with self.subTest(packages=packages):
                result = inv.compare(first, (inv.receipt(raw), pins, directory))
                self.assertEqual(result, dict(scope='inventory-comparison-only', differences=['packages_sha256'],
                                              kernel_packages_match=True, physical_independence_verified=False,
                                              checkpoint_class_verified=False, admission=False))

        for packages in ('', original * 2, original.split('\n', 1)[1]):
            with self.subTest(packages=packages), self.assertRaises(ValueError):
                inv.compare(first, (inv.receipt(dict(doc['raw'], packages=packages)), pins, directory))

    def test_ambiguous_processors(self):
        cpu = self.raw['cpu']
        for text in (cpu + '\n\n' + cpu, cpu + '\nflags: vmx', cpu.replace('processor: 0', 'processor: -1')):
            with self.subTest(cpu=text), self.assertRaisesRegex(ValueError, 'ambiguous processor'):
                self.verify(dict(self.raw, cpu=text))
