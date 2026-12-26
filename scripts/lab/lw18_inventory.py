"""Private LW18 pre-install inventory. No admission, formatting or class authority."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

if sys.flags.isolated:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import lab_identity

SCHEMA = 'lw18-preinstall/v2'
LIMIT = 16 << 20
FILES = {
    'uuid': '/sys/class/dmi/id/product_uuid', 'boot': '/proc/sys/kernel/random/boot_id',
    'bios_vendor': '/sys/class/dmi/id/bios_vendor', 'bios_version': '/sys/class/dmi/id/bios_version',
    'bios_date': '/sys/class/dmi/id/bios_date', 'product': '/sys/class/dmi/id/product_name',
    'microcode': '/sys/devices/system/cpu/cpu0/microcode/version',
    'cpu': '/proc/cpuinfo', 'memory': '/proc/meminfo', 'os': '/etc/os-release',
}
COMMANDS = {
    'blocks': ('lsblk', '--json', '--bytes', '--tree', '--output',
               'NAME,KNAME,MAJ:MIN,SIZE,MODEL,SERIAL,REV,ROTA,RO,TRAN,TYPE,MOUNTPOINTS,FSTYPE,PTTYPE'),
    'packages': ('dpkg-query', '-W', '-f=${Package}\t${Version}\t${Architecture}\t${Status}\n'),
    'topology': ('lscpu', '--json'),
    'cgroup': ('findmnt', '-nr', '-o', 'FSTYPE', '--mountpoint', '/sys/fs/cgroup'),
}


def check(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def decode(raw):
    def unique(pairs):
        result = dict(pairs)
        check(len(result) == len(pairs), 'duplicate JSON key')
        return result
    return json.loads(raw, object_pairs_hook=unique)


def read(path):
    with open(path, 'rb') as stream:
        data = stream.read(LIMIT + 1)
    check(0 < len(data) <= LIMIT, 'empty or oversized observation')
    return data


def file_hash(path):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(fd)
        check(stat.S_ISREG(before.st_mode) and before.st_size > 0, 'need regular artifact')
        digest = hashlib.sha256()
        for chunk in iter(lambda: stream.read(1 << 20), b''):
            digest.update(chunk)
        after = os.fstat(fd)
        current = os.stat(path, follow_symlinks=False)
        check(os.path.samestat(after, current)
              and before.st_ctime_ns == after.st_ctime_ns == current.st_ctime_ns
              and before.st_size == after.st_size == current.st_size == stream.tell(), 'artifact changed')
        return digest.hexdigest()


def disk_controller(name):
    match = re.fullmatch(r'(nvme[0-9]+)n[1-9][0-9]*', name)
    check(match, 'need whole NVMe namespace name')
    return match[1]


def run(command):
    return subprocess.run(['/usr/bin/' + command[0], *command[1:]], env={'LC_ALL': 'C', 'PATH': '/usr/bin:/bin'},
                          check=True, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, timeout=30).stdout.decode()


def controller_data(name):
    base = Path('/sys/class/nvme') / disk_controller(name)
    block = Path('/sys/class/block') / name
    # Require a direct namespace under this controller, excluding multipath.
    check((base / name).samefile(block), 'namespace controller mismatch')
    check(not any((block / 'holders').iterdir()), 'namespace has a holder')
    data = {field: read(base / field).decode() for field in ('transport', 'serial', 'firmware_rev', 'model')}
    data.update(dev=read(block / 'dev').decode(), sectors=read(block / 'size').decode(),
                pci_vendor=read(base / 'device/vendor').decode())
    return data


def reviewed_host(data):
    # Offline review checks the source pin independently of the supplied
    # evidence pins. Only require_lab can establish the live caller's UID.
    check(lab_identity.LABS.get(data['hostname']) == data['uuid'].strip().lower(), 'unreviewed lab identity')


def capture(name):
    disk_controller(name)
    hostname = lab_identity.require_lab()
    u = os.uname()
    check(u.sysname == 'Linux' and re.fullmatch(r'[0-9A-Za-z.+_-]+', u.release), 'unexpected kernel')
    kernel = '/boot/vmlinuz-' + u.release
    data = {key: read(path).decode() for key, path in FILES.items()}
    data.update(hostname=hostname, arch=u.machine, release=u.release, build=u.version, disk=name,
                cmdline_sha256=sha(read('/proc/cmdline')), kernel_sha256=file_hash(kernel))
    reviewed_host(data)
    device = controller_data(name)
    data.update(device)
    data.update({key: run(cmd) for key, cmd in COMMANDS.items()})
    check(controller_data(name) == device
          and run(COMMANDS['blocks']) == data['blocks'] and run(COMMANDS['packages']) == data['packages']
          and file_hash(kernel) == data['kernel_sha256']
          and read(FILES['microcode']).decode() == data['microcode']
          and read(FILES['boot']).decode() == data['boot'] and lab_identity.require_lab() == hostname,
          'host, disk or package inventory changed')
    return receipt(data)


def receipt(data):
    return dict(schema=SCHEMA, raw=data, sha256={k: sha(v.encode()) for k, v in data.items()})


def storage(data):
    roots = decode(data['blocks'])['blockdevices']
    nodes, numbers = {}, set()

    def visit(node, root):
        name = node['name']
        number = node['maj:min']
        check(re.fullmatch(r'[0-9]+:[0-9]+', number) and number not in numbers
              and name not in nodes and isinstance(node['mountpoints'], list)
              and all(m is None or isinstance(m, str) for m in node['mountpoints']),
              'ambiguous storage ancestry')
        numbers.add(number)
        nodes[name] = node, root
        for child in node.get('children', []):
            visit(child, root)

    for root in roots:
        visit(root, root)
    os_disks = [root for node, root in nodes.values() if '/' in node['mountpoints']]
    disk, parent = nodes[data['disk']]
    check(len(os_disks) == 1 and os_disks[0]['type'] == 'disk' and os_disks[0] is not disk
          and disk is parent and disk['type'] == 'disk', 'unknown or overlapping OS disk')
    serial = data['serial'].strip()
    # A spare on one host may be the OS or data drive on its peer. Include
    # every whole disk, not partitions or logical volumes under the disk.
    serials = set()
    for node, root in nodes.values():
        kind = node.get('type')
        check(isinstance(kind, str) and kind and kind.strip() == kind, 'missing or malformed block type')
        if node is root and kind != 'disk':
            # Only a Linux loop device may bypass top-level disk identity.
            check(kind == 'loop' and re.fullmatch(r'loop[0-9]+', node['name'])
                  and node['maj:min'].startswith('7:') and node.get('serial') in (None, ''),
                  'unexpected top-level block type')
        if kind != 'disk':
            continue
        value = node.get('serial')
        check(isinstance(value, str), 'missing disk serial')
        value = value.strip().casefold()
        check(value not in ('', 'unknown', 'none', 'n/a') and value.strip('0')
              and value not in serials, 'ambiguous physical disks')
        serials.add(value)
    # A virtual controller can advertise PCIe and NVMe. These are negative
    # indicators only. Independent physical inventory remains mandatory.
    vendor = data['pci_vendor'].strip()
    check(re.fullmatch('0x[0-9a-f]{4}', vendor) and vendor not in ('0x0000', '0xffff', '0x1b36', '0x1af4', '0x15ad')
          and not re.search(r'qemu|virtual|vmware|elastic block store|persistent disk|hyperdisk',
                            data['model'] + ' ' + data['product'], re.I), 'synthetic storage or machine')
    check(re.fullmatch(r'[1-9][0-9]*', data['sectors'].strip())
          and int(data['sectors']) * 512 == disk['size'], 'namespace capacity mismatch')
    check(data['transport'].strip() == 'pcie' and disk['tran'] == 'nvme'
          and disk['rota'] is False and disk['ro'] is False and type(disk['size']) is int
          and disk['size'] >= 500_000_000_000, 'unsupported NVMe transport or size')
    check(disk['kname'] == data['disk'] and disk['maj:min'] == data['dev'].strip()
          and disk['serial'].strip() == serial
          and disk['model'].strip() == data['model'].strip()
          and (disk['rev'] is None or disk['rev'].strip() == data['firmware_rev'].strip())
          and sum((n['serial'] or '').strip().casefold() == serial.casefold() for n, _ in nodes.values()) == 1,
          'inconsistent or shared device identity')
    check(not disk.get('children') and disk['mountpoints'] == [None]
          and disk['fstype'] is None and disk['pttype'] is None, 'data device already in use')
    return disk, serials


def processors(raw):
    rows = []
    seen = set()
    for block in raw['cpu'].strip().split('\n\n'):
        values = [tuple(x.strip() for x in line.split(':', 1)) for line in block.splitlines() if ':' in line]
        cpu = dict(values)
        check(len(cpu) == len(values) and re.fullmatch(r'0|[1-9][0-9]*', cpu['processor'])
              and cpu['processor'] not in seen, 'ambiguous processor inventory')
        seen.add(cpu['processor'])
        rows.append(cpu)
    return rows


def topology_rows(text):
    # lscpu reports fields either directly or under nested sections.
    pending = decode(text)['lscpu']
    check(isinstance(pending, list), 'invalid topology')
    while pending:
        row = pending.pop()
        check(isinstance(row, dict) and isinstance(row.get('field'), str), 'invalid topology row')
        children = row.get('children', [])
        check(isinstance(children, list), 'ambiguous topology section')
        pending.extend(children)
        yield row['field'].strip().removesuffix(':'), row


def microcode_revision(value):
    # int(..., 16) alone accepts signs and embedded underscores.
    value = value.strip()
    check(re.fullmatch(r'0x[0-9a-fA-F]{1,8}', value), 'invalid microcode revision')
    return int(value, 16)


def memory_kib(text):
    # Count malformed declarations too, so one valid row cannot hide another.
    rows = [line for line in text.split('\n') if re.match(r'\s*MemTotal\b', line)]
    check(len(rows) == 1, 'missing or ambiguous memory inventory')
    match = re.fullmatch(r'MemTotal:[ \t]+([1-9][0-9]*) kB', rows[0])
    check(match, 'invalid memory inventory')
    return int(match.group(1))


def inspect(document):
    raw = document['raw']
    fields = set(FILES) | set(COMMANDS) | {
        'disk', 'hostname', 'arch', 'release', 'build', 'cmdline_sha256', 'kernel_sha256',
        'transport', 'serial', 'firmware_rev', 'model', 'dev', 'sectors', 'pci_vendor'}
    check(set(raw) == fields and all(isinstance(v, str) and v.strip() for v in raw.values())
          and document == receipt(raw), 'incomplete or changed observation')
    reviewed_host(raw)
    disk_controller(raw['disk'])
    check(re.fullmatch(r'[0-9][0-9a-z.+_-]*', raw['release'])
          and re.fullmatch(r'[0-9]+:[0-9]+', raw['dev'].strip()), 'invalid release or device number')
    for key in ('boot', 'uuid'):
        uid = raw[key].strip().lower()
        check(re.fullmatch(r'[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}', uid)
              and len(set(uid.replace('-', ''))) > 1, 'missing host or boot identity')
    check(re.fullmatch(r'[0-9a-f]{64}', raw['cmdline_sha256']) and
          re.fullmatch(r'[0-9a-f]{64}', raw['kernel_sha256']), 'invalid kernel hash')
    identifiers = [line for line in raw['os'].splitlines() if line.startswith(('ID=', 'VERSION_ID='))]
    check(raw['arch'] == 'x86_64' and sorted(identifiers) == ['ID=ubuntu', 'VERSION_ID="24.04"']
          and raw['cgroup'].strip() == 'cgroup2', 'unsupported host profile')
    topology = list(topology_rows(raw['topology']))
    check([row['data'] for label, row in topology if label == 'Architecture'] == [raw['arch']]
          and not any(label == 'Hypervisor vendor' and row['data'] for label, row in topology),
          'missing topology')
    memory_kib(raw['memory'])
    cpus = processors(raw)
    vendor = cpus[0]['vendor_id']
    flag, microcode = {'GenuineIntel': ('vmx', 'intel-microcode'),
                       'AuthenticAMD': ('svm', 'amd64-microcode')}[vendor]
    for cpu in cpus:
        flags = cpu['flags'].split()
        check(cpu['vendor_id'] == vendor and flag in flags and 'hypervisor' not in flags
              and microcode_revision(cpu['microcode']) == microcode_revision(raw['microcode']) > 0
              and all(cpu[k] for k in ('cpu family', 'model', 'model name', 'stepping', 'processor')),
              'inconsistent CPU or microcode')
    disk, serials = storage(raw)
    wanted = {'linux-image-' + raw['release'], 'linux-modules-' + raw['release'], 'linux-firmware', microcode}
    packages = {}
    for line in raw['packages'].splitlines():
        name, version, arch, status = line.split('\t')
        if name in wanted:
            check(name not in packages and version and status in ('install ok installed', 'hold ok installed')
                  and (arch == 'amd64' or (name == 'linux-firmware' and arch == 'all')), 'ambiguous package')
            packages[name] = [version, arch]
    check(packages.keys() == wanted, 'missing installed package')
    return disk, packages, serials


def verified_inventory(document, pins, directory):
    disk, packages, serials = inspect(document)
    raw = document['raw']
    expected = {key: raw[key].strip() for key in ('hostname', 'uuid', 'boot', 'serial', 'release',
                'kernel_sha256', 'cmdline_sha256', 'bios_vendor', 'bios_version', 'firmware_rev', 'microcode',
                'model', 'pci_vendor')}
    expected['disk_bytes'] = str(disk['size'])
    hashes = pins['artifacts']
    check(pins == dict(host=expected, packages=packages, artifacts=hashes), 'reviewed identity or package mismatch')
    names = {name + '.deb' for name in packages} | {'os.img', 'bios.bin'}
    check(set(hashes) == names and len(set(hashes.values())) == len(names), 'incomplete or reused artifact')
    for name in sorted(names):
        check(re.fullmatch(r'[a-z0-9.+_-]+', name) and file_hash(directory / name) == hashes[name],
              'artifact digest mismatch')
    return dict(scope='inventory-only', bytes=disk['size'], kernel=raw['release'],
                packages_sha256=document['sha256']['packages'], admission=False), serials


def verify(document, pins, directory):
    summary, _ = verified_inventory(document, pins, directory)
    return summary


def pinned(path, digest):
    data = read(path)
    check(sha(data) == digest, 'external digest mismatch')
    return decode(data)


def reviewed_boot_line(inventory, inventory_sha256, *, verify_root=False):
    document = pinned(inventory, inventory_sha256)
    inspect(document)
    raw = document['raw']

    def same_boot():
        return read(FILES['boot']).decode().strip() == raw['boot'].strip()

    check(lab_identity.require_lab() == raw['hostname'] and same_boot(), 'different host or boot')
    mount = ('findmnt', '--noheadings', '--raw', '--output', 'UUID', '--mountpoint', '/')
    if verify_root:
        root = run(mount)
    line = read('/proc/cmdline')
    check(line.strip() and sha(line) == raw['cmdline_sha256'], 'different kernel command line')
    if verify_root:
        check(run(mount) == root and re.fullmatch(r'[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\n', root)
              and root[:-1] != '00000000-0000-0000-0000-000000000000', 'ambiguous root mount')
        # Byte comparison for a narrow Ubuntu layout, not a kernel argument parser.
        check(re.fullmatch(rb'[ -~]+\n', line) and not any(c in line for c in (b'"', b"'", b'\\')),
              'unsupported boot syntax')
        tokens = line[:-1].split(b' ')
        value = b'root=UUID=' + root[:-1].encode('ascii')
        check(b'--' not in tokens and b'root' not in tokens and line.count(b'root=') == 1
              and value in tokens, 'ambiguous or mismatched root argument')
        line = line.replace(value, b'root=UUID={ROOT_UUID}', 1)
    check(same_boot() and lab_identity.require_lab() == raw['hostname'], 'host or boot changed')
    return line


def boot_template_review(inventory, inventory_sha256, template_sha256):
    check(re.fullmatch(r'[0-9a-f]{64}', template_sha256), 'invalid template digest')
    template = reviewed_boot_line(inventory, inventory_sha256, verify_root=True)
    return dict(scope='boot-template-only', inventory_sha256=inventory_sha256,
                template_sha256=template_sha256, matches=sha(template) == template_sha256, admission=False)


def boot_review(inventory, inventory_sha256):
    line = reviewed_boot_line(inventory, inventory_sha256)
    # Deliberately include quoted spellings, assignments and embedded matches.
    # This flags text for review without inferring how the kernel parsed it.
    marker = b'no-kvmapf' in line.replace(b'_', b'-')
    return dict(scope='boot-marker-only', inventory_sha256=inventory_sha256,
                no_kvmapf_marker=marker, admission=False)


def reviewed_inputs(inventory, inventory_sha256, pins, pins_sha256, directory):
    return pinned(inventory, inventory_sha256), pinned(pins, pins_sha256), Path(directory)


def topology_counts(text):
    # lscpu can group fields under sections. Compare only reported counts,
    # never frequency counters or a product inferred from online CPUs.
    labels = {'Socket(s)': 'sockets', 'Core(s) per socket': 'cores_per_socket',
              'Thread(s) per core': 'threads_per_core', 'NUMA node(s)': 'numa_nodes'}
    counts = {}
    for label, row in topology_rows(text):
        key = labels.get(label)
        if key is not None:
            value = row.get('data')
            check(key not in counts and type(value) in (str, int) and re.fullmatch(r'[1-9][0-9]*', str(value)),
                  'ambiguous topology count')
            counts[key] = int(value)
    check(len(counts) == len(labels), 'missing topology count')
    return counts


def processor_fields(cpu):
    # Keep these observations attached to their own processor even when
    # enumeration changes. An empty bugs line is distinct from a missing one.
    widths = re.fullmatch(r'([1-9][0-9]?) bits physical, ([1-9][0-9]?) bits virtual',
                          cpu.get('address sizes', ''))
    check(widths and max(map(int, widths.groups())) <= 64 and 'bugs' in cpu,
          'missing or malformed processor observations')

    def features(name):
        values = cpu[name].split()
        check(len(values) == len(set(values)), 'ambiguous processor ' + name)
        return sorted(values)

    # Linux may list Intel VMX controls separately from the generic vmx
    # flag. Distinguish an absent line from an explicitly empty one.
    vmx = ('vmx flags' in cpu, features('vmx flags') if 'vmx flags' in cpu else [])
    return (cpu['vendor_id'], cpu['cpu family'], cpu['model'], cpu['model name'], cpu['stepping'],
            features('flags'), widths.groups(), features('bugs'), vmx)


def comparison_fields(document, pins, directory):
    summary, serials = verified_inventory(document, pins, directory)
    raw = document['raw']
    # Compare stable fields with flags attached to their own processor.
    # Ignore the enumeration order and changing counters such as CPU MHz.
    cpus = sorted(processor_fields(c) for c in processors(raw))
    fields = {k: raw[k].strip() for k in ('release', 'build', 'kernel_sha256', 'cmdline_sha256',
              'bios_vendor', 'bios_version', 'bios_date', 'model', 'firmware_rev', 'pci_vendor', 'sectors')}
    fields.update(topology_counts(raw['topology']))
    fields.update(packages_sha256=summary['packages_sha256'], processors=cpus, memory_kib=memory_kib(raw['memory']),
                  microcode=microcode_revision(raw['microcode']),
                  os_image=pins['artifacts']['os.img'], bios_image=pins['artifacts']['bios.bin'])
    for name, metadata in pins['packages'].items():
        label = ('kernel_image' if name.startswith('linux-image-') else
                 'kernel_modules' if name.startswith('linux-modules-') else
                 'firmware' if name == 'linux-firmware' else 'microcode')
        fields[label + '_package'] = (name, metadata, pins['artifacts'][name + '.deb'])
    return fields, serials


def compare(first, second):
    a, first_disks = comparison_fields(*first)
    b, second_disks = comparison_fields(*second)
    check(first_disks.isdisjoint(second_disks), 'repeated host storage identity')
    left, right = first[0]['raw'], second[0]['raw']
    for key in ('hostname', 'uuid', 'boot'):
        check(left[key].strip().casefold() != right[key].strip().casefold(), 'repeated host identity')
    differences = sorted(key for key in a if a[key] != b[key])
    return dict(scope='inventory-comparison-only', differences=differences,
                kernel_packages_match=not {'kernel_image_package', 'kernel_modules_package'}.intersection(differences),
                physical_independence_verified=False, checkpoint_class_verified=False, admission=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest='mode', required=True)
    modes.add_parser('capture').add_argument('disk')
    for mode in ('boot-review', 'boot-template-review'):
        boot = modes.add_parser(mode)
        boot.add_argument('inventory')
        boot.add_argument('inventory_sha256')
        if mode == 'boot-template-review':
            boot.add_argument('template_sha256')
    verify_args = modes.add_parser('verify')
    inputs = ('inventory', 'inventory_sha256', 'pins', 'pins_sha256', 'directory')
    for arg in inputs:
        verify_args.add_argument(arg)
    pair = modes.add_parser('compare')
    for host in ('--first', '--second'):
        pair.add_argument(host, nargs=len(inputs), metavar=inputs, required=True)
    args = parser.parse_args()
    if args.mode in ('capture', 'boot-review', 'boot-template-review'):
        check(sys.flags.isolated and sys.dont_write_bytecode and not sys.stdout.isatty(),
              'use -IB and private output')
        if args.mode == 'capture':
            result = capture(args.disk)
        elif args.mode == 'boot-template-review':
            result = boot_template_review(args.inventory, args.inventory_sha256, args.template_sha256)
        else:
            result = boot_review(args.inventory, args.inventory_sha256)
    elif args.mode == 'compare':
        result = compare(reviewed_inputs(*args.first), reviewed_inputs(*args.second))
    else:
        result = verify(*reviewed_inputs(args.inventory, args.inventory_sha256, args.pins, args.pins_sha256,
                                         args.directory))
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, RuntimeError, TypeError, KeyError, AttributeError, IndexError, subprocess.SubprocessError):
        sys.exit('LW18 evidence refused')
