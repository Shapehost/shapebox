"""Offline inventory of pre-rename service references in seven pinned lab runbooks.

Read a trusted checkout only. Never import or execute a payload. A clean
scan means no known literal matches, never permission to run a drill.
"""
import hashlib
from pathlib import Path
import re
import sys


ROOT = Path(__file__).resolve().parents[2]
BOOKS = {
    'ckp22_lab02': ('ckp22-host-stack-drill',),
    'm3_fault_psvn': ('m3-fault-drivers-p1-s1-v1-n1',),
    'lw_lab02': ('lw4-create-family-kills', 'lw6-hostile-guest-network', 'lw7-oom-drill'),
    'lw5_lab02': ('checkpoint-fault-gates',),
    'lw9_lab02': ('object-store-provider-acceptance',),
}
ROW = re.compile(r'^\| `(scripts/lab/[\w-]+/[\w-]+\.sh)`[^|]*\| `([a-f0-9]{64})` \|$')


def service_names(root):
    # Derive the historical spellings from the current product contract.
    # Require review again if the service layout itself changes.
    sources = {
        'serviceinstall/plan.go': ('const helperUnitName = "shapebox-helper.service"',
                                   'const nodeUnitName = "shapebox-node.service"',
                                   'const configRoot = "/etc/shapebox-services"'),
        'serviceinstall/apply.go': ('nc.HelperSocket = "/run/shapebox-helper/helper.sock"',),
        'localhelper/checkpoint_resume_diagnostic.go': ('const FailureCauseHeader = "X-Shapebox-Failure-Cause"',),
    }
    names = {}
    for path, declarations in sources.items():
        lines = [line.strip() for line in (root / 'internal' / path).read_text().splitlines()]
        for declaration in declarations:
            if lines.count(declaration) != 1:
                raise ValueError('review service contract in ' + path)
            name = declaration.split('"')[1]
            names[name.lower().replace('shapebox', 'agents-cloud')] = name
    return names


def inventory(root, folder, books):
    files = sorted((root / 'scripts/lab' / folder).glob('*.sh'))
    pins = {}
    for book in books:
        count = len(pins)
        for line in (root / 'docs/runbooks' / (book + '.md')).read_text().splitlines():
            if not line.startswith('| `scripts/lab/' + folder + '/') or '.sh`' not in line:
                continue
            row = ROW.fullmatch(line)
            if not row or row[1] in pins:
                raise ValueError('invalid or duplicate shell pin in ' + book)
            pins[row[1]] = row[2]
        if len(pins) == count:
            raise ValueError('missing shell pins in ' + book)
    if {p.relative_to(root).as_posix() for p in files} != set(pins):
        raise ValueError('shell inventory differs in ' + folder)
    for path in files:
        key = path.relative_to(root).as_posix()
        if path.is_symlink() or not path.is_file():
            raise ValueError('expected regular payload ' + key)
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != pins[key]:
            raise ValueError('payload differs from pin ' + key)
        yield key, data.decode('utf-8')


def review(root):
    names = service_names(root)
    result = {}
    for folder, books in BOOKS.items():
        for path, text in inventory(root, folder, books):
            result[path] = [(number, current) for number, line in enumerate(text.splitlines(), 1)
                            if not line.lstrip().startswith('#')
                            for old, current in names.items() if old in line.lower()]
    return result


def main():
    try:
        result = review(ROOT)
    except (ValueError, OSError) as exc:
        print('Incomplete review:', exc, file=sys.stderr)
        return 2
    for path, matches in result.items():
        detail = ', '.join(f'line {number} conflicts with {current}' for number, current in matches)
        print(path, detail or 'no known literal matches')
    held = sum(bool(matches) for matches in result.values())
    print(f'{len(result)} pinned shell payloads reviewed, {held} with legacy references')
    return int(held > 0)


if __name__ == '__main__':
    sys.exit(main())
