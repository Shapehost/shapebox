"""Offline cross-check of a complete current controller directory. No SSH or secrets."""
import argparse
import json
import os
from pathlib import Path
import stat
import sys

if sys.flags.isolated:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from checkpoint_network_cycle_count import MAX_WITNESS_SAMPLE_ROWS
from checkpoint_network_cycle_evidence import digest
from checkpoint_network_terminal import terminal_client
from checkpoint_network_witness_controller import (MAX_REPORT, MAX_SAMPLES, MAX_WINDOWS, document,
                                                   final_summary, require, validate_acceptance)


def wire(value):
    # The controller writes compact JSON with a final newline. Compare the
    # bytes so booleans and numeric fields cannot stand in for one another.
    return json.dumps(value, separators=(',', ':'), allow_nan=False).encode() + b'\n'


def replay(read, expected_sha256, run, cycles):
    acceptance = read('acceptance.json', 1 << 20)
    require(digest(acceptance) == expected_sha256, 'Acceptance pin mismatch')
    report = read('lab-result.json', MAX_REPORT)
    marker = read('gate-released.json', 1 << 20)
    summary = final_summary(read('run-stdout.log', MAX_REPORT))
    clocks = read('clock-windows.jsonl', MAX_WINDOWS * 1024)
    require(clocks.endswith(b'\n') and clocks.count(b'\n') <= MAX_WINDOWS, 'Invalid clock stream')
    windows = [document(line, 1023) for line in clocks.splitlines()]
    for name, row in [('before', windows[0]), ('after', windows[-1])]:
        require(read('clocks-' + name + '.json', 1024) == wire({k: row[k] for k in ('witness', 'lab')}),
                'Clock endpoint mismatch')
    samples = read('validated-witness-samples.jsonl', MAX_SAMPLES)
    require(samples.count(b'\n') <= MAX_WITNESS_SAMPLE_ROWS and samples.endswith(b'\n')
            and read('collected-witness-samples.jsonl', MAX_SAMPLES) == samples
            and read('witness-samples.jsonl', MAX_SAMPLES).startswith(samples), 'Sample prefix differs')
    proof = validate_acceptance(report_raw=report, gate_raw=marker, samples_raw=samples, summary=summary,
                                clocks={'windows': windows}, run_id=run, expected_cycles=cycles)
    proof['clock_windows_sha256'] = digest(clocks)
    terminal = wire(terminal_client(report, proof))
    require(read('terminal-client.json', 1 << 20) == terminal, 'Terminal proof differs')
    proof['terminal_client_sha256'] = digest(terminal)
    require(wire(proof) == acceptance, 'Recomputed acceptance differs')
    return dict(scope='offline_witness_replay', acceptance_sha256=expected_sha256, cycles=cycles, authority=False)


def verify(directory, expected_sha256, run, cycles):
    root = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        initial = os.fstat(root)
        require(initial.st_uid == os.geteuid() and stat.S_IMODE(initial.st_mode) == 0o700, 'Unsafe evidence directory')
        for name in ('failure.json', 'clock-error.json', 'clock-final-error.json'):
            try:
                os.stat(name, dir_fd=root, follow_symlinks=False)
            except FileNotFoundError:
                continue
            raise ValueError('Failure marker present')
        seen = {}

        def read(name, limit):
            fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=root)
            with os.fdopen(fd, 'rb') as stream:
                st = os.fstat(fd)
                require(stat.S_ISREG(st.st_mode) and st.st_uid == initial.st_uid and st.st_nlink == 1
                        and stat.S_IMODE(st.st_mode) == 0o600 and 0 < st.st_size <= limit, 'Unsafe evidence file')
                data = stream.read(limit + 1)
                require(len(data) == st.st_size, 'Evidence length changed')
                seen[name] = st
                return data

        result = replay(read, expected_sha256, run, cycles)
        for name, before in seen.items():
            after = os.stat(name, dir_fd=root, follow_symlinks=False)
            require(os.path.samestat(before, after) and before.st_ctime_ns == after.st_ctime_ns, 'Evidence changed')
        require(os.path.samestat(initial, os.lstat(directory)) and initial.st_ctime_ns == os.fstat(root).st_ctime_ns,
                'Evidence directory changed')
        return result
    finally:
        os.close(root)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory')
    parser.add_argument('--acceptance-sha256', required=True)
    parser.add_argument('--run-id', required=True)
    parser.add_argument('--cycles', required=True, choices=(2, 100), type=int)
    args = parser.parse_args()
    try:
        print(json.dumps(verify(args.directory, args.acceptance_sha256, args.run_id, args.cycles)))
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, OSError, OverflowError, RecursionError):
        sys.exit('Offline witness replay refused')
