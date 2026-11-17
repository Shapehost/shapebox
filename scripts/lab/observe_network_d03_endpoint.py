#!/usr/bin/env python3
"""Read-only d03 witness-endpoint observation in the failed-endpoint schema.

Root on the endpoint only. Composes the reviewed D03Host/FailedArchiveHost read
path: machine, unit and binary pins, exact running service, authenticated
consumed journal, ownership-lock binding, the seven pinned transition
directories, the four nested fresh identities and the current lineage. It never
stops, starts or signals the service, takes no lock and writes exactly one new
0600 file. The credential is read to authenticate the journal and is never
printed, written or digested into the output.
"""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys

sys.dont_write_bytecode = True  # the staged package must stay byte-identical to its manifest
import plan_network_d03_retirement as profile
import plan_failed_network_witness_retirement as legacy
from archive_network_d03_witness import D03Host
from network_endpoint_transition import STATE, TRANSITIONS, check, read_file, read_credential, digest, json_bytes, write_new, protected_package_path

SCOPE = 'failed_endpoint_readonly_observation'


def utc(value): return value.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')


def flock_holders(raw, device, inode):
    """Holders of /proc/locks entries for one file, as (kind, access, pid)."""
    want = (os.major(device), os.minor(device), inode); found = []
    for line in raw.decode('ascii', 'replace').splitlines():
        fields = line.split()
        if len(fields) < 6 or '->' in fields: continue  # waiters are not holders
        try:
            major, minor, number = fields[5].split(':')
            identity = (int(major, 16), int(minor, 16), int(number))
        except ValueError: continue
        if identity == want: found.append((fields[1], fields[3], int(fields[4])))
    return found


class ObserverHost(D03Host):
    def proc_locks(self): return self.path('/proc/locks').read_bytes()

    def observe(self, now=None):
        now = now or datetime.now(timezone.utc)
        machine = read_file(self.path('/etc/machine-id'), 128, 0).decode().strip()
        check(machine == profile.MACHINE)
        unit = self.unit_and_binary(dict(endpoint=dict(machine_id=machine, unit_sha256=profile.ENDPOINT_UNIT)))
        runtime = self.runtime()
        check(runtime['active'] and runtime['pid'] > 0 and int(runtime['start_ticks']) > 0)
        check(runtime['binary_path'] == self.binary and runtime['binary_sha256'] == profile.ENDPOINT_BINARY)
        self.cgroup_identity()
        key = read_credential(self.path(self.credential), self.uid)
        state = self.authenticated_state(self.path(STATE), key)
        check(state['run_id'] == profile.RUN and state['sequence'] >= profile.MIN_SEQUENCE)
        check(not os.path.lexists(self.path(TRANSITIONS) / self.transition_name()))
        # History: exactly the seven pinned directories and bytes, the four nested
        # identities, the authenticated sequence-1045 archive, and the current
        # directory/lock lineage of the zero-sequence activation.
        self.no_pending_transition(self.path(TRANSITIONS))
        # The running service, not merely a file, holds the bound ownership lock.
        holders = flock_holders(self.proc_locks(), state['lock_device'], state['lock_inode'])
        check(holders == [('FLOCK', 'WRITE', runtime['pid'])])
        # The snapshot must be stable: no restart and no journal commit meanwhile.
        check(self.runtime() == runtime and self.authenticated_state(self.path(STATE), key) == state)
        value = dict(version=1, scope=SCOPE, observed_at=utc(now), run_id=state['run_id'], machine_id=machine,
                     binary_sha256=runtime['binary_sha256'], unit_sha256=digest(unit), journal_sha256=state['journal_sha256'],
                     sequence=state['sequence'], payload_bytes=32768, max_sequence=200000,
                     journal_authenticated=True, lock_binding_verified=True, state_entries=['owner.lock', 'state.json'],
                     service_active=True, service_pid=runtime['pid'], service_start_ticks=int(runtime['start_ticks']),
                     credential_path=self.credential)
        # Exactly the planner's failed-endpoint schema, validated before writing.
        legacy.validate_endpoint(value, profile, now)
        return value


def is_root(): return os.geteuid() == 0 and sys.platform.startswith('linux')


def main(argv=None, host=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True)
    a = parser.parse_args(argv)
    check(is_root())
    out = Path(a.output); check(out.is_absolute()); protected_package_path(out.parent, os.geteuid()); check(not os.path.lexists(out))
    raw = json_bytes((host or ObserverHost()).observe())
    write_new(out, raw, 0o600)
    print(json.dumps(dict(observed=True, execution_allowed=False, endpoint_observation_sha256=digest(raw),
                          sequence=json.loads(raw)['sequence']), sort_keys=True))
    return 0


if __name__ == '__main__':
    try: raise SystemExit(main())
    except SystemExit: raise
    except Exception:
        print('{"observed":false,"execution_allowed":false,"error":"d03_endpoint_observation_rejected"}')
        raise SystemExit(1)
