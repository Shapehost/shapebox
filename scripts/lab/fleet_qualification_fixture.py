"""Opt-in two-real-renewal proof; no clock, lease or database manipulation."""
from datetime import datetime, timezone
import json
import os
import secrets
import time


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def run_fleet_qualification(report, identity, endpoint, template, cgroup, request, guest_exec, await_machine):
    started = time.monotonic()
    deadline = started + 2100
    progress = report / 'fleet-qualification-progress.json'
    result = {'scope': 'two real automatic qualification renewals with two networked guests',
              'clock_or_expiry_modified': False, 'renewals': [], 'passed': False}

    def save():
        temporary = progress.with_suffix('.tmp')
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'w') as stream:
            json.dump(result, stream, indent=2)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, progress)

    def accepted():
        # Never retain the full identity, certificate, session or private key.
        state = json.loads(identity.read_text()).get('qualification', {})
        value = state.get('accepted')
        if not value:
            return None
        keys = ('challenge_id', 'generation_sha256', 'receipt_sha256', 'accepted_at', 'valid_until')
        return {key: value[key] for key in keys}

    def timestamp(value):
        return datetime.fromisoformat(value.replace('Z', '+00:00'))

    try:
        until = time.monotonic() + 90
        initial = None
        while time.monotonic() < until:
            initial = accepted()
            code, nodes = request('/v1/nodes')
            if initial and code == 200 and len(nodes['nodes']) == 1 and nodes['nodes'][0]['state'] == 'Ready':
                break
            time.sleep(.5)
        else:
            raise RuntimeError('Qualification lane failed initial fresh acceptance')
        result['initial'] = initial
        pair = []
        for _ in range(2):
            code, item = request(endpoint, {'key': secrets.token_hex(16), 'template_id': template}, admin=True)
            require(code == 202, 'Renewal guest admission failed')
            pair.append(item['machine'])
        require(request(endpoint, {'key': secrets.token_hex(16), 'template_id': template}, admin=True)[0] == 409,
                'Maintenance reserve became tenant capacity')
        markers, pids, boots = {}, {}, {}
        for machine in pair:
            await_machine('running', machine['id'])
            op = machine['current_operation_id']
            pids[op] = (cgroup / op / 'cgroup.procs').read_text().split()
            require(len(pids[op]) == 1, 'Renewal guest PID ownership ambiguous')
            boots[op] = guest_exec(op, ['/bin/busybox', 'cat', '/proc/sys/kernel/random/boot_id'])
            markers[op] = secrets.token_hex(16)
            guest_exec(op, ['/bin/sh', '-c', 'printf "%s" "$1" > /data/renewal-marker; printf "%s" "$1" > /renewal-marker; /bin/busybox sync', 'sh', markers[op]])
        result.update(two_running=True, third_tenant_denied=True, third_tenant_denial_scope='control-plane tenant capacity; helper reserve accounting has separate focused tests')
        save()

        def verify_guests():
            code, listing = request(endpoint)
            require(code == 200, 'Renewal machine inventory unavailable')
            indexed = {item['id']: item for item in listing['machines']}
            for machine in pair:
                current = indexed[machine['id']]
                op = machine['current_operation_id']
                require(current['observed_state'] == 'running' and current.get('runtime_current') is True and current['generation'] == machine['generation'] and current['current_operation_id'] == op,
                        'Renewal changed tenant lifecycle')
                require((cgroup / op / 'cgroup.procs').read_text().split() == pids[op], 'Renewal replaced tenant PID')
                require(guest_exec(op, ['/bin/busybox', 'cat', '/proc/sys/kernel/random/boot_id']) == boots[op], 'Renewal rebooted tenant')
                require(guest_exec(op, ['/bin/busybox', 'cat', '/data/renewal-marker']) == markers[op], 'Renewal changed tenant data')
                require(guest_exec(op, ['/bin/busybox', 'cat', '/renewal-marker']) == markers[op], 'Renewal changed tenant root data')
                guest_exec(op, ['/bin/busybox', 'wget', '-T', '4', '-q', '-O', '/dev/null', 'http://example.com'])

        previous = initial
        next_probe = 0
        while len(result['renewals']) < 2:
            require(time.monotonic() < deadline, 'Two real qualification renewals exceeded 35-minute bound')
            now = datetime.now(timezone.utc)
            current = accepted()
            if current and current['challenge_id'] != previous['challenge_id']:
                require(current['generation_sha256'] == initial['generation_sha256'], 'Steady-state qualification generation drifted')
                require(current['receipt_sha256'] != previous['receipt_sha256'], 'Renewal reused old receipt')
                require(timestamp(current['accepted_at']) < timestamp(previous['valid_until']) and timestamp(current['valid_until']) > timestamp(previous['valid_until']),
                        'Renewal failed to replace qualification before expiry')
                elapsed = (timestamp(current['accepted_at']) - timestamp(previous['accepted_at'])).total_seconds()
                require(780 <= elapsed <= 900, 'Renewal did not occur in the real 15-minute lease window')
                verify_guests()
                result['renewals'].append(current)
                previous = current
                save()
            require(now < timestamp(previous['valid_until']), 'Qualification expired while fleet remained active')
            if time.monotonic() >= next_probe:
                verify_guests()
                result['elapsed_seconds'] = round(time.monotonic() - started, 3)
                result['last_verified_at'] = now.isoformat()
                save()
                next_probe = time.monotonic() + 30
            time.sleep(1)
        verify_guests()
        for machine in pair:
            require(request(endpoint + '/' + machine['id'] + '/delete', {'key': secrets.token_hex(16)}, admin=True)[0] == 202,
                    'Renewed fleet deletion was rejected')
            await_machine('deleted', machine['id'])
        require(all(not (cgroup / machine['current_operation_id']).exists() for machine in pair), 'Renewal guest runtime residue')
        result.update(passed=True, peer_pid_boot_data_network_preserved=True, both_deleted=True,
                      elapsed_seconds=round(time.monotonic() - started, 3))
        return result
    finally:
        save()
