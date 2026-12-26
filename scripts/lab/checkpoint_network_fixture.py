from checkpoint_network_cycle_count import MAX_NETWORK_REQUESTS,MAX_NETWORK_LEDGER_BYTES
"""Public-witness workload composed with the managed disk checkpoint strategy.

One live process owns the sequence and any in-flight request through snapshots.
This module does not open host gates, alter allocation, or claim TCP survival.
"""
import base64
import datetime
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import stat
import subprocess
import time
from urllib.parse import urlsplit


# The witness unit in network_endpoint_transition and the checkpoint
# client agree on this size. Generic protocol vectors use other sizes.
WITNESS_PAYLOAD_BYTES = 32768


def canonical_utc(value):
    # Go time.Time emits UTC RFC3339Nano without trailing fractional zeros.
    # Check calendar fields separately so nanoseconds are never rounded.
    if type(value) is not str or not re.fullmatch(
            r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{0,8}[1-9])?Z', value, re.ASCII):
        return False
    try:
        datetime.datetime.fromisoformat(value[:19])
    except ValueError:
        return False
    return value != '0001-01-01T00:00:00Z'


def check(ok, message):
    if not ok:
        raise RuntimeError(message)


def private_secret(path):
    check(Path(path).is_absolute(), 'Credential file path must be absolute')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        st = os.fstat(fd)
        check(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and
              stat.S_IMODE(st.st_mode) == 0o600 and st.st_nlink == 1 and st.st_size in (64, 65),
              'Unsafe network fixture credential file')
        raw = os.read(fd, 66)
        check(re.fullmatch(b'[0-9a-f]{64}\n?', raw), 'Invalid network fixture credential encoding')
        return bytes.fromhex(raw.decode().strip())
    finally:
        os.close(fd)


def payload(run_id, sequence, direction, size):
    return b''.join(hashlib.sha256(
        f'agents-cloud-lab-network-payload-v1\n{run_id}\n{sequence}\n{direction}\n{size}\n{i}\n'.encode()
    ).digest() for i in range((size + 31) // 32))[:size]


def canonical(value):
    return json.dumps(value, separators=(',', ':'), ensure_ascii=False).encode()


def validate_progress(p, *, run_id, endpoint, secret):
    check(p.get('version') == 1 and p.get('run_id') == run_id and
          p.get('endpoint') == endpoint.rstrip('/') + '/v1/exchange' and
          p.get('local_contract_only') is False and p.get('different_filesystems') is True,
          'Network progress scope mismatch')
    check(ipaddress.ip_address(p['pinned_ipv4']).version == 4 and ipaddress.ip_address(p['pinned_ipv4']).is_global,
          'Network witness address is not public IPv4')
    seq, size = p.get('sequence'), p.get('payload_bytes')
    check(type(seq) is int and 1 <= seq <= MAX_NETWORK_REQUESTS and type(size) is int and 1 <= size <= 65536,
          'Invalid network progress bounds')
    check(p.get('verified_request_payload_bytes') == seq * size and
          p.get('verified_response_payload_bytes') == seq * size and
          type(p.get('acknowledged_bytes_per_ledger')) is int and
          0 < p['acknowledged_bytes_per_ledger'] <= MAX_NETWORK_LEDGER_BYTES, 'Invalid acknowledged network byte counters')
    r = p.get('receipt') or {}
    request_sha = hashlib.sha256(payload(run_id, seq, 'request', size)).hexdigest()
    response = payload(run_id, seq, 'response', size)
    response_sha = hashlib.sha256(response).hexdigest()
    # ExchangeResponse's JSON tags are snake_case; the separate HMAC identity
    # below intentionally retains the Go signing struct's capitalized fields.
    check(r.get('version') == 1 and r.get('run_id') == run_id and r.get('sequence') == seq and
          r.get('payload_sha256') == request_sha and r.get('response_sha256') == response_sha and
          base64.b64decode(r.get('response', ''), validate=True) == response and
          canonical_utc(r.get('committed_at')),
          'Invalid deterministic witness receipt')
    identity = dict(Domain='agents-cloud-lab-network-request-v1', Method='POST', Path='/v1/exchange',
                    Version=1, RunID=run_id, Sequence=seq, Bytes=size, PayloadSHA256=request_sha)
    message = dict(Domain='agents-cloud-lab-network-response-v1', RequestSHA256=hashlib.sha256(canonical(identity)).hexdigest(),
                   Version=1, RunID=run_id, Sequence=seq, Bytes=size, PayloadSHA256=request_sha,
                   ResponseSHA256=response_sha, CommittedAt=r['committed_at'])
    check(hmac.compare_digest(hmac.new(secret, canonical(message), hashlib.sha256).hexdigest(), r.get('mac', '')),
          'Witness receipt authentication failed')
    return dict(version=1, run_id=run_id, sequence=seq, payload_bytes=size, payload_sha256=request_sha,
                response_sha256=response_sha, committed_at=r['committed_at'], mac=r['mac'])


def validate_network_restore(source, receipt):
    status = receipt.get('status') or {}
    proof = (status.get('evidence') or {}).get('checkpoint_network') or {}
    request, ack, stage = (proof.get(name) or {} for name in ('request', 'acknowledgement', 'stage'))
    config = request.get('target_config') or {}
    observed = ack.get('observed') or {}
    check(status.get('state') == 'running' and status.get('network_mode') == 'restricted_ipv4_egress' and
          proof.get('version') == 1 and request.get('source_config') == source['network']['config'] and
          request.get('generation') == source['network']['rebind_sequence'] + 1 and
          request.get('guest_boot_id') == source['source']['guest_boot_id'] and
          request.get('agent_epoch') == source['network']['agent_epoch'] and
          type(config.get('slot')) is int and 1 <= config['slot'] <= 32 and
          config['slot'] != request['source_config']['slot'] and
          config.get('guest_cidr') == f"10.252.0.{config['slot'] * 4 + 2}/30" and
          config.get('gateway') == f"10.252.0.{config['slot'] * 4 + 1}" and
          config.get('mac') == f"06:00:fc:00:{config['slot']:02x}:02" and
          config.get('gateway_mac') != request['source_config']['gateway_mac'],
          'Restore did not bind a changed network slot and gateway MAC')
    check(request.get('claim_sha256') == stage.get('claim_sha256') and
          all((stage.get('config') or {}).get(k) == config.get(k) for k in ('guest_cidr', 'gateway', 'mac')) and
          (stage.get('config') or {}).get('guest_ip') == f"10.252.0.{config['slot'] * 4 + 2}" and
          (stage.get('config') or {}).get('dns_server') == '1.1.1.1' and
          (stage.get('config') or {}).get('tap_name') == 'tap0' and
          stage.get('gateway_mac') == config.get('gateway_mac') and
          request.get('resume_operation_id') == stage.get('operation_id') and
          request.get('resume_command_sha256') == status.get('command_sha256') and
          (proof.get('activation') or {}).get('stage') == stage and
          ack.get('guest_boot_id') == request['guest_boot_id'] and ack.get('agent_epoch') == request['agent_epoch'] and
          ack.get('generation') == request['generation'] and observed.get('config') == config and
          observed.get('ifindex') == source['network']['ifindex'] and observed.get('up') is True and
          observed.get('ipv6_disabled') is True and observed.get('dns') == '1.1.1.1',
          'Restore network stage, guest acknowledgment and activation differ')
    return proof


# Exact source-defined CLI errors only. Unknown text, paths, credentials and
# arbitrary server error strings never enter the public diagnostic record.
UPLOAD_ERRORS = {
    b'API request rejected: not_found': 'api_not_found',
    b'API request rejected: forbidden': 'api_forbidden',
    b'API request rejected: file_stream_unavailable': 'file_stream_unavailable',
    b'API request rejected: file_stream_capacity': 'file_stream_capacity',
    b'API request rejected: conflict': 'api_conflict',
    b'API request rejected: unauthorized': 'api_unauthorized',
    b'login required': 'login_required',
    b'invalid streaming file flags': 'invalid_streaming_flags',
    b'upload stage is not writable or prepared; inspect transfer': 'upload_stage_not_prepared',
    b'upload commit not confirmed': 'upload_commit_unconfirmed',
    b'transfer stream connection failed': 'stream_connection_failed',
    b'upload not prepared': 'upload_not_prepared',
    b'upload must be regular and at most 64 MiB': 'upload_source_invalid',
    b'cannot open regular upload': 'upload_source_unavailable',
    b'context deadline exceeded': 'cli_deadline',
}
UPLOAD_PHASES = frozenset(('pending_discovery','ready','allocated','prepared','committed','releasing','released','canceled'))
UPLOAD_STATUSES = frozenset(('pending','completed','unknown','rejected'))


def upload_diagnostic(action, exit_code, stdout, stderr):
    stdout = stdout if isinstance(stdout, bytes) else b''
    stderr = stderr if isinstance(stderr, bytes) else b''
    diagnostic = dict(action=action if action in ('file-put','file-upload') else 'invalid_action', exit_code=exit_code if type(exit_code) is int and -255 <= exit_code <= 255 else None,
                      stdout_bytes=len(stdout), stderr_bytes=len(stderr), records=[], response_format='empty',
                      error_category='none' if exit_code == 0 else 'unclassified_cli_failure')
    if exit_code != 0 and len(stderr) <= 4096:
        diagnostic['error_category'] = UPLOAD_ERRORS.get(stderr.strip(), 'unclassified_cli_failure')
    if len(stdout) > 262144:
        diagnostic['response_format'] = 'oversized'
        if exit_code == 0: diagnostic['error_category'] = 'response_oversized'
        return diagnostic
    lines = [line for line in stdout.splitlines() if line.strip()]
    if len(lines) > 4:
        diagnostic['response_format'] = 'too_many_records'
        return diagnostic
    try:
        rows = [json.loads(line) for line in lines]
    except (ValueError, UnicodeError, RecursionError):
        diagnostic['response_format'] = 'invalid_json'
        return diagnostic
    if any(type(row) is not dict for row in rows):
        diagnostic['response_format'] = 'invalid_records'
        return diagnostic
    diagnostic['response_format'] = 'ndjson' if rows else 'empty'
    for row in rows:
        record = {}
        identifier = row.get('id')
        if isinstance(identifier, str) and re.fullmatch('[0-9a-f]{32}', identifier):
            record['id'] = identifier
        for field, allowed in (('phase', UPLOAD_PHASES), ('status', UPLOAD_STATUSES)):
            value = row.get(field)
            if isinstance(value, str) and value in allowed:
                record[field] = value
        receipt = row.get('receipt')
        if type(receipt) is dict and receipt.get('state') in ('committed','released'):
            record['receipt_state'] = receipt['state']
        diagnostic['records'].append(record)
    return diagnostic


def uploaded_record(action, raw):
    # Streaming upload prints admission metadata followed by its terminal record.
    # Never treat admission alone as a committed file or print returned contents.
    check(action in ('file-put', 'file-upload') and isinstance(raw, bytes) and len(raw) <= 262144,
          'Invalid network upload response bounds')
    rows = [json.loads(line) for line in raw.splitlines() if line.strip()]
    check(1 <= len(rows) <= 4 and all(type(row) is dict for row in rows), 'Invalid network upload records')
    result = rows[-1]
    identifier = result.get('id')
    check(isinstance(identifier, str) and re.fullmatch('[0-9a-f]{32}', identifier) and
          all(row.get('id') == identifier for row in rows), 'Network upload response identity changed')
    check((action == 'file-put' and len(rows) == 1 and result.get('status') == 'completed') or
          (action == 'file-upload' and result.get('phase') == 'committed' and
           (result.get('receipt') or {}).get('state') == 'committed'), 'Network upload did not commit')
    return result


class NetworkCheckpointCycles:
    """Wrap the disk strategy; the caller retains normal managed collection/cleanup.

    The runtime prefers a different slot. This fixture requires that preference
    to succeed and validates the actual typed restore evidence. No capacity
    increase or host mutation is performed here.
    """
    def __init__(self, *, disk_cycles, execute, vmctl, common, project, machine,
                 binary, credential_file, endpoint, run_id, progress, prepare_resume=None, peer_check=None, gate_observer=None):
        u = urlsplit(endpoint)
        check(u.scheme in ('http', 'https') and u.hostname and not u.username and not u.password and
              u.path in ('', '/') and not u.query and not u.fragment and
              u.port in (None, 80 if u.scheme == 'http' else 443), 'Witness requires explicit HTTP80/HTTPS443 origin')
        check(re.fullmatch('[0-9a-f]{32}', run_id), 'Invalid network run identity')
        check(prepare_resume is None or callable(prepare_resume), 'Invalid resume fixture hook')
        self.disk, self.execute, self.cycles = disk_cycles, execute, disk_cycles.cycles
        self.vmctl, self.common, self.project, self.machine = str(vmctl), list(common), project, machine
        self.binary, self.credential = Path(binary), Path(credential_file)
        self.secret, self.endpoint, self.run_id = private_secret(credential_file), endpoint.rstrip('/'), run_id
        self.progress, self.prepare_resume = progress, prepare_resume
        self.peer_check = peer_check
        self.gate_observer = gate_observer
        self.previous = None
        self.ledger_hashes = set()
        self.control = '/run/agents-cloud-network-' + run_id
        self.root_ledger = '/var/lib/agents-cloud-network-' + run_id + '.jsonl'
        self.data_ledger = '/data/agents-cloud-network-' + run_id + '.jsonl'
        self.progress.update(completed=False, cycles=[], network_activity=True, public_witness=True,
                             run_id=run_id, endpoint=self.endpoint, same_tcp_connection_required=False)

    def upload(self, action, path, name):
        args = [self.vmctl, 'user', action, *self.common, '--project', self.project, '--machine', self.machine,
                '--input', str(path), '--name', name, '--request', secrets.token_hex(16), '--timeout', '240s']
        attempts = self.progress.setdefault('uploads', [])
        check(len(attempts) < 4, 'Network upload attempt bound exceeded')
        try:
            done = subprocess.run(args, capture_output=True, timeout=245)
        except subprocess.TimeoutExpired as error:
            diagnostic = upload_diagnostic(action, None, error.stdout, error.stderr)
            diagnostic['error_category'] = 'cli_timeout'
            attempts.append(diagnostic)
            raise RuntimeError('Network fixture authenticated upload timed out') from None
        except OSError:
            attempts.append(dict(action=action, exit_code=None, records=[], error_category='cli_launch_failed'))
            raise RuntimeError('Network fixture upload CLI unavailable') from None
        diagnostic = upload_diagnostic(action, done.returncode, done.stdout, done.stderr)
        attempts.append(diagnostic)
        check(done.returncode == 0 and len(done.stdout) <= 262144, 'Network fixture authenticated upload failed')
        try:
            uploaded_record(action, done.stdout)
        except (ValueError, TypeError, RuntimeError, RecursionError):
            diagnostic['error_category'] = 'invalid_terminal_metadata'
            raise RuntimeError('Network upload terminal metadata invalid') from None
        return '/data/workspace/' + name

    def start(self):
        # This inspects actual guest files/service, rather than trusting build metadata.
        profile = json.loads(self.execute(['/bin/cat', '/etc/agents-cloud/network-rebind-profile.json']))
        check(profile == dict(version=1, interface='eth0', capability='network-rebind-v1', dns='1.1.1.1',
                              ipv6_disabled=True, initial_rebind_sequence=0), 'Guest network profile differs')
        self.execute(['/bin/sh', '-c', "set -eu; test ! -L /etc/resolv.conf; test \"$(stat -c '%u:%g:%a:%h' /etc/resolv.conf)\" = 0:0:644:1; test \"$(cat /etc/resolv.conf)\" = 'nameserver 1.1.1.1'; test \"$(cat /proc/sys/net/ipv6/conf/eth0/disable_ipv6)\" = 1; /usr/sbin/ip -V >/dev/null; /usr/sbin/sysctl -V >/dev/null; systemctl show guest-agent -p ExecStart --value | grep -q -- --firecracker-network-rebind; for u in systemd-networkd.service systemd-resolved.service NetworkManager.service; do test \"$(systemctl is-enabled \"$u\" 2>/dev/null || :)\" = masked; done"])
        self.execute(['/bin/sh', '-c', 'set -eu; systemctl is-active --quiet guest-file-stream.service; systemctl show guest-file-stream.service -p ExecStart --value | grep -q -- --file-stream'])
        self.progress['guest_file_stream_ready'] = True
        from checkpoint_joint_capacity import BEFORE_PROBE_SCRIPT, RESERVE, joint_limit, parse_probe
        try:
            before = parse_probe(self.execute(['/bin/sh', '-c', BEFORE_PROBE_SCRIPT]))
            binary = self.binary.lstat()
            check(stat.S_ISREG(binary.st_mode), 'Expected a regular network client')
            # Reject insufficient capacity before either upload. Repeat after
            # startup, retaining the lower bound even if free space increased.
            # One initial ACK, then two advancing observations per cycle.
            # Exhausting the cap is itself a stop condition.
            check(joint_limit(before, before, binary.st_size) >= 2 * self.cycles + 2,
                  'Insufficient joint disk headroom for requested cycles')
        except ValueError as exc:
            raise RuntimeError('Insufficient or invalid joint disk headroom') from exc
        self.progress['ledger_disk_preflight'] = dict(
            root_available_bytes=before['root']['available_bytes'],
            data_available_bytes=before['data']['available_bytes'],
            max_bytes_per_ledger=MAX_NETWORK_LEDGER_BYTES, reserve_bytes_per_filesystem=RESERVE)
        self.progress['joint_capacity'] = dict(before=before, client_bytes=binary.st_size)
        client = self.upload('file-upload', self.binary, 'network-client-' + self.run_id)
        key = self.upload('file-put', self.credential, 'network-key-' + self.run_id)
        self.execute(['/usr/bin/install', '-d', '-m', '0700', self.control])
        self.execute(['/usr/bin/install', '-m', '0700', client, self.control + '/client'])
        self.execute(['/usr/bin/install', '-m', '0600', key, self.control + '/credential'])
        self.execute(['/bin/rm', '--', key])
        self.execute(['/usr/bin/systemd-run', '--quiet', '--collect', '--unit=agents-cloud-network-' + self.run_id,
                      '--property=RuntimeMaxSec=43200', '--property=MemoryMax=134217728', '--property=TasksMax=32',
                      '--property=NoNewPrivileges=yes', self.control + '/client', '--endpoint', self.endpoint,
                      '--credential-file', self.control + '/credential', '--run-id', self.run_id,
                      '--root-ledger', self.root_ledger, '--data-ledger', self.data_ledger,
                      '--progress-file', self.control + '/progress.json', '--retry-window', '5m',
                      '--payload-bytes', str(WITNESS_PAYLOAD_BYTES)])

    def observe(self):
        # Atomic client publication is copied once so chunked authenticated exec
        # cannot combine two generations of a >16KiB progress JSON document.
        if self.previous is None:
            status = self.execute(['/bin/sh', '-c', 'if test -s ' + shlex.quote(self.control + '/progress.json') + '; then printf ready; else printf waiting; fi'])
            check(status in ('ready', 'waiting'), 'Invalid initial network progress probe')
            if status == 'waiting':
                return None
        snap = self.control + '/observation.json'
        self.execute(['/bin/cp', '--', self.control + '/progress.json', snap])
        size = int(self.execute(['/usr/bin/stat', '-c', '%s', snap]).strip())
        check(0 < size <= 192 << 10, 'Network progress unavailable or oversized')
        raw = ''.join(self.execute(['/usr/bin/dd', 'if=' + snap, 'bs=14000', 'skip=' + str(i),
                                   'count=1', 'status=none']) for i in range((size + 13999) // 14000))
        p = json.loads(raw)
        check(type(p.get('payload_bytes')) is int and p['payload_bytes'] == WITNESS_PAYLOAD_BYTES
              and canonical_utc(p.get('process_started_at')), 'Invalid checkpoint client profile')
        # The client publishes a bound sequence-zero state before its first HTTP
        # attempt. Let that same process reconnect within the startup budget.
        if self.previous is None and p.get('sequence') == 0:
            check(p.get('version') == 1 and p.get('run_id') == self.run_id and
                  p.get('endpoint') == self.endpoint + '/v1/exchange' and p.get('receipt') is None and
                  p.get('local_contract_only') is False and p.get('different_filesystems') is True,
                  'Invalid initial network client scope')
            return None
        receipt = validate_progress(p, run_id=self.run_id, endpoint=self.endpoint, secret=self.secret)
        pid = p.get('pid')
        check(type(pid) is int and pid > 1, 'Invalid network process identity')
        identity = self.execute(['/bin/sh', '-c', f"set -eu; awk '{{print $22}}' /proc/{pid}/stat; cat /proc/sys/kernel/random/boot_id"]).splitlines()
        check(len(identity) == 2 and identity[0].isdigit(), 'Network process disappeared')
        count = p['acknowledged_bytes_per_ledger']
        hashes = []
        for path in (self.root_ledger, self.data_ledger):
            quote = shlex.quote(path)
            actual_bytes = int(self.execute(['/bin/sh', '-c', f'head -c {count} {quote} | wc -c']).strip())
            check(actual_bytes == count, 'Acknowledged network ledger prefix was truncated')
            if self.previous:
                old = self.execute(['/bin/sh', '-c', f'head -c {self.previous["ledger_bytes"]} {quote} | sha256sum']).split()[0]
                check(old == self.previous['ledger_sha256'], 'Previously acknowledged network ledger changed')
            digest = self.execute(['/bin/sh', '-c', f'head -c {count} {quote} | sha256sum']).split()[0]
            last = json.loads(self.execute(['/bin/sh', '-c', f'head -c {count} {quote} | tail -n 1']))
            check(last == receipt, 'Network progress differs from durable ledger acknowledgment')
            hashes.append(digest)
        check(hashes[0] == hashes[1], 'Network acknowledgment ledgers differ')
        observed = dict(pid=pid, start_ticks=int(identity[0]), boot_id=identity[1], sequence=p['sequence'],
                        process_started_at=p['process_started_at'], ledger_bytes=count, ledger_sha256=hashes[0],
                        verified_request_payload_bytes=p['verified_request_payload_bytes'],
                        verified_response_payload_bytes=p['verified_response_payload_bytes'],
                        connections_opened=p['connections_opened'], retries=p['retries'], receipt=receipt,
                        pinned_ipv4=p['pinned_ipv4'])
        return self._record_observation(observed)

    def _record_observation(self, observed):
        if self.previous:
            check(all(observed[k] == self.previous[k] for k in ('pid', 'start_ticks', 'boot_id', 'process_started_at', 'pinned_ipv4')),
                  'Network workload restarted or changed witness identity')
            check(observed['sequence'] >= self.previous['sequence'], 'Network sequence regressed')
        if self.previous and observed['sequence'] == self.previous['sequence']:
            check(observed == self.previous, 'Network acknowledgment changed at the same sequence')
        else:
            check((not self.previous or observed['ledger_bytes'] > self.previous['ledger_bytes'])
                  and observed['ledger_sha256'] not in self.ledger_hashes,
                  'Network ledger prefix did not advance')
            self.ledger_hashes.add(observed['ledger_sha256'])
        self.previous = observed
        return observed

    def advancing(self, baseline=None):
        deadline = time.monotonic() + 60
        while True:
            observed = self.observe()
            if observed is not None and (baseline is None or observed['sequence'] > baseline['sequence']):
                return observed
            check(time.monotonic() < deadline, 'Network workload stopped advancing')
            self.execute(['/bin/sleep', '1'])

    def suspend(self, cycle, cli, current):
        if cycle == 0:
            self.start()
            from checkpoint_joint_capacity import PROBE_SCRIPT, joint_limit, parse_probe
            capacity = self.progress['joint_capacity']
            try:
                # Keep the existing startup delay and guest command count.
                after = parse_probe(self.execute(['/bin/sh', '-c', '/bin/sleep 3 || exit 1\n' + PROBE_SCRIPT]))
                limit = joint_limit(capacity['before'], after, capacity['client_bytes'])
            except ValueError as exc:
                raise RuntimeError('Joint disk headroom changed or insufficient') from exc
            check(limit >= 2 * self.cycles + 2, 'Insufficient joint disk headroom for requested cycles')
            devices = {key: after[key]['device'] for key in ('root', 'data')}
            self.disk.configure_network_limit(limit, filesystem_devices=devices)
            capacity.update(after=after, max_records=limit)
        if self.peer_check is not None:
            self.progress.setdefault("peer_checks", []).append(self.peer_check(cycle, "before_suspend", current))
        first = self.advancing()
        self.before = self.advancing(first)
        return self.disk.suspend(cycle, cli, current)

    def resume(self, cycle, cli, suspended):
        self.source_manifest = suspended['suspend_receipt']['manifest']
        self.checkpoint_id, self.cli = suspended['id'], cli
        if self.prepare_resume is not None:
            self.prepare_resume(cycle, suspended)
        if self.gate_observer is not None:
            return self.gate_observer.resume(cycle=cycle,suspended=suspended,before=self.before,control=self.control,call=lambda:self.disk.resume(cycle,cli,suspended))
        return self.disk.resume(cycle, cli, suspended)

    def after_resume(self, cycle, current):
        self.disk.after_resume(cycle, current)
        checkpoint = self.cli('checkpoint', checkpoint_id=self.checkpoint_id)
        proof = validate_network_restore(self.source_manifest, checkpoint['resume_receipt'])
        after = self.advancing(self.before)
        if self.peer_check is not None:
            self.progress.setdefault("peer_checks", []).append(self.peer_check(cycle, "after_resume", current))
        self.progress['cycles'].append(dict(cycle=cycle + 1, before=self.before, after=after,
                                            machine_generation=current['generation'], network_restore=proof))
        self.progress.update(verified_cycles=len(self.progress['cycles']), stage='cycle_verified')
        if cycle + 1 == self.cycles:
            self.progress.update(completed=True, same_ram_network_process=True,
                                 authenticated_receipt_progress=True, durable_ledger_prefixes_verified=True)
