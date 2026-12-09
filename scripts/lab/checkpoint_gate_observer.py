"""Lab-only hardware breakpoint observer; no production fault flags or hooks.

The exact helper is briefly stopped at activateCheckpointNetwork entry. Its
separate VMM and guest continue running. Controller-side public witness samples
are REQUIRED to complete acceptance; this module does not claim that evidence.
"""
import base64
import datetime
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import selectors
import signal
import socket
import stat
import struct
import subprocess
import time
import threading

from checkpoint_ack_fixture import check, process_identity, publish, read_private

SYMBOL = 'github.com/shapehost/shapebox/internal/hostruntime.(*persistentSession).activateCheckpointNetwork'
HEX32 = re.compile(r'[0-9a-f]{32}')
HEX64 = re.compile(r'[0-9a-f]{64}')


def exception_kind(error):
    for cls,name in ((InterruptedError,'interrupted'),(subprocess.TimeoutExpired,'subprocess_timeout'),
                     (TimeoutError,'timeout'),(OSError,'os_error'),(RuntimeError,'runtime_error'),
                     (ValueError,'value_error')):
        if isinstance(error,cls):return name
    return 'other'


def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='microseconds').replace('+00:00', 'Z')


def pin_binary(path, digest):
    check(Path(path).is_absolute() and HEX64.fullmatch(digest or ''), 'Invalid observer executable pin')
    before = Path(path).lstat()
    check(stat.S_ISREG(before.st_mode) and before.st_uid == 0 and not before.st_mode & 0o022 and
          before.st_nlink == 1 and 0 < before.st_size <= 128 << 20, 'Unsafe observer executable')
    with open(path, 'rb') as stream:
        check(os.path.samestat(before, os.fstat(stream.fileno())), 'Observer executable replaced')
        hasher = hashlib.sha256()
        for chunk in iter(lambda: stream.read(1 << 20), b''):
            hasher.update(chunk)
        actual = hasher.hexdigest()
    check(actual == digest and os.path.samestat(before, Path(path).lstat()), 'Observer executable pin differs')
    return before


def command(*args):
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=3)
    check(result.returncode == 0 and len(result.stdout) <= 256 << 10, 'Bounded observer command failed')
    return json.loads(result.stdout)


class HardwareBoundary:
    """GDB/MI all-stop hardware breakpoint on exactly one pinned helper."""
    def __init__(self, *, pid, binary, digest, resolver, resolver_digest, diagnostic=None):
        self.diagnostic = diagnostic if diagnostic is not None else {}
        self.started = time.monotonic()
        self.stage = 'identity'
        self.stage_started = self.started
        self.line_count = 0
        self.event_counts = dict(stop=0,result=0,notify=0,stream=0,prompt=0,other=0)
        self.identity = process_identity(pid)
        self.pidfd = os.pidfd_open(pid)
        self.gdb = self.selector = None
        self.events, self.token, self.buffer, self.total = [], 0, b'', 0
        self.running = False
        self.detached = False
        try:
            self.set_stage('pin_executable')
            binary_pin = pin_binary(binary, digest)
            check((self.identity['executable_device'], self.identity['executable_inode']) ==
                  (binary_pin.st_dev, binary_pin.st_ino), 'Helper executable incarnation differs')
            status = Path('/proc', str(pid), 'status').read_text()
            check(re.search(r'^TracerPid:\s+0$', status, re.M), 'Helper already traced')
            check(Path('/proc', str(pid), 'stat').read_text().rsplit(')', 1)[1].split()[0] not in ('T', 't'), 'Helper already stopped')
            for namespace in ('mnt', 'net'):
                check(os.path.samestat(os.stat('/proc/self/ns/' + namespace),
                                      os.stat('/proc/' + str(pid) + '/ns/' + namespace)),
                      'Helper inspection namespace differs')
            pin_binary(resolver, resolver_digest)
            self.set_stage('resolve_symbol')
            symbol = command(str(resolver), '--binary', str(binary), '--sha256', digest)
            check(symbol.get('version') == 1 and symbol.get('symbol') == SYMBOL and symbol.get('sha256') == digest and
                  symbol.get('architecture') == 'amd64' and type(symbol.get('entry')) is int and
                  0 < symbol['entry'] < symbol.get('end', 0), 'Unverified helper boundary')
            self.set_stage('map_symbol')
            mappings = Path('/proc', str(pid), 'maps').read_text().splitlines()
            check(any(self._mapped(line, symbol['entry'], binary_pin) for line in mappings), 'Boundary outside pinned executable mapping')
            self.entry = symbol['entry']
            self.gdb = subprocess.Popen(['/usr/bin/gdb', '--nx', '--quiet', '--interpreter=mi2'],
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0)
            self.selector = selectors.DefaultSelector()
            self.selector.register(self.gdb.stdout, selectors.EVENT_READ)
            for setting in ('pagination off', 'confirm off', 'auto-load off', 'debuginfod enabled off',
                            'follow-fork-mode parent', 'detach-on-fork on', 'print frame-arguments none'):
                self.mi('-gdb-set ' + setting)
            self.mi('-interpreter-exec console "handle SIGURG nostop noprint pass"')
            self.mi('-target-attach ' + str(pid))
            self.attached_stop()
            answer = self.mi('-break-insert -h *' + hex(self.entry))
            check('type="hw breakpoint"' in answer, 'Hardware breakpoint unavailable')
            match = re.search(r'number="([0-9]+)"', answer)
            check(match is not None, 'Missing hardware breakpoint identity')
            self.breakpoint = match[1]
            self.mi('-exec-continue', expected='running')
            self.running = True
        except BaseException as error:
            self.record_failure(exception_kind(error))
            try:self.close()
            except BaseException as cleanup:
                self.diagnostic['detach_error_kind']=exception_kind(cleanup)
            raise

    def set_stage(self,stage):
        self.stage=stage
        self.stage_started=time.monotonic()

    def snapshot(self):
        # Fixed classifications/counters only. MI payloads, frames, symbols,
        # commands and arbitrary debugger output never enter diagnostics.
        if not hasattr(self,'diagnostic'):self.diagnostic={}
        if not hasattr(self,'started'):self.started=time.monotonic()
        return dict(stage=getattr(self,'stage','identity'),
                    elapsed_ms=max(0,min(86400000,int((time.monotonic()-self.started)*1000))),
                    stage_elapsed_ms=max(0,min(86400000,int((time.monotonic()-getattr(self,'stage_started',self.started))*1000))),
                    command_token=getattr(self,'token',0),lines=getattr(self,'line_count',0),
                    bytes=getattr(self,'total',0),event_counts=dict(getattr(self,'event_counts',{})))

    def record_failure(self,kind,exit_status=None):
        value=self.snapshot()
        if 'failure' not in self.diagnostic:
            self.diagnostic['failure']=dict(value,kind=kind,gdb_exit_status=exit_status)

    def fail(self,kind,message,exit_status=None):
        self.record_failure(kind,exit_status)
        raise RuntimeError(message)

    def attached_stop(self):
        self.set_stage('attach_stop')
        # MI command completion and the initial asynchronous stop can arrive in
        # either order. Consume exactly that stop before arming the breakpoint;
        # never discard stops observed after execution is continued.
        deadline = time.monotonic() + 4
        while True:
            line = self.events.pop(0) if self.events else self.line(deadline)
            if not line.startswith('*stopped'):
                continue
            reason = re.search(r'(?:^|,)reason="([^"]+)"', line)
            check(reason is None or (reason[1] == 'signal-received' and
                  'signal-name="SIGSTOP"' in line), 'Unexpected initial attachment stop')
            check('bkptno=' not in line and 'stopped-threads="all"' in line and
                  not self.events, 'Ambiguous initial attachment stop')
            self.verify()
            self.running = False
            return

    @staticmethod
    def _mapped(line, address, pinned):
        fields = line.split(maxsplit=5)
        if len(fields) < 5 or 'x' not in fields[1]:
            return False
        start, end = (int(v, 16) for v in fields[0].split('-'))
        major, minor = (int(v, 16) for v in fields[3].split(':'))
        return start <= address < end and int(fields[4]) == pinned.st_ino and os.makedev(major, minor) == pinned.st_dev

    def line(self, deadline):
        while b'\n' not in self.buffer:
            status=self.gdb.poll()
            if status is not None:self.fail('debugger_exit','GDB observation deadline or exit',status)
            if time.monotonic() >= deadline:self.fail('deadline','GDB observation deadline or exit')
            if not self.selector.select(min(.2, deadline - time.monotonic())):
                continue
            data = os.read(self.gdb.stdout.fileno(), 16384)
            if not data:self.fail('stream_end','GDB stream ended',self.gdb.poll())
            self.total += len(data)
            check(self.total <= 1 << 20, 'GDB output exceeded bound')
            self.buffer += data
        line, self.buffer = self.buffer.split(b'\n', 1)
        check(len(line) <= 65536, 'Oversized GDB event')
        self.line_count=getattr(self,'line_count',0)+1
        if not hasattr(self,'event_counts'):self.event_counts=dict(stop=0,result=0,notify=0,stream=0,prompt=0,other=0)
        kind=('stop' if line.startswith(b'*stopped') else 'result' if re.match(rb'[0-9]+\^',line)
              else 'notify' if line.startswith((b'=',b'*')) else 'stream' if line.startswith((b'~',b'@',b'&'))
              else 'prompt' if line.startswith(b'(gdb)') else 'other')
        self.event_counts[kind]+=1
        return line.decode('utf-8', errors='replace')

    def mi(self, text, expected='done'):
        self.set_stage({'-target-attach':'attach','-break-insert':'arm_breakpoint','-exec-continue':'continue',
                    '-exec-interrupt':'interrupt','-target-detach':'detach'}.get(text.split(' ',1)[0],'setup'))
        self.token += 1
        token = str(self.token)
        self.gdb.stdin.write((token + text + '\n').encode())
        deadline = time.monotonic() + 4
        while True:
            line = self.line(deadline)
            if line.startswith('*stopped'):
                self.events.append(line)
                check(len(self.events) <= 16, 'Unexpected debugger stop count')
            if line.startswith(token + '^'):
                if not line.startswith(token + '^' + expected):self.fail('command_refused','GDB command refused')
                return line

    def reached(self, timeout=30):
        self.set_stage('wait_boundary')
        deadline = time.monotonic() + timeout
        while True:
            line = self.events.pop(0) if self.events else self.line(deadline)
            if not line.startswith('*stopped'):
                continue
            check('reason="breakpoint-hit"' in line and 'bkptno="' + self.breakpoint + '"' in line,
                  'Unexpected helper stop, boundary not established')
            self.running = False
            self.verify()
            return

    def verify(self):
        check(process_identity(self.identity['pid']) == self.identity, 'Helper incarnation changed')
        status = Path('/proc', str(self.identity['pid']), 'status').read_text()
        check(re.search(r'^TracerPid:\s+' + str(self.gdb.pid) + '$', status, re.M), 'Helper debugger ownership changed')

    def close(self):
        failure = None
        try:
            if self.gdb is not None and self.gdb.poll() is None:
                try:
                    if self.running:
                        self.mi('-exec-interrupt --all')
                        deadline = time.monotonic() + 3
                        while not self.events:
                            line = self.line(deadline)
                            if line.startswith('*stopped'):
                                self.events.append(line)
                    self.mi('-target-detach')
                    self.detached = True
                except BaseException as error:
                    failure = error
                try:
                    self.gdb.stdin.write(b'999-gdb-exit\n')
                    self.gdb.wait(timeout=3)
                except (OSError, subprocess.TimeoutExpired):
                    self.gdb.kill()
                    self.gdb.wait(timeout=3)
            if self.gdb is not None:
                # Detach should resume automatically. Explicit SIGCONT is scoped
                # to the pidfd acquired before tracing, never a reused PID.
                signal.pidfd_send_signal(self.pidfd, signal.SIGCONT)
                check(process_identity(self.identity['pid']) == self.identity, 'Helper disappeared during detach')
                status = Path('/proc', str(self.identity['pid']), 'status').read_text()
                check(re.search(r'^TracerPid:\s+0$', status, re.M), 'Debugger failed to detach')
                state = Path('/proc', str(self.identity['pid']), 'stat').read_text().rsplit(')', 1)[1].split()[0]
                check(state not in ('T', 't'), 'Helper remains stopped after detach')
                self.detached = True
        finally:
            self.snapshot()
            self.diagnostic['detached']=self.detached
            if self.selector is not None:
                self.selector.close()
            if self.pidfd is not None:
                os.close(self.pidfd)
                self.pidfd = None
        if failure is not None and not self.detached:
            raise failure


def exact(sock, size):
    result = b''
    while len(result) < size:
        part = sock.recv(size - len(result))
        check(bool(part), 'Guest observation stream ended')
        result += part
    return result


def guest_read(vsock, argv):
    request = dict(version=1, id='gate-read-only', op='exec', exec=dict(argv=argv, uid=0, gid=0,
                   env=[], cwd='/', timeout_ms=1000, max_output_bytes=16384))
    body = json.dumps(request, separators=(',', ':')).encode()
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(2)
        sock.connect(str(vsock))
        sock.sendall(b'CONNECT 1024\n')
        line = b''
        while not line.endswith(b'\n'):
            check(len(line) < 64, 'Invalid guest handshake')
            line += exact(sock, 1)
        check(re.fullmatch(rb'OK [1-9][0-9]*\n', line), 'Guest handshake refused')
        sock.sendall(struct.pack('>I', len(body)) + body)
        size = struct.unpack('>I', exact(sock, 4))[0]
        check(0 < size <= 65536, 'Guest frame exceeds bound')
        response = json.loads(exact(sock, size))
    result = response.get('exec') or {}
    check(response.get('version') == 1 and response.get('id') == 'gate-read-only' and not response.get('error') and
          result.get('exit_code') == 0 and not any(result.get(k) for k in ('timed_out', 'canceled', 'truncated', 'stderr')),
          'Read-only guest observation failed')
    raw = base64.b64decode(result.get('stdout', ''), validate=True)
    check(len(raw) <= 16384, 'Guest observation exceeded bound')
    return raw.decode()


def running(api):
    class UnixHTTP(http.client.HTTPConnection):
        def connect(self):
            self.sock = socket.socket(socket.AF_UNIX)
            self.sock.settimeout(1)
            self.sock.connect(str(api))
    connection = UnixHTTP('localhost', timeout=1)
    try:
        connection.request('GET', '/')
        response = connection.getresponse()
        raw = response.read(4097)
        check(response.status == 200 and len(raw) <= 4096, 'VMM inspection unavailable')
        result = json.loads(raw)
        check(result.get('state') == 'Running' and result.get('vmm_version') == '1.16.0', 'Restored VMM is not running')
        return result
    finally:
        connection.close()


def workload_read(vsock, before, control, expected_sequence=None):
    pid = before['pid']
    check(type(pid) is int and pid > 1 and re.fullmatch(r'/run/agents-cloud-network-[0-9a-f]{32}', control), 'Invalid owned workload')
    script = (f"set -eu; cat /proc/uptime; cat /proc/{pid}/stat; printf '\\n--TCP--\\n'; "
              f"cat /proc/{pid}/net/tcp; printf '\\n--FD--\\n'; "
              f"for p in /proc/{pid}/fd/*; do readlink \"$p\" || :; done; "
              f"printf '\\n--PROGRESS--\\n'; head -c 4096 {control}/progress.json")
    raw = guest_read(vsock, ['/bin/sh', '-c', script])
    leading, progress = raw.split('\n--PROGRESS--\n', 1)
    head, sockets = leading.split('\n--TCP--\n', 1)
    tcp, descriptors = sockets.split('\n--FD--\n', 1)
    lines = head.splitlines()
    ticks = int(lines[1].rsplit(')', 1)[1].split()[19])
    check(int(lines[1].split(' ', 1)[0]) == pid and ticks == before['start_ticks'], 'Guest client incarnation changed')
    # Go client emits all bounded counters before its large deterministic receipt.
    metadata = json.loads(progress.split(',"receipt":', 1)[0] + '}')
    check(metadata.get('pid') == pid and type(metadata.get('sequence')) is int and metadata['sequence'] >= before['sequence'] and
          (expected_sequence is None or metadata['sequence'] == expected_sequence) and
          metadata.get('run_id') == control[-32:] and metadata.get('pinned_ipv4') == before['pinned_ipv4'], 'Receipt advanced or workload identity changed behind closed gate')
    inodes = set(re.findall(r'^socket:\[([0-9]+)\]$', descriptors, re.M))
    public = ipaddress.IPv4Address(before['pinned_ipv4'])
    check(public.is_global, 'Witness is not public IPv4')
    remote = struct.pack('<I', int(public)).hex().upper()
    pending = []
    for line in tcp.splitlines()[1:]:
        values = line.split()
        if len(values) >= 10 and values[9] in inodes and values[2].split(':')[0] == remote and values[2].split(':')[1] in ('0050', '01BB'):
            check(values[3] in ('01', '02'), 'Owned public socket is not established or connecting')
            if values[3] == '02' or int(values[4].split(':')[0], 16) > 0 or int(values[5].split(':')[0], 16) == 1:
                pending.append(dict(state=values[3], timer=values[5], transmit_queue=int(values[4].split(':')[0], 16), inode=values[9]))
    return dict(guest_uptime=float(lines[0].split()[0]), pid=pid, start_ticks=ticks,
                sequence=metadata['sequence'], pending_public_sockets=pending)


def validate_durable_boundary(workspace, pool_root, admitted, source):
    resume = admitted['resume_command']['checkpoint_resume']
    operation = resume['identity']['operation_id']
    check(HEX32.fullmatch(operation or ''), 'Invalid resumed operation')
    raw = read_private(workspace / 'persistent-checkpoints' / (operation + '.resume-intent.json'), raw_bytes=True)
    check(json.loads(raw) == resume, 'Owned resume intent differs from admitted command')
    digest = hashlib.sha256(raw).hexdigest()
    intent = read_private(workspace / 'checkpoint-network' / (operation + '.request.json'))
    request, stage = intent['request'], intent['stage']
    check(intent['version'] == 1 and intent['manifest_sha256'] == resume['manifest_sha256'] and
          request['resume_operation_id'] == operation and request['runtime_id'] == operation and
          request['resume_command_sha256'] == digest and request['source_config'] == source['network']['config'] and
          request['agent_epoch'] == source['network']['agent_epoch'] and request['generation'] == source['network']['rebind_sequence'] + 1 and
          request['guest_boot_id'] == source['source']['guest_boot_id'] and stage['operation_id'] == operation,
          'Closed-gate request binding differs')
    claim_raw = read_private(pool_root / 'persistent-network' / (operation + '.staged.json'), raw_bytes=True)
    claim = json.loads(claim_raw)
    check(hashlib.sha256(claim_raw).hexdigest() == stage['claim_sha256'] == request['claim_sha256'] and
          claim['id'] == operation and claim['namespace'] == 'ac-persistent-' + operation and
          claim['tap_mac'] == stage['gateway_mac'] == request['target_config']['gateway_mac'], 'Staged claim binding differs')
    prepared_raw = read_private(workspace / 'persistent-ownership' / (operation + '.prepared.json'), raw_bytes=True)
    prepared, launched = json.loads(prepared_raw), read_private(workspace / 'persistent-ownership' / (operation + '.launched.json'))
    check(prepared['operation_id'] == launched['operation_id'] == operation and prepared['command_sha256'] == digest and
          prepared['network_claim_sha256'] == stage['claim_sha256'] and
          launched['prepared_sha256'] == hashlib.sha256(prepared_raw).hexdigest(), 'Launched ownership binding differs')
    process = process_identity(launched['process']['pid'])
    check(process['start_ticks'] == launched['process']['start_ticks'] and
          process['executable_device'] == launched['executable']['device'] and
          process['executable_inode'] == launched['executable']['inode'], 'VMM ownership differs')
    return dict(operation_id=operation, command_sha256=digest, stage=stage, claim=claim, prepared=prepared, vmm=process)


def kernel_sample(boundary, workspace, pool_root, root):
    operation, claim = boundary['operation_id'], boundary['claim']
    for path in (workspace / 'checkpoint-network' / (operation + '.ack.json'),
                 workspace / 'checkpoint-network' / (operation + '.active.json'),
                 pool_root / 'persistent-network' / (operation + '.activation-intent.json'),
                 pool_root / 'persistent-network' / (operation + '.active.json')):
        try:
            path.lstat()
        except FileNotFoundError:
            continue
        raise RuntimeError('Rebind ACK or activation already occurred at closed-gate boundary')
    check(process_identity(boundary['vmm']['pid']) == boundary['vmm'], 'Owned VMM changed during held boundary')
    vmm_status = Path('/proc', str(boundary['vmm']['pid']), 'status').read_text()
    check(re.search(r'^TracerPid:\s+0$', vmm_status, re.M), 'VMM is unexpectedly traced')
    check(Path('/proc', str(boundary['vmm']['pid']), 'stat').read_text().rsplit(')', 1)[1].split()[0] not in ('T', 't'),
          'VMM is unexpectedly stopped')
    vm = running(root / 'api.socket')
    links = command('/usr/sbin/ip', '-j', '-d', 'link', 'show', 'dev', 'acpo' + operation[:10])
    check(len(links) == 1, 'Owned host link is ambiguous')
    link = links[0]
    check(link['ifindex'] == claim['host_ifindex'] and link.get('ifalias') == 'agents-cloud:' + operation and
          'UP' not in link.get('flags', []), 'Host egress gate is not the exact DOWN interface')
    ns = os.stat('/run/netns/' + claim['namespace'], follow_symlinks=False)
    check(ns.st_dev == claim['namespace_device'] and ns.st_ino == claim['namespace_inode'], 'Namespace replaced')
    taps = command('/usr/sbin/ip', 'netns', 'exec', claim['namespace'], '/usr/sbin/ip', '-j', 'link', 'show', 'dev', 'tap0')
    check(len(taps) == 1 and taps[0]['ifindex'] == claim['tap_ifindex'] and taps[0]['address'] == claim['tap_mac'], 'TAP identity changed')
    return dict(vmm_state=vm['state'], veth_ifindex=link['ifindex'], veth_flags=link.get('flags', []),
                tap_ifindex=taps[0]['ifindex'], tap_mac=taps[0]['address'], ack_absent=True, activation_absent=True)


class ClosedGateObserver:
    """One deterministic first-resume hold for an explicitly owned lab runtime."""
    def __init__(self, *, work, pool_root, helper_pid, helper_binary, helper_sha256,
                 symbol_resolver, symbol_resolver_sha256, progress):
        check(os.geteuid() == 0 and type(helper_pid) is int and helper_pid > 1, 'Root-owned helper required')
        self.work, self.pool_root = Path(work), Path(pool_root)
        self.options = dict(pid=helper_pid, binary=helper_binary, digest=helper_sha256,
                            resolver=symbol_resolver, resolver_digest=symbol_resolver_sha256)
        self.progress, self.used = progress, False
        self.directory = self.work / 'checkpoint-gate-observer'
        self.directory.mkdir(mode=0o700)
        self.progress.update(completed=False, attempted=False, external_witness_required=True, external_witness_verified=False)

    def resume(self, *, cycle, suspended, before, control, call):
        if cycle != 0:
            return call()
        check(not self.used, 'Closed gate observer already consumed')
        self.used = True
        self.progress['attempted'] = True
        source = suspended['suspend_receipt']['manifest']
        owner = source['source']['disk_owner_operation_id']
        check(HEX32.fullmatch(owner or '') and type(before.get('pid')) is int, 'Invalid gate source owner')
        workspace = self.pool_root / 'fleet' / owner
        check(threading.current_thread() is threading.main_thread(), 'Gate observer requires main-thread signal cleanup')
        check(signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0), 'Existing alarm conflicts with gate observer')
        def interrupted(signum, frame):
            raise InterruptedError('Gate observer interrupted or exceeded attached deadline')
        previous_alarm = signal.signal(signal.SIGALRM, interrupted)
        previous_term = signal.signal(signal.SIGTERM, interrupted)
        signal.setitimer(signal.ITIMER_REAL, 25)
        debugger = None
        rootfd = None
        primary_error = None
        diagnostic = {}
        receipt = dict(version=1, scope='lab_debugger_held_network_gate', run_id=control[-32:],
                       external_witness_required=True, external_witness_verified=False, completed=False, debugger_diagnostic=diagnostic)
        try:
            debugger = HardwareBoundary(**self.options,diagnostic=diagnostic)
            admitted = call()
            debugger.reached(timeout=20)
            signal.setitimer(signal.ITIMER_REAL, 8)
            boundary = validate_durable_boundary(workspace, self.pool_root, admitted, source)
            check(boundary['prepared']['helper']['pid'] == self.options['pid'] and
                  boundary['prepared']['helper']['start_ticks'] == debugger.identity['start_ticks'], 'Prepared helper differs')
            receipt.update(operation_id=boundary['operation_id'], command_sha256=boundary['command_sha256'],
                           claim_sha256=boundary['stage']['claim_sha256'], helper=debugger.identity,
                           vmm=boundary['vmm'], symbol=SYMBOL, symbol_entry=debugger.entry)
            rootfd = os.open('/proc/' + str(boundary['vmm']['pid']) + '/root', os.O_RDONLY | os.O_DIRECTORY)
            jail = os.fstat(rootfd)
            check((jail.st_dev, jail.st_ino) == (boundary['prepared']['jail']['device'], boundary['prepared']['jail']['inode']), 'Pinned VMM root differs')
            root = Path('/proc/self/fd') / str(rootfd)
            samples, sequence = [], None
            # The debugger is already at the exact entry. UTC and monotonic are
            # recorded together; the external controller bounds interhost skew.
            started, started_utc = time.monotonic(), utc()
            receipt.update(held_start_utc=started_utc, held_start_monotonic=started)
            publish(self.directory / 'held.json', receipt)
            while time.monotonic() - started < 2 or len(samples) < 3:
                check(time.monotonic() - started < 5, 'Held observation exceeded bound')
                debugger.verify()
                kernel = kernel_sample(boundary, workspace, self.pool_root, root)
                guest = workload_read(root / 'vsock.sock', before, control, sequence)
                sequence = guest['sequence']
                samples.append(dict(utc=utc(), monotonic=time.monotonic(), kernel=kernel, guest=guest))
                time.sleep(.1)
            ended, ended_utc = time.monotonic(), utc()
            check(1 <= ended - started <= 5, 'Invalid held interval')
            utc_delta = (datetime.datetime.fromisoformat(ended_utc.replace('Z', '+00:00')) -
                         datetime.datetime.fromisoformat(started_utc.replace('Z', '+00:00'))).total_seconds()
            check(abs(utc_delta - (ended - started)) <= .05, 'Lab clock jumped during observation')
            check(samples[-1]['guest']['guest_uptime'] - samples[0]['guest']['guest_uptime'] >= 1,
                  'Guest did not execute while helper was held')
            pending = [i for i, sample in enumerate(samples) if sample['guest']['pending_public_sockets']]
            check(len(pending) >= 2 and pending[-1] == len(samples) - 1 and
                  pending == list(range(pending[0], len(samples))), 'Continuous pending owned public request not demonstrated')
            receipt.update(held_end_utc=ended_utc, held_end_monotonic=ended, hold_seconds=ended-started,
                           samples=samples, sequence=sequence, local_gate_verified=True,
                           helper_held_vmm_running=True, guest_progress_while_held=True)
            publish(self.directory / 'held-complete.json', receipt)
        except BaseException as error:
            primary_error=error
            diagnostic['primary_error_kind']=exception_kind(error)
            if debugger is not None and hasattr(debugger,'record_failure'):debugger.record_failure(exception_kind(error))
            raise
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
            cleanup_error=None
            try:
                try:
                    if rootfd is not None:os.close(rootfd)
                except BaseException as error:cleanup_error=error
                try:
                    if debugger is not None:debugger.close()
                except BaseException as error:
                    if cleanup_error is None:cleanup_error=error
                if cleanup_error is not None:diagnostic['detach_error_kind']=exception_kind(cleanup_error)
                if debugger is not None:
                    receipt.update(released_utc=utc(),released_monotonic=time.monotonic(),helper_detached=debugger.detached)
                elif 'detached' in diagnostic:
                    # Constructor-stage failures still carry its exact cleanup
                    # result; absence must never be interpreted as success.
                    receipt['helper_detached']=diagnostic['detached']
                try:
                    self.progress.update(receipt)
                    publish(self.directory/'released.json',receipt)
                except BaseException as error:
                    diagnostic['release_publish_failed']=True
                    self.progress.update(receipt)
                    if primary_error is None and cleanup_error is None:cleanup_error=error
            finally:
                signal.signal(signal.SIGALRM,previous_alarm)
                signal.signal(signal.SIGTERM,previous_term)
            if cleanup_error is not None and primary_error is None:raise cleanup_error
        check(receipt.get('local_gate_verified') and receipt.get('helper_detached'), 'Closed gate observation incomplete')
        return admitted
