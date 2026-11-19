#!/usr/bin/python3 -I
"""M5 guest continuity probe for an installed node (runbook G8).

Mac-side tool. Every guest action goes through the ordinary product API,
`vmctl user exec` (bounded guest exec), as the project operator:

  start    generate a 32-byte nonce into a new 0600 file, start one transient
           guest unit that keeps the nonce and an incrementing counter in RAM
           only and writes a disk marker derived from the nonce, then verify
           it with one probe.
  probe    ask the running unit for its counter, the challenges it answered
           before, and an HMAC, under the nonce, over those and a fresh
           challenge; read guest boot ID, the unit's PID and start ticks, the
           marker hash and the guest clock. Needs no secret.
  verify   check one probe against the nonce file.
  compare  decide continuity between two probes (runbook J.2, K.1).

Nonce exposure (the nonce is ephemeral, grants nothing and is not a
credential; it only lets a probe answer prove that the process holding it
is the one `start` created). It crosses the exec channel exactly once, in
`start`, as the exec environment entry M5_CONTINUITY_NONCE (guest exec has no
stdin). On that one crossing it is in:
  - the vmctl stdin pipe on the Mac (never argv; vmctl keeps only a digest);
  - TLS to the control plane, which keeps the canonical exec command in
    `machine_execs.command_private` until `private_until` (issue + 5 min
    command lifetime + 15 min result lifetime) and the periodic purge after
    it sets the column to NULL; a database dump or WAL copy taken before that
    can still hold it;
  - the node's exec inbox `<node state>/guest-execs/<exec_id>.json` (0600,
    node user) until the node has reported the result (or `private_until`
    has passed), then rewritten without it (the replaced file's blocks are
    not scrubbed), and mTLS from the control plane to the node;
  - the host->guest vsock frame, the guest agent's memory, and the launcher's
    `/proc/<pid>/environ` (guest root only) for the launcher's few seconds:
    `unset` does not clear the kernel's copy of the initial environment.
In the guest the launcher unsets the variable before any child runs, passes
the nonce to the unit through a 0600 FIFO in a 0700 directory on /run (kernel
pipe buffer only; the FIFO is removed once read), and the unit keeps it in a
bash variable. It never appears in argv, a unit property, the unit's
environment or file contents. The exec results (stdout) never carry it;
probes carry only HMACs under it. On the Mac it lives only in the nonce file.
Because the unit holds it in guest RAM, every checkpoint memory image of the
machine on the node (the source checkpoint, the transition target copy, the
successor checkpoint) contains it until that checkpoint is collected; that
is inherent to a RAM-continuity proof and is root-only node state.

What a passing `compare` proves: the later answer was computed by a process
holding the nonce (HMAC over a fresh Mac challenge, so neither a new process
without the nonce nor a replayed answer passes), with the same boot ID, PID
and start ticks, whose memory includes having answered the earlier probe's
challenge (so a restore of an older memory image fails even when its counter
has run past the earlier value). The guest clock checks do not measure
continuity: every checkpoint restore resets the guest CLOCK_REALTIME to the
host's (`internal/hostruntime/persistent_linux.go`, stage `clock_sync`), so
they confirm that this happened (a restore without it leaves the guest clock
behind by the suspended time and fails the bracket).

Python 3.9+, standard library only, `python3 -I` compatible (no sibling
imports). The guest side is bash (3.2 compatible) plus coreutils, systemd-run
and systemctl, all present in the release guest images.
"""
import argparse
import base64
import decimal
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import subprocess
import sys
import time

VERSION = 1
NONCE_ENV = 'M5_CONTINUITY_NONCE'
MARKER_LABEL = 'm5-continuity-marker-v1'
PROBE_LABEL = 'm5-continuity-probe-v1'
COMMITMENT_LABEL = 'm5-continuity-nonce-commitment-v1\n'
HEX64 = re.compile(r'[0-9a-f]{64}\Z')
HEX32 = re.compile(r'[0-9a-f]{32}\Z')
BOOT = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z')
GUEST_TIME = re.compile(r'[1-9][0-9]{0,11}\.[0-9]{9}\Z')
POSITIVE = re.compile(r'[1-9][0-9]{0,18}\Z')
IDENT = re.compile(r'[A-Za-z0-9_-]{1,128}\Z')
SAFE_PATH = re.compile(r'/[A-Za-z0-9/_.:-]{1,255}\Z')
EXEC_TIMEOUT_MS = 30000
MAX_OUTPUT = 16384
DEFAULT_CLOCK_ALLOWANCE = 5


class Failure(Exception):
    pass


def check(ok, message):
    if not ok:
        raise Failure(message)


# Guest layout. Production values; tests substitute a sandbox layout.
GUEST = {
    'path': '/usr/sbin:/usr/bin:/sbin:/bin',
    'run': '/run/agents-cloud-m5-continuity',
    'state': '/var/lib/agents-cloud-m5-continuity',
    'proc': '/proc',
    'unit': 'agents-cloud-m5-continuity',
}

# Launcher: argv = /bin/bash -c LAUNCHER m5-continuity-start DAEMON_SOURCE;
# env = [M5_CONTINUITY_NONCE=<hex>]. systemd-run puts the unit under PID 1,
# outside the exec's process group, which the guest agent kills on return.
# The daemon source is a file because systemd expands $ in ExecStart.
LAUNCHER = r'''set -eu
umask 077
PATH=@PATH@
export PATH
k=${M5_CONTINUITY_NONCE-}
unset M5_CONTINUITY_NONCE
case $k in *[!0-9a-f]*|'') echo 'invalid nonce' >&2; exit 64;; esac
[ ${#k} -eq 64 ] || { echo 'invalid nonce' >&2; exit 64; }
d=@RUN@; m=@STATE@; u=@UNIT@.service
[ "$(systemctl show -p LoadState --value "$u")" = not-found ] || { echo 'continuity unit already exists' >&2; exit 65; }
[ ! -e "$d" ] && [ ! -e "$m" ] || { echo 'continuity state already exists' >&2; exit 65; }
mkdir -m 0700 "$d" "$m"
printf '%s' "$1" > "$d/daemon.sh"
mkfifo -m 0600 "$d/nonce"
systemd-run --quiet --collect --unit=@UNIT@ --property=MemoryMax=33554432 --property=TasksMax=32 --property=NoNewPrivileges=yes /bin/bash "$d/daemon.sh"
exec 3<>"$d/nonce"
printf '%s\n' "$k" >&3
k=
i=0
while [ ! -s "$d/ready" ]; do
  i=$((i+1)); [ $i -le 150 ] || { echo 'continuity unit not ready' >&2; exit 66; }
  sleep 0.1
done
exec 3>&-
printf 'm5-continuity-start-v1\n'
cat "$d/ready"
'''

# Daemon (the unit's main process). The nonce is read once from the FIFO and
# lives only in this shell's memory (k, then the derived HMAC pads ki/ko).
# HMAC-SHA256 is computed with printf octal escapes into sha256sum's stdin, so
# no key material is ever an argument.
DAEMON = r'''set -u
umask 077
PATH=@PATH@
d=@RUN@; m=@STATE@
IFS= read -r k < "$d/nonce" || exit 70
rm -f "$d/nonce"
case $k in *[!0-9a-f]*|'') exit 71;; esac
[ ${#k} -eq 64 ] || exit 71
ki=; ko=; i=0
while [ $i -lt 64 ]; do
  b=0
  if [ $i -lt 32 ]; then b=$((16#${k:$((i*2)):2})); fi
  x=$((b^54)); y=$((b^92))
  ki="$ki\\$((x>>6))$(((x>>3)&7))$((x&7))"; ko="$ko\\$((y>>6))$(((y>>3)&7))$((y&7))"
  i=$((i+1))
done
k=
hmac() {
  local h e j v
  h=$({ printf "$ki"; printf '%s' "$1"; } | sha256sum); h=${h%% *}
  e=; j=0
  while [ $j -lt 64 ]; do v=$((16#${h:$j:2})); e="$e\\$((v>>6))$(((v>>3)&7))$((v&7))"; j=$((j+2)); done
  h=$({ printf "$ko"; printf "$e"; } | sha256sum); printf '%s' "${h%% *}"
}
nl='
'
read -r s < @PROC@/$$/stat; s=${s##*') '}; set -- $s; t=${20}
IFS= read -r boot < @PROC@/sys/kernel/random/boot_id
printf '%s\n%s\n' @MARKER_LABEL@ "$(hmac @MARKER_LABEL@)" > "$m/marker.next"
sync; mv "$m/marker.next" "$m/marker"; sync
printf 'pid=%s\nstart_ticks=%s\nboot_id=%s\n' $$ "$t" "$boot" > "$d/ready.next"
mv "$d/ready.next" "$d/ready"
n=0; h=; hn=0
while :; do
  n=$((n+1))
  if [ -f "$d/challenge" ]; then
    IFS= read -r c < "$d/challenge" || c=
    rm -f "$d/challenge"
    case $c in *[!0-9a-f]*) c=;; esac
    if [ ${#c} -eq 64 ]; then
      IFS= read -r b2 < @PROC@/sys/kernel/random/boot_id
      r=$(hmac "@PROBE_LABEL@${nl}${b2}${nl}$$${nl}${t}${nl}${n}${nl}${c}${nl}${h}${nl}")
      printf '%s\n%s\n%s\n%s\n' "$c" "$n" "$h" "$r" > "$d/response.next"
      mv -f "$d/response.next" "$d/response"
      h=${h:+$h,}$c; hn=$((hn+1))
      if [ $hn -gt @HISTORY@ ]; then h=${h#*,}; hn=@HISTORY@; fi
    fi
  fi
  sleep 1
done
'''

# Probe: argv = /bin/bash -c PROBE m5-continuity-probe CHALLENGE; no env.
PROBE = r'''set -eu
umask 077
PATH=@PATH@
export PATH
c=$1
case $c in *[!0-9a-f]*|'') echo 'invalid challenge' >&2; exit 64;; esac
[ ${#c} -eq 64 ] || { echo 'invalid challenge' >&2; exit 64; }
d=@RUN@; m=@STATE@; u=@UNIT@.service
a=$(systemctl show -p ActiveState --value "$u")
p=$(systemctl show -p MainPID --value "$u")
{ IFS= read -r l1; IFS= read -r l2; IFS= read -r l3; } < "$d/ready"
[ "$l1" = "pid=$p" ] || { echo 'unit main PID is not the continuity process' >&2; exit 65; }
t=${l2#start_ticks=}
ticks() { local s; read -r s < @PROC@/$p/stat; s=${s##*') '}; set -- $s; printf '%s' "${20}"; }
[ "$(ticks)" = "$t" ] || { echo 'continuity process start ticks changed' >&2; exit 65; }
IFS= read -r bn < @PROC@/sys/kernel/random/boot_id
rm -f "$d/response"
printf '%s\n' "$c" > "$d/challenge.next"
mv -f "$d/challenge.next" "$d/challenge"
i=0
while :; do
  if [ -f "$d/response" ]; then
    { IFS= read -r rc; IFS= read -r rn; IFS= read -r rp; IFS= read -r rh; } < "$d/response"
    [ "$rc" = "$c" ] && break
  fi
  i=$((i+1)); [ $i -le 100 ] || { echo 'no continuity response' >&2; exit 66; }
  sleep 0.2
done
[ "$(systemctl show -p MainPID --value "$u")" = "$p" ] || { echo 'unit main PID changed during probe' >&2; exit 65; }
[ "$(ticks)" = "$t" ] || { echo 'continuity process changed during probe' >&2; exit 65; }
ms=$(sha256sum < "$m/marker"); ms=${ms%% *}
printf 'm5-continuity-probe-v1\nunit=%s\nboot_id=%s\npid=%s\nstart_ticks=%s\ncounter=%s\nchallenge=%s\nprevious=%s\nhmac=%s\nmarker_sha256=%s\nunix_time=%s\n' "$a" "$bn" "$p" "$t" "$rn" "$rc" "$rp" "$rh" "$ms" "$(date +%s.%N)"
'''

PROBE_KEYS = ('unit', 'boot_id', 'pid', 'start_ticks', 'counter', 'challenge', 'previous', 'hmac', 'marker_sha256', 'unix_time')
# The unit remembers the last HISTORY challenges it answered and binds them into
# each answer. The counter alone cannot detect a restore of an older memory
# image: it keeps counting from the older value and can pass the earlier probe's
# value again before the next probe. A restored older image has not answered
# the earlier probe's challenge, so it cannot report it.
HISTORY = 32


def render(template, layout=None):
    layout = GUEST if layout is None else layout
    for key in ('path', 'run', 'state', 'proc'):
        value = layout[key]
        check(isinstance(value, str) and all(SAFE_PATH.match(v) for v in value.split(':')), 'Invalid guest layout')
    check(re.fullmatch(r'[a-z0-9-]{1,64}', layout['unit']) is not None, 'Invalid guest unit')
    out = template
    for name, value in (('PATH', layout['path']), ('RUN', layout['run']), ('STATE', layout['state']),
                        ('PROC', layout['proc']), ('UNIT', layout['unit']),
                        ('MARKER_LABEL', MARKER_LABEL), ('PROBE_LABEL', PROBE_LABEL), ('HISTORY', str(HISTORY))):
        out = out.replace('@' + name + '@', value)
    check('@' not in out and len(out.encode()) <= 4096, 'Guest script exceeds the exec argument bound')
    return out


def start_argv(layout=None):
    return ['/bin/bash', '-c', render(LAUNCHER, layout), 'm5-continuity-start', render(DAEMON, layout)]


def probe_argv(challenge, layout=None):
    check(HEX64.match(challenge) is not None, 'Invalid challenge')
    return ['/bin/bash', '-c', render(PROBE, layout), 'm5-continuity-probe', challenge]


# HMAC under the nonce (32 raw bytes from the 64-hex file).
def mac(nonce, message):
    check(HEX64.match(nonce) is not None, 'Invalid nonce')
    return hmac.new(bytes.fromhex(nonce), message.encode(), hashlib.sha256).hexdigest()


def probe_message(o):
    return '%s\n%s\n%d\n%d\n%d\n%s\n%s\n' % (PROBE_LABEL, o['boot_id'], o['pid'], o['start_ticks'], o['counter'], o['challenge'],
                                             ','.join(o['previous']))


def parse_previous(value):
    items = value.split(',') if value else []
    check(len(items) <= HISTORY and all(HEX64.match(c) is not None for c in items), 'Invalid answered-challenge history')
    return items


def expected_marker_sha256(nonce):
    body = '%s\n%s\n' % (MARKER_LABEL, mac(nonce, MARKER_LABEL))
    return hashlib.sha256(body.encode()).hexdigest()


def commitment(nonce):
    return hashlib.sha256((COMMITMENT_LABEL + nonce).encode()).hexdigest()


# Nonce file: created once, 0600, in a directory no one else can write.
def create_nonce_file(path):
    check(os.path.isabs(path), 'Nonce file path must be absolute')
    parent = os.path.dirname(path)
    info = os.lstat(parent)
    check(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and info.st_mode & 0o077 == 0,
          'Nonce file directory must be a private (0700) directory owned by this user')
    nonce = secrets.token_hex(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, (nonce + '\n').encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    dfd = os.open(parent, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)
    return nonce


def read_nonce_file(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        check(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o600
              and info.st_nlink == 1, 'Nonce file must be a private 0600 regular file owned by this user')
        raw = os.read(fd, 66)
    finally:
        os.close(fd)
    check(len(raw) == 65 and raw.endswith(b'\n') and HEX64.match(raw[:64].decode('ascii', 'replace')) is not None,
          'Invalid nonce file')
    return raw[:64].decode()


def file_sha256(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            digest.update(block)
    return digest.hexdigest()


class Vmctl:
    def __init__(self, args):
        check(os.path.isabs(args.vmctl), '--vmctl must be an absolute path')
        info = os.stat(args.vmctl)
        check(stat.S_ISREG(info.st_mode) and os.access(args.vmctl, os.X_OK), '--vmctl is not an executable file')
        for name in ('project', 'machine'):
            check(IDENT.match(getattr(args, name)) is not None, 'Invalid --' + name)
        self.path = args.vmctl
        self.sha256 = file_sha256(args.vmctl)
        self.project, self.machine = args.project, args.machine
        self.common = ['--origin', args.origin, '--state-dir', args.state_dir]
        if args.ca_file:
            self.common += ['--ca-file', args.ca_file]

    def exec(self, kind, argv, env):
        request = 'm5c-%s-%s' % (kind, secrets.token_hex(12))
        payload = json.dumps({'argv': argv, 'env': env, 'cwd': '/', 'timeout_ms': EXEC_TIMEOUT_MS,
                              'max_output_bytes': MAX_OUTPUT}, separators=(',', ':')).encode()
        command = [self.path, 'user', 'exec'] + self.common + ['--project', self.project, '--machine', self.machine,
                                                               '--request', request, '--command-stdin', '--wait=true',
                                                               '--interval', '1s', '--timeout', '90s']
        before = time.time()
        try:
            done = subprocess.run(command, input=payload, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
        except subprocess.TimeoutExpired:
            raise Failure('vmctl exec %s timed out; outcome uncertain (request %s)' % (kind, request))
        after = time.time()
        if done.returncode != 0:
            raise Failure('vmctl exec %s failed (request %s): %s' % (kind, request, done.stderr.decode('utf-8', 'replace').strip()[:400]))
        check(len(done.stdout) <= 262144, 'Oversized vmctl output')
        try:
            record = json.loads(done.stdout)
        except ValueError:
            raise Failure('vmctl exec %s returned invalid JSON (request %s)' % (kind, request))
        check(isinstance(record, dict), 'Invalid exec record')
        result = record.get('result') if isinstance(record.get('result'), dict) else {}
        try:
            stdout = base64.b64decode(result.get('stdout', '') or '', validate=True)
            stderr = base64.b64decode(result.get('stderr', '') or '', validate=True)
        except (ValueError, TypeError):
            raise Failure('Invalid exec output encoding')
        ok = (record.get('status') == 'completed' and result.get('status') == 'completed' and result.get('exit_code') == 0
              and result.get('timed_out') is False and result.get('canceled') is False and result.get('truncated') is False)
        if not ok:
            raise Failure('guest exec %s did not complete cleanly (request %s, status %r, exit %r): %s' % (
                kind, request, record.get('status'), result.get('exit_code'), stderr.decode('utf-8', 'replace').strip()[:400]))
        check(record.get('project_id') == self.project and record.get('machine_id') == self.machine, 'Exec record scope mismatch')
        for key in ('id', 'start_operation_id'):
            check(isinstance(record.get(key), str) and HEX32.match(record[key]) is not None, 'Invalid exec record ' + key)
        check(isinstance(record.get('command_sha256'), str) and HEX64.match(record['command_sha256']) is not None, 'Invalid exec command hash')
        return dict(request=request, exec_id=record['id'], exec_start_operation_id=record['start_operation_id'],
                    exec_command_sha256=record['command_sha256'], host_before=before, host_after=after,
                    stdout=stdout.decode('utf-8'))


def parse_lines(text, header, keys):
    lines = text.split('\n')
    check(lines and lines[-1] == '', 'Guest output not newline-terminated')
    lines = lines[:-1]
    check(len(lines) == len(keys) + 1 and lines[0] == header, 'Unexpected guest output shape')
    out = {}
    for key, line in zip(keys, lines[1:]):
        name, sep, value = line.partition('=')
        check(sep == '=' and name == key, 'Unexpected guest output field')
        out[key] = value
    return out


def int_field(value, name):
    check(POSITIVE.match(value) is not None, 'Invalid ' + name)
    return int(value)


def parse_probe(text, challenge):
    raw = parse_lines(text, PROBE_LABEL, PROBE_KEYS)
    check(raw['unit'] == 'active', 'Continuity unit is not active')
    check(BOOT.match(raw['boot_id']) is not None, 'Invalid guest boot ID')
    check(raw['challenge'] == challenge, 'Probe answered a different challenge')
    for key in ('hmac', 'marker_sha256'):
        check(HEX64.match(raw[key]) is not None, 'Invalid ' + key)
    check(GUEST_TIME.match(raw['unix_time']) is not None, 'Invalid guest clock')
    o = dict(unit=raw['unit'], boot_id=raw['boot_id'], pid=int_field(raw['pid'], 'pid'),
             start_ticks=int_field(raw['start_ticks'], 'start ticks'), counter=int_field(raw['counter'], 'counter'),
             challenge=raw['challenge'], previous=parse_previous(raw['previous']), hmac=raw['hmac'],
             marker_sha256=raw['marker_sha256'], unix_time=raw['unix_time'])
    check(o['pid'] > 1, 'Invalid pid')
    return o


def parse_start(text):
    raw = parse_lines(text, 'm5-continuity-start-v1', ('pid', 'start_ticks', 'boot_id'))
    check(BOOT.match(raw['boot_id']) is not None, 'Invalid guest boot ID')
    return dict(pid=int_field(raw['pid'], 'pid'), start_ticks=int_field(raw['start_ticks'], 'start ticks'), boot_id=raw['boot_id'])


def run_probe(vm):
    challenge = secrets.token_hex(32)
    r = vm.exec('probe', probe_argv(challenge), [])
    observation = parse_probe(r.pop('stdout'), challenge)
    return dict(version=VERSION, kind='m5-continuity-probe', project=vm.project, machine=vm.machine,
                vmctl_sha256=vm.sha256, challenge=challenge, observation=observation, **r)


# Decisions. Each check is named so the report can quote it.
def clock_ok(probe, allowance):
    t = decimal.Decimal(probe['observation']['unix_time'])
    return decimal.Decimal(repr(probe['host_before'])) - allowance <= t <= decimal.Decimal(repr(probe['host_after'])) + allowance


def validate_probe_shape(p):
    check(isinstance(p, dict) and p.get('version') == VERSION and p.get('kind') == 'm5-continuity-probe', 'Not a continuity probe record')
    o = p.get('observation')
    check(isinstance(o, dict) and set(o) == set(PROBE_KEYS), 'Invalid probe observation')
    check(isinstance(p.get('host_before'), float) and isinstance(p.get('host_after'), float) and p['host_before'] <= p['host_after'],
          'Invalid probe host bracket')
    for key in ('project', 'machine', 'exec_id'):
        check(isinstance(p.get(key), str) and IDENT.match(p[key]) is not None, 'Invalid probe ' + key)
    check(isinstance(p.get('challenge'), str) and HEX64.match(p['challenge']) is not None and o['challenge'] == p['challenge'],
          'Invalid probe challenge')
    check(all(isinstance(o[k], str) for k in ('unit', 'boot_id', 'hmac', 'marker_sha256', 'unix_time')), 'Invalid probe observation fields')
    check(BOOT.match(o['boot_id']) is not None and HEX64.match(o['hmac']) is not None and HEX64.match(o['marker_sha256']) is not None
          and GUEST_TIME.match(o['unix_time']) is not None, 'Invalid probe observation fields')
    for key in ('pid', 'start_ticks', 'counter'):
        check(type(o[key]) is int and o[key] > 0, 'Invalid probe ' + key)
    check(isinstance(o['previous'], list) and all(isinstance(c, str) for c in o['previous'])
          and parse_previous(','.join(o['previous'])) == o['previous'], 'Invalid answered-challenge history')


def single_checks(nonce, p, allowance, label):
    o = p['observation']
    return [
        (label + '_unit_active', o['unit'] == 'active'),
        (label + '_hmac_valid', hmac.compare_digest(mac(nonce, probe_message(o)), o['hmac'])),
        (label + '_marker_intact', o['marker_sha256'] == expected_marker_sha256(nonce)),
        (label + '_guest_clock_within_allowance', clock_ok(p, allowance)),
    ]


def compare_checks(nonce, before, after, allowance):
    a, b = before['observation'], after['observation']
    checks = [('same_machine', (before['project'], before['machine']) == (after['project'], after['machine']))]
    checks += single_checks(nonce, before, allowance, 'before')
    checks += single_checks(nonce, after, allowance, 'after')
    checks += [
        ('after_probe_ran_later', after['host_before'] >= before['host_after']),
        ('fresh_challenges', before['challenge'] != after['challenge']),
        ('same_boot_id', a['boot_id'] == b['boot_id']),
        ('same_pid', a['pid'] == b['pid']),
        ('same_start_ticks', a['start_ticks'] == b['start_ticks']),
        ('counter_increased', b['counter'] > a['counter']),
        ('after_answered_before_challenge', before['challenge'] in b['previous']),
        ('marker_unchanged', a['marker_sha256'] == b['marker_sha256']),
        ('guest_clock_not_regressed', decimal.Decimal(b['unix_time']) >= decimal.Decimal(a['unix_time'])),
    ]
    return checks


def verdict(checks, **extra):
    out = dict(version=VERSION, kind='m5-continuity-verdict', passed=all(ok for _, ok in checks),
               checks={name: ok for name, ok in checks}, failed=[name for name, ok in checks if not ok])
    out.update(extra)
    return out


def load_probe(path):
    with open(path, 'rb') as f:
        raw = f.read(65537)
    check(len(raw) <= 65536, 'Probe file too large')
    try:
        p = json.loads(raw)
    except ValueError:
        raise Failure('Invalid probe JSON: ' + path)
    validate_probe_shape(p)
    return p


def emit(value):
    sys.stdout.write(json.dumps(value, indent=2, sort_keys=True) + '\n')


def allowance_value(args):
    check(0 <= args.clock_allowance <= 60, '--clock-allowance must be 0..60 seconds')
    return decimal.Decimal(args.clock_allowance)


def cmd_start(args):
    vm = Vmctl(args)
    path = os.path.abspath(args.nonce_file)
    nonce = create_nonce_file(path)
    launched = vm.exec('start', start_argv(), [NONCE_ENV + '=' + nonce])
    out = launched.pop('stdout')
    check(nonce not in out, 'Guest start output carried the nonce')
    guest = parse_start(out)
    probe = run_probe(vm)
    o = probe['observation']
    identity = all(o[k] == guest[k] for k in ('pid', 'start_ticks', 'boot_id'))
    checks = single_checks(nonce, probe, allowance_value(args), 'verification') + [
        ('verification_is_started_process', identity), ('verification_is_first_answer', o['previous'] == [])]
    result = verdict(checks, project=vm.project, machine=vm.machine, unit=GUEST['unit'] + '.service',
                     marker_path=GUEST['state'] + '/marker', nonce_commitment=commitment(nonce), vmctl_sha256=vm.sha256,
                     launch=dict(guest, **launched), verification=probe)
    result['kind'] = 'm5-continuity-start'
    emit(result)
    return 0 if result['passed'] else 1


def cmd_probe(args):
    emit(run_probe(Vmctl(args)))
    return 0


def cmd_verify(args):
    nonce = read_nonce_file(args.nonce_file)
    p = load_probe(args.probe)
    result = verdict(single_checks(nonce, p, allowance_value(args), 'probe'), nonce_commitment=commitment(nonce))
    emit(result)
    return 0 if result['passed'] else 1


def cmd_compare(args):
    nonce = read_nonce_file(args.nonce_file)
    before, after = load_probe(args.before), load_probe(args.after)
    result = verdict(compare_checks(nonce, before, after, allowance_value(args)), nonce_commitment=commitment(nonce),
                     before=dict(exec_id=before['exec_id'], counter=before['observation']['counter']),
                     after=dict(exec_id=after['exec_id'], counter=after['observation']['counter']))
    emit(result)
    return 0 if result['passed'] else 1


def parser():
    p = argparse.ArgumentParser(prog='m5_continuity.py', description='M5 installed-node guest continuity probe (G8)')
    sub = p.add_subparsers(dest='command')
    sub.required = True
    for name, func in (('start', cmd_start), ('probe', cmd_probe)):
        s = sub.add_parser(name)
        s.set_defaults(func=func)
        s.add_argument('--vmctl', required=True, help='absolute path of the release vmctl')
        s.add_argument('--origin', required=True)
        s.add_argument('--ca-file', default='')
        s.add_argument('--state-dir', required=True, help='operator vmctl state directory')
        s.add_argument('--project', required=True)
        s.add_argument('--machine', required=True)
        if name == 'start':
            s.add_argument('--nonce-file', required=True, help='new file (0600) in a 0700 directory; never reused')
            s.add_argument('--clock-allowance', type=int, default=DEFAULT_CLOCK_ALLOWANCE)
    s = sub.add_parser('verify')
    s.set_defaults(func=cmd_verify)
    s.add_argument('--nonce-file', required=True)
    s.add_argument('--clock-allowance', type=int, default=DEFAULT_CLOCK_ALLOWANCE)
    s.add_argument('probe')
    s = sub.add_parser('compare')
    s.set_defaults(func=cmd_compare)
    s.add_argument('--nonce-file', required=True)
    s.add_argument('--clock-allowance', type=int, default=DEFAULT_CLOCK_ALLOWANCE)
    s.add_argument('before')
    s.add_argument('after')
    return p


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        return args.func(args)
    except (Failure, OSError, UnicodeDecodeError) as e:
        sys.stderr.write('m5_continuity: %s\n' % e)
        return 2


if __name__ == '__main__':
    sys.exit(main())
