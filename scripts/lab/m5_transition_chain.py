#!/usr/bin/python3 -I
"""M5 transition chain driver (runbook G14): steps I.2-I.5 under per-step deadlines.

Mac-side tool for docs/runbooks/m5-lab02-installed-transition.md, section I.
It runs the timed part of the installed transition as one program, because by
hand the chain does not fit its two clocks:

  - the CP preparation expires 9 minutes after it is created, and the runbook
    sends the admission (I.4) no later than 7 minutes after the prepare call;
  - the target qualification acceptance that the evidence binds is valid for
    15 minutes, and the node renews it about every 14 minutes.

Subcommands:

  check   read-only: validate the chain config, the pinned payloads and tools,
          the earlier phases' recorded outputs, and the W5 go/no-go timing
          (three measured W3 deliveries plus the launch allowance must fit in
          10 minutes). Sends nothing.
  run     check, then the chain, once, in a new run directory under
          --work-root, with exactly one attempt per step:
            S0  read the checkpoint (vmctl user checkpoint, read-only);
            S1  select TARGET_CHALLENGE (G5 observe-qualification.sh, read-only):
                the newest acceptance on helper B, at most 2 minutes old, no
                pending challenge (node or CP), the CP node row Ready on it;
            I.2 evidence: selectors built from S0, the I.1 policy and S1, uploaded
                into the delivery stage, delivered with G7 deliver.sh;
            I.3 vmctl user checkpoint-transition-prepare, then the node
                acceptance (deliver.sh);
            I.4 vmctl user checkpoint-transition-resume, then G6
                vmctl checkpoint command-hash --kind transition-resume;
            I.5 the launch (deliver.sh).
          Every chain value comes from the previous step's output, never from
          typed values. The single M5-H6(e) go-ahead token is given before I.2
          as --gate h6e and covers the chain.
  status  read-only: every run under --work-root, where it stopped, and the
          runbook's settlement row with the IDs it needs. A run is never
          resumed mid-chain; the only way on after a stop is the typed
          settlement (each with its own review decision), or, when no
          admission was sent, a new run after review (--after-review).
          Once an admission was sent (under this work root, or under any
          other: the vmctl profile keeps its transition request), no new
          chain runs in this M5 run, also after a G18 cancellation settled it.

Deadlines (checked against the clock before every step; a check that fails
stops the chain at that step boundary, cleanly and typed, and the next step is
never sent late):

  - S1: the selected acceptance is at most ACCEPTANCE_MAX_AGE_S old when I.2
    starts;
  - before each step, the time left before the target acceptance's
    valid_until must cover every later step's bound, the launch delivery, the
    launch allowance and LAUNCH_MARGIN_S (so I.4 is sent only if I.5 can still
    start in time);
  - I.3 and I.4: the admission is sent no later than PREPARE_TO_ADMIT_MAX_S
    after the prepare call was sent, and at least one vmctl bound before the
    CP preparation's expires_at;
  - I.5: starts only with at least (delivery cost + launch allowance +
    LAUNCH_MARGIN_S) left before valid_until, and must finish before it.

Delivery cost = max(the W3 measured delivery_wall_ms + the S1 QGA round trip,
every chain delivery's Mac-side wall time so far). A W3 output counts if it is
a passing delivery, or the exact "not pending" form W3' recorded: the node
daemon's own worker had already executed the retirement or disposal, and the
wrapper's run (daemon stop, CLI, daemon restore) found nothing pending. The
config lists exactly two outputs, F.4's then F.5's, and each not-pending form
must carry its own step's refusal (F.4: retirement, F.5: disposal). That
form measures the wrapper's overhead without a CLI that did work, so it can
understate the cost of I.2 and I.3. Every later gate uses the chain's own
measured deliveries, so an understatement can only stop the chain at a step
boundary before the admission.

Mac clock anomalies: every time above is the larger of the wall and the
monotonic time elapsed since the run started, so neither a sleep (macOS stops
the monotonic clock) nor a wall-clock step makes a deadline look further away.
Before I.2, I.3 and I.4, a wall/monotonic difference of more than
CLOCK_TOLERANCE_S stops the chain (`clock_anomaly`); before I.5 it is recorded
only, because a stop there costs the admission: its settlement is a
checkpoint-transition-cancel (G18), and no new chain follows in this M5 run.

Exit codes: 0 the chain completed and every check passed; 2 refused, or
stopped, before anything that changes product or node state was sent;
3 stopped at a step boundary with a known state (the settlement row says what
is left); 4 stopped with an uncertain outcome (inspect; never resend).

Evidence (per run directory, 0700; files 0600): state.json (atomic, written
before every mutating send), steps/NN-<step>.json (start/finish times, argv,
exit, output hashes, parsed IDs and every deadline check with its numbers),
files/ (the inputs it built, the vmctl outputs, the composed payloads), qga/
(the QGA runner's evidence directories), summary.json and evidence-index.json
(SHA-256 of every file). It reads no credential: the vmctl state directory is
only passed to vmctl, and the delivery payloads print no secret.

Dry run (--dry-run): the same program against fakes (for example
scripts/lab/testdata/m5_chain_fakes). It refuses a tool whose hash is the real
QGA runner's or upload tool's, and a CP origin whose host does not end in
.invalid; --clock-file and --dry-run-timeout are accepted only here.

Python 3.9+, standard library only, `python3 -I` compatible.
"""
import argparse
import calendar
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

# Pinned G5/G7 payloads this driver composes (merged files; a test binds them).
DELIVER_SHA256 = '7e20b2888c4ab8c1ef855cf30963939dad1f874cef15e2d01ff708e17c3c242b'
OBSERVE_QUALIFICATION_SHA256 = '45cb3fd5322dafd9a06b02e8f6a2a521352305f7c849043227cdcd2b7edbe64a'
# Prefixes of the UUID-pinned lab02 QGA runner and upload tool (fresh-cycle conventions).
REAL_QGA_PREFIX = '47478b0b'
REAL_UPLOAD_PREFIX = 'e0832e63'
M5_STATE = '/var/lib/agents-cloud/m5-desktop-runtime/service-agent'
STAGE = '/opt/agents-cloud-lab/m5-delivery-%s-%s'

# Clocks (runbook "Timing of I.2-I.5").
ACCEPTANCE_MAX_AGE_S = 120
PREPARE_TO_ADMIT_MAX_S = 420
PREPARATION_LIFETIME_S = 540
LAUNCH_MARGIN_S = 120
W5_BUDGET_S = 600
QUALIFICATION_LIFETIME_S = 900
CLOCK_TOLERANCE_S = 5
# Bounds on each local wait; the projections reserve exactly these.
VMCTL_TIMEOUT_S = 45        # vmctl's own 30 s request context, plus process start
HASH_TIMEOUT_S = 15         # offline command-hash
UPLOAD_TIMEOUT_S = 60
OBSERVE_TIMEOUT_S = 180
DELIVERY_TIMEOUT_S = 900    # the delivery wrapper waits up to 780 s
LAUNCH_ALLOWANCE_MIN_S = 60

H32 = re.compile(r'[0-9a-f]{32}')
H64 = re.compile(r'[0-9a-f]{64}')
DAY = re.compile(r'20[0-9]{6}')
PROJECT = re.compile(r'[A-Za-z0-9_-]{1,128}')
BOOT = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}')
DB = re.compile(r'ac_m[35]_[0-9a-f]{12}')
TIME = re.compile(r'([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(\.[0-9]{1,9})?(Z|([+-])([0-9]{2}):([0-9]{2}))')
GATE = 'h6e'

# Settlement rows: (exit code, runbook stop-table row).
SETTLEMENT = {
    'none': (2, 'Nothing that changes product or node state was sent. A new run may start once its '
                'precondition holds again (for a stale target, after the next renewal).'),
    'before_admission': (3, 'Stop table "I.2-I.3 refused, preparation expired, or the driver stopped before I.4": '
                            'no admission, nothing launched. A new preparation is allowed after review: a new run '
                            'with --after-review (new request names), with new evidence on the then-newest '
                            'target challenge.'),
    'delivery_uncertain_before_admission': (
        4, 'Stop table "I.2/I.3 delivery uncertain": no admission was sent, but the wrapper receipt is uncertain and '
           'a node override may be in place. Inspect the kept run, then deliver.sh MODE=recover GATE=recover '
           'WORK=<same> once; never a second delivery of the same work. A new run needs --after-review.'),
    'admission_uncertain': (
        4, 'Stop table "I.4 uncertain": an admission may exist. Never admit again. After review, read '
           '`vmctl user checkpoint` (read-only): state resume_retryable means no live admission; state transitioning '
           'means it exists, and then it is the row "admitted, never delivered" (G18: checkpoint-transition-cancel). '
           'A replay of the admission request is not authority: after a cancellation it still returns the canceled '
           'command (replayed=true). No new chain in this run either way.'),
    'admitted_not_launched': (
        3, 'Stop table "driver stopped between I.4 and I.5, or I.5 refused before the node CLI ran": admitted '
           'transition, never delivered. Settlement (G18), after review under M5-H6: one '
           '`vmctl user checkpoint-transition-cancel` with the run\'s checkpoint_id, the admitted command_sha256 and '
           '"acknowledge_closed_unrun": true. The CP accepts it only while the attempt has no launch grant row and no '
           'command receipt; it restores the pre-admission checkpoint (resume_retryable), machine and holds and '
           'releases the target-copy debt. Refused with transition_launch_authorized: a grant exists, use the row '
           '"I.5 uncertain". Do NOT request checkpoint-transition-terminal never_launched (the node cannot complete '
           'it for an undelivered launch). Then, if the record says preparation_issued: true, wait until the '
           'attempt\'s launch preparation has expired (observe-holds.sh launch_preparation_expires_at, at most '
           'canceled_at + 9 min; until then the helper may hold the owner busy) before any delivery to lab02; then '
           'one discard delivery of the canceled hash (deliver.sh COMMAND=checkpoint-transition-resume, same '
           'checkpoint and command_sha256, GATE=h6e, new WORK discard-r<N>): pass is tool_exit=1 (the CLI exits 1 by '
           'design and the wrapper then exits 1 after restoring the daemon), receipt_stage=restored, '
           'daemon_restored=true, command_exit=1 and error.txt exactly the node\'s "admitted transition was canceled by '
           'the control plane ..." line; anything else is a stop (escalate). A replay of the admission request still returns the canceled command: it is not '
           'authority. No new chain in this M5 run (the driver refuses one under any work root); r4 refuses a '
           'database with a cancellation (escalation, no M5-H6(h)). Do not reboot lab02.'),
    'launch_uncertain': (
        4, 'Stop table "I.5 uncertain": admitted transition, launch unknown. Never resend by itself. After review, '
           'one new wrapper run of the same checkpoint and command hash: it is lookup-only if the node journaled the '
           'launch, but a fresh launch if I.5 never reached the node CLI (then the helper refuses once valid_until '
           'has passed: if no launch grant was ever issued, checkpoint-transition-cancel settles it, G18, then the row '
           '"admitted, never delivered" from its wait and discard delivery on (I.5 reached the node CLI, so a node '
           'record is likely); it is refused with transition_launch_authorized otherwise). With a launch '
           'record and no running result: checkpoint-transition-terminal/-ambiguous and the disposal phases.'),
    'launched_check_failed': (
        3, 'Stop table "J.2/K.1 continuity failed" analogue: the launch delivery passed but a driver check failed '
           '(for example it finished after valid_until). No acceptance; record it and settle through J-K under '
           'M5-H6.'),
}
# A new run may follow only these; the others need settlement, never another chain (also after a G18
# cancellation: runbook stop table, admitted_not_launched).
RERUN_FREE = {'none'}
RERUN_AFTER_REVIEW = {'before_admission', 'delivery_uncertain_before_admission'}

CONFIG_KEYS = {
    'version': int, 'vmctl': str, 'vmctl_sha256': str, 'qga': str, 'qga_sha256': str, 'upload': str,
    'upload_sha256': str, 'origin': str, 'ca_file': str, 'admin_state_dir': str, 'project': str, 'machine': str,
    'checkpoint': str, 'boot_id': str, 'helper_b': str, 'artifact_policy_id': str, 'delivery_tool_sha256': str,
    'delivery_day': str, 'policy_input': str, 'policy_response': str, 'source_selection_output': str,
    'handoff_stage_output': str, 'handoff_run_output': str, 'w3_delivery_outputs': list, 'launch_allowance_s': int,
    'db': str,
}
OPTIONAL_KEYS = {'db'}


class Refused(Exception):
    """A refusal before any run directory or send (exit 2)."""


class Stop(Exception):
    def __init__(self, code, settlement, reason):
        Exception.__init__(self, reason)
        self.code, self.settlement, self.reason = code, settlement, reason


def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def parse_time(text):
    """RFC 3339 (Go's nanosecond form, Z or offset) to epoch seconds."""
    m = TIME.fullmatch(text) if isinstance(text, str) else None
    if not m:
        raise ValueError('not an RFC 3339 time: %r' % (text,))
    s = calendar.timegm(time.strptime(m.group(1), '%Y-%m-%dT%H:%M:%S')) + float(m.group(2) or 0)
    if m.group(4):
        s -= (1 if m.group(4) == '+' else -1) * (int(m.group(5)) * 3600 + int(m.group(6)) * 60)
    return s


def iso(t):
    ms = int(round(t * 1000))
    return time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(ms // 1000)) + '.%03dZ' % (ms % 1000)


def kv(text):
    """key=value lines; the last one wins (deliver.sh prints its verdict lines last)."""
    out = {}
    for line in text.splitlines():
        m = re.match(r'([a-z_][a-z0-9_]*)=(.*)$', line)
        if m:
            out[m.group(1)] = m.group(2)
    return out


def tokens(line):
    return dict(t.split('=', 1) for t in line.split() if '=' in t)


# observe-qualification.sh ===NODE: the CP node_inventory row, psql unaligned with ' ' between fields.
NODE_HEADER = ('node inventory_state stored_state readiness_scope linux_smoke_current artifact_policy_approved '
               'qualification_epoch qualification_id qualification_valid_until reported_generation last_heartbeat_at revoked_at')


def cp_node_row(text):
    """The ===NODE row as a dict, or None unless it is exactly the header and one complete row.

    Both timestamps hold one space and an unrevoked node's revoked_at is empty, so a
    usable row is 13 tokens; a revoked node, a NULL validity or a missing heartbeat is not.
    """
    if '\n===NODE\n' not in text or '\n===QUALIFICATIONS\n' not in text:
        return None
    body = text.split('\n===NODE\n', 1)[1].split('\n===QUALIFICATIONS\n', 1)[0].split('\n')
    if len(body) != 2 or body[0] != NODE_HEADER:
        return None
    t = body[1].split()
    if len(t) != 13:
        return None
    return {'node': t[0], 'inventory_state': t[1], 'readiness_scope': t[3], 'linux_smoke_current': t[4],
            'artifact_policy_approved': t[5], 'qualification_id': t[7]}


def write_new(path, data, mode=0o600):
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, 'wb') as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def open_new(path):
    return os.fdopen(os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), 'wb')


def write_atomic(path, data):
    tmp = Path(str(path) + '.tmp')
    if tmp.exists():
        tmp.unlink()
    write_new(tmp, data)
    os.replace(str(tmp), str(path))


def dumps(o):
    return (json.dumps(o, indent=1, sort_keys=True) + '\n').encode()


def printed_file(text, name):
    """The bytes of a run file (output.json, error.txt) that deliver.sh prints, verified against its printed SHA-256.

    None if the output prints no such file. deliver.sh prints `== <name> (sha256 <hex>, first 64 KiB)`, then
    the bounded copy, then one `echo`.
    """
    lines = text.split('\n')
    for i, line in enumerate(lines):
        m = re.fullmatch(r'== %s \(sha256 ([0-9a-f]{64}), first 64 KiB\)' % re.escape(name), line)
        if m:
            body = []
            for rest in lines[i + 1:]:
                if rest.startswith('== ') or rest.startswith('node_receipt='):
                    break
                body.append(rest)
            raw = '\n'.join(body)
            if raw.endswith('\n'):
                raw = raw[:-1]   # deliver.sh's `echo` after the bounded copy
            data = (raw + '\n').encode() if raw else b''
            if sha256_bytes(data) != m.group(1):
                raise ValueError('%s differs from its printed SHA-256 (truncated or garbled)' % name)
            return data
    return None


def output_json(text):
    """The CLI stdout that deliver.sh prints as output.json, verified against its printed SHA-256."""
    data = printed_file(text, 'output.json')
    if data is None:
        raise ValueError('no output.json in the delivery output')
    o = json.loads(data.decode())
    if type(o) is not dict:
        raise ValueError('output.json is not an object')
    return o


# The node CLI's refusal when the daemon's own worker already executed the admitted operation
# (internal/nodeclient/checkpoint_recovery_delivery.go at REV_S2 49a1a075), as error.txt holds it.
W3_NOT_PENDING_ERRORS = (b'node agent failed: requested retirement is not pending\n',
                         b'node agent failed: requested disposal is not pending\n')
# Each W3 input in config order and the one refusal its not-pending form may carry: F.4 delivers the
# resume retirement, F.5 the resume disposal (runbook "Pass rule for a delivery the daemon can also execute").
W3_STEPS = (('F.4', W3_NOT_PENDING_ERRORS[0]), ('F.5', W3_NOT_PENDING_ERRORS[1]))


def w3_delivery_form(text, step):
    """'pass', 'not_pending' or None for the W3 deliver.sh output of `step` ('F.4' or 'F.5').

    'not_pending' is exactly the W3' form: the wrapper ran and restored the daemon, the CLI exited 1 with
    an empty stdout and that step's own W3_NOT_PENDING_ERRORS line (F.4: retirement, F.5: disposal), and
    nothing else. Its product evidence (one execution row, the CP's completion) is checked by the runbook,
    not here.
    """
    errors = [e for s, e in W3_STEPS if s == step]
    if len(errors) != 1:
        return None
    d = kv(text)
    if not re.fullmatch(r'[0-9]{1,9}', d.get('delivery_wall_ms', '')):
        return None
    if d.get('tool_exit') == '0' and d.get('delivery_pass') == 'true':
        return 'pass'
    want = {'tool_exit': '1', 'delivery_pass': 'false', 'node_receipt': 'absent', 'receipt_stage': 'restored',
            'daemon_restored': 'true', 'command_exit': '1', 'command_result': 'exit-code'}
    if any(d.get(k) != v for k, v in want.items()):
        return None
    try:
        out, err = printed_file(text, 'output.json'), printed_file(text, 'error.txt')
    except ValueError:
        return None
    if out != b'' or err != errors[0]:
        return None
    return 'not_pending'


class Clock(object):
    """The Mac's wall clock, and a monotonic clock that a wall-clock step cannot move.

    On macOS time.monotonic() (mach_absolute_time) also stops while the Mac sleeps, so
    the two clocks' elapsed times differ after a sleep (wall ahead) and after a clock
    step (either way). A dry run's fake clock is the --clock-file; the fakes record a
    simulated sleep or step (`jumps`) in <clock-file>.jump, the seconds by which the
    wall clock moved without the monotonic one.
    """

    def __init__(self, path=None):
        self.path = path

    def now(self):
        if self.path is None:
            return time.time()
        return float(Path(self.path).read_text().strip())

    def mono(self):
        if self.path is None:
            return time.monotonic()
        try:
            jump = float(Path(self.path + '.jump').read_text().strip())
        except FileNotFoundError:
            jump = 0.0
        return self.now() - jump


def load_config(path, dry_run):
    """Strict chain config; every path absolute; refuses unknown keys."""
    try:
        raw = Path(path).read_bytes()
        c = json.loads(raw.decode())
    except (OSError, ValueError) as e:
        raise Refused('config unreadable: %s' % e)
    if type(c) is not dict:
        raise Refused('config must be one JSON object')
    unknown = sorted(set(c) - set(CONFIG_KEYS))
    missing = sorted(set(CONFIG_KEYS) - set(c) - OPTIONAL_KEYS)
    if unknown or missing:
        raise Refused('config keys: unknown %s, missing %s' % (unknown, missing))
    for k, t in CONFIG_KEYS.items():
        if k in c and type(c[k]) is not t:
            raise Refused('config %s must be %s' % (k, t.__name__))
    pat = {'vmctl_sha256': H64, 'qga_sha256': H64, 'upload_sha256': H64, 'project': PROJECT, 'machine': H32,
           'checkpoint': H32, 'boot_id': BOOT, 'helper_b': H64, 'artifact_policy_id': H32,
           'delivery_tool_sha256': H64, 'delivery_day': DAY, 'db': DB}
    for k, p in pat.items():
        if k in c and not p.fullmatch(c[k]):
            raise Refused('config %s has the wrong form' % k)
    if c['version'] != 1:
        raise Refused('config version must be 1')
    paths = ['vmctl', 'qga', 'upload', 'ca_file', 'admin_state_dir', 'policy_input', 'policy_response',
             'source_selection_output', 'handoff_stage_output', 'handoff_run_output']
    for k in paths:
        if not os.path.isabs(c[k]) or os.path.normpath(c[k]) != c[k]:
            raise Refused('config %s must be a clean absolute path' % k)
    w3 = c['w3_delivery_outputs']
    if len(w3) != len(W3_STEPS) or not all(type(p) is str and os.path.isabs(p) and os.path.normpath(p) == p for p in w3) \
            or len(set(w3)) != len(w3):
        raise Refused('config w3_delivery_outputs must list exactly the F.4 and then the F.5 delivery output (two distinct clean absolute paths)')
    if not LAUNCH_ALLOWANCE_MIN_S <= c['launch_allowance_s'] <= W5_BUDGET_S:
        raise Refused('config launch_allowance_s must be %d..%d' % (LAUNCH_ALLOWANCE_MIN_S, W5_BUDGET_S))
    m = re.fullmatch(r'https://([A-Za-z0-9.-]+)(:[0-9]{1,5})?', c['origin'])
    if not m:
        raise Refused('config origin must be https://host[:port]')
    if dry_run and not m.group(1).endswith('.invalid'):
        raise Refused('a dry run needs a CP origin whose host ends in .invalid')
    if not dry_run and m.group(1).endswith('.invalid'):
        raise Refused('a .invalid CP origin is for --dry-run only')
    return c


def read_text(path, what):
    try:
        return Path(path).read_text()
    except (OSError, UnicodeDecodeError) as e:
        raise Refused('%s unreadable (%s): %s' % (what, path, e))


def recorded_inputs(c):
    """Pre-chain values, each from an earlier phase's recorded output."""
    out = {}
    # E.4: source selection (observe-qualification.sh CHECKPOINT=<CHECKPOINT>), from this
    # checkpoint's fleet owner store and its own manifest, never a fail-closed output.
    e4 = read_text(c['source_selection_output'], 'E.4 source selection').splitlines()
    lines = [l for l in e4 if l.startswith('source_challenge_id=')]
    if len(lines) != 1:
        raise Refused('E.4 output must hold exactly one source_challenge_id line')
    if any(l.startswith('observation=refused') or l.startswith('source_selection=refused') for l in e4):
        raise Refused('E.4 output is a fail-closed observation (observation=refused)')
    stores = [tokens(l) for l in e4 if l.startswith('checkpoint_store ')]
    if len(stores) != 1 or stores[0].get('checkpoint') != c['checkpoint'] or stores[0].get('layout') != 'fleet' \
            or not H32.fullmatch(stores[0].get('owner', '')):
        raise Refused('E.4 output is not a selection for this checkpoint from its fleet owner store')
    manifests = [l for l in e4 if l.startswith('manifest checkpoint_matches=')]
    owners = [l for l in e4 if l.startswith('manifest_owner ')]
    if len(manifests) != 1 or not manifests[0].startswith('manifest checkpoint_matches=yes ') \
            or owners != ['manifest_owner disk_owner_operation_id=%s store_owner_matches=yes' % stores[0]['owner']]:
        raise Refused("E.4 output's manifest is not this checkpoint's, owned by its store's owner")
    out['source_owner'] = stores[0]['owner']
    t = tokens(lines[0])
    if not H32.fullmatch(t.get('source_challenge_id', '')) or not H64.fullmatch(t.get('source_provenance_sha256', '')):
        raise Refused('E.4 output has no selected source capture')
    out['source_challenge_id'], out['source_provenance_sha256'] = t['source_challenge_id'], t['source_provenance_sha256']
    # H.1 / H.2: the node unit after the handoff (NODE_UNIT_B).
    stage, ran = kv(read_text(c['handoff_stage_output'], 'H.1 output')), kv(read_text(c['handoff_run_output'], 'H.2 output'))
    if not H64.fullmatch(stage.get('target_node_unit_sha256', '')) or stage.get('validate_exit') != '0':
        raise Refused('H.1 output has no validated target_node_unit_sha256')
    if ran.get('tool_exit') != '0' or ran.get('receipt_stage') != 'completed' or ran.get('node_unit_sha256') != stage['target_node_unit_sha256']:
        raise Refused('H.2 output is not a completed handoff onto the H.1 target node unit')
    out['node_unit_b'] = stage['target_node_unit_sha256']
    # I.1: the approved policy and the CP's typed hash of it.
    try:
        pin = json.loads(read_text(c['policy_input'], 'I.1 input'))
        pout = json.loads(read_text(c['policy_response'], 'I.1 response'))
    except ValueError:
        raise Refused('I.1 policy input or response is not JSON')
    p = pin.get('policy') if type(pin) is dict else None
    if type(p) is not dict or type(pout) is not dict or pout.get('execution_authorized') is not False:
        raise Refused('I.1 policy input or response has the wrong form')
    if p.get('policy_id') != pout.get('policy_id') or not H32.fullmatch(str(p.get('policy_id'))) or not H64.fullmatch(str(pout.get('policy_sha256'))):
        raise Refused('I.1 response does not answer the policy input')
    if p.get('target_helper_sha256') != c['helper_b'] or p.get('allow_cgroup_recreation') is not True:
        raise Refused('I.1 policy does not target helper B with cgroup recreation')
    try:
        out['policy_not_before'], out['policy_expires_at'] = parse_time(p.get('not_before')), parse_time(p.get('expires_at'))
    except ValueError as e:
        raise Refused('I.1 policy window: %s' % e)
    out['policy'], out['policy_id'], out['policy_sha256'] = p, p['policy_id'], pout['policy_sha256']
    # W3: measured delivery wall times (F.4, F.5); a passing delivery or the exact W3' "not pending" form,
    # each bound to its own step: F.4's output may carry only the retirement refusal, F.5's only the disposal one.
    walls, forms, texts = [], [], []
    for (step, _), path in zip(W3_STEPS, c['w3_delivery_outputs']):
        text = read_text(path, 'W3 delivery output')
        form = w3_delivery_form(text, step)
        if form is None:
            raise Refused('W3 delivery output %s is not a measured passing or %s not-pending delivery' % (path, step))
        if text in texts:
            raise Refused('W3 delivery output %s is the same output as F.4; each step needs its own delivery' % path)
        walls.append(int(kv(text)['delivery_wall_ms']))
        forms.append(form)
        texts.append(text)
    out['w3_delivery_wall_ms'], out['w3_delivery_forms'] = walls, forms
    out['w3_max_s'] = max(walls) / 1000.0
    return out


def w5_go_no_go(w3_max_s, launch_allowance_s):
    """Runbook rule: three measured deliveries plus the launch allowance fit in 10 minutes."""
    total = 3 * w3_max_s + launch_allowance_s
    return total <= W5_BUDGET_S, total


class Driver(object):
    def __init__(self, args):
        self.args = args
        self.dry = args.dry_run
        if not self.dry and (args.clock_file or args.dry_run_timeout):
            raise Refused('--clock-file and --dry-run-timeout are for --dry-run only')
        self.clock = Clock(args.clock_file)
        self.cfg = load_config(args.config, self.dry)
        self.lab = Path(__file__).resolve().parent
        self.python = sys.executable if self.dry else '/usr/bin/python3'

    # ---- preflight (read-only) ------------------------------------------------
    def tool_pins(self):
        c = self.cfg
        for k, prefix in (('qga', REAL_QGA_PREFIX), ('upload', REAL_UPLOAD_PREFIX), ('vmctl', None)):
            try:
                actual = sha256_file(c[k])
            except OSError as e:
                raise Refused('%s unreadable: %s' % (k, e))
            if actual != c[k + '_sha256']:
                raise Refused('%s hash differs from %s_sha256' % (k, k))
            if self.dry and (actual.startswith(REAL_QGA_PREFIX) or actual.startswith(REAL_UPLOAD_PREFIX)):
                raise Refused('a dry run refuses the real lab02 %s' % k)
            if not self.dry and prefix and not actual.startswith(prefix):
                raise Refused('%s is not the pinned lab02 tool (%s...)' % (k, prefix))
        for name, pin in (('deliver.sh', DELIVER_SHA256), ('observe-qualification.sh', OBSERVE_QUALIFICATION_SHA256)):
            if sha256_file(self.lab / 'm5_lab02' / name) != pin:
                raise Refused('scripts/lab/m5_lab02/%s differs from its pin' % name)

    def preflight(self):
        self.tool_pins()
        self.rec = recorded_inputs(self.cfg)
        ok, total = w5_go_no_go(self.rec['w3_max_s'], self.cfg['launch_allowance_s'])
        self.go = {'w3_delivery_wall_ms': self.rec['w3_delivery_wall_ms'], 'w3_delivery_forms': self.rec['w3_delivery_forms'],
                   'launch_allowance_s': self.cfg['launch_allowance_s'],
                   'three_deliveries_plus_launch_s': round(total, 3), 'budget_s': W5_BUDGET_S, 'go': ok}
        if not ok:
            raise Refused('w5_timing_no_go: 3 x %.3f s + %d s = %.3f s > %d s; redesign the deliveries before W5'
                          % (self.rec['w3_max_s'], self.cfg['launch_allowance_s'], total, W5_BUDGET_S))
        now = self.clock.now()
        if not self.rec['policy_not_before'] <= now or self.rec['policy_expires_at'] - now < QUALIFICATION_LIFETIME_S:
            raise Refused('policy_window: the I.1 policy is not valid for the next %d s' % QUALIFICATION_LIFETIME_S)

    # ---- previous runs -------------------------------------------------------
    @staticmethod
    def runs(root):
        out = []
        if root.is_dir():
            for d in sorted(root.iterdir(), key=lambda p: int(p.name[1:]) if re.fullmatch(r'r[0-9]{1,4}', p.name) else -1):
                if re.fullmatch(r'r[0-9]{1,4}', d.name):
                    try:
                        s = json.loads((d / 'state.json').read_text())
                    except (OSError, ValueError):
                        s = {'run': d.name, 'phase': 'unreadable'}
                    out.append((d, s))
        return out

    def previous_runs_allow(self, root):
        reviewed = []
        for d, s in self.runs(root):
            st = s.get('settlement')
            if s.get('phase') == 'unreadable':
                raise Refused('run %s has no readable state.json; whether it sent an admission is unknown, inspect it '
                              'before anything else' % d.name)
            if s.get('phase') == 'completed':
                raise Refused('run %s completed a transition; one transition per run, settle through J-K' % d.name)
            if s.get('admission_sent') or st in SETTLEMENT and st not in RERUN_FREE | RERUN_AFTER_REVIEW:
                raise Refused('run %s sent an admission (%s); only its typed settlement may follow, never another chain'
                              % (d.name, st or s.get('phase')))
            if st in RERUN_FREE:
                continue
            reviewed.append(d.name)
        if reviewed and not self.args.after_review:
            raise Refused('run(s) %s stopped after sending; a new run needs --after-review "<review decision>"'
                          % ', '.join(reviewed))
        return reviewed

    # ---- run directory and evidence -----------------------------------------
    def open_run(self):
        root = Path(os.path.realpath(self.args.work_root))
        reviewed = self.previous_runs_allow(root)
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        if root.stat().st_uid != os.getuid() or root.stat().st_mode & 0o077:
            raise Refused('work root must be owned by this user and 0700')
        n = 1 + max([int(d.name[1:]) for d, _ in self.runs(root)] + [0])
        self.name = 'r%d' % n
        self.day = time.strftime('%Y%m%d', time.gmtime(self.clock.now()))
        # vmctl keeps each stable request name as <state>/request-operator-<name>.json; a used name would
        # replay an earlier admission (for example a run under another work root). Only the name is checked.
        for kind in ('prepare', 'transition'):
            if os.path.lexists(os.path.join(self.cfg['admin_state_dir'], 'request-operator-m5-%s-%s-%s.json' % (self.day, self.name, kind))):
                raise Refused('request name m5-%s-%s-%s was already used by this vmctl profile; use the work root of the earlier runs'
                              % (self.day, self.name, kind))
        # An admission sent under any work root (another day, another directory) ends the chains of this
        # M5 run: its only way on is its settlement (G18 cancel included), never another chain.
        sent = sorted(n for n in os.listdir(self.cfg['admin_state_dir'])
                      if re.fullmatch(r'request-operator-m5-20[0-9]{6}-r[0-9]{1,4}-transition\.json', n))
        if sent:
            raise Refused('this vmctl profile already sent an M5 transition admission (%s); only its typed settlement '
                          'may follow, never another chain, under any work root' % sent[0][len('request-operator-'):-len('.json')])
        self.dir = root / self.name
        self.dir.mkdir(mode=0o700)
        for sub in ('steps', 'files', 'qga'):
            (self.dir / sub).mkdir(mode=0o700)
        self.step_no = 0
        self.state = {'version': 1, 'run': self.name, 'dry_run': self.dry, 'phase': 'started', 'admission_sent': False,
                      'in_flight': None, 'sent': [], 'ids': {}, 'after_review': self.args.after_review or None,
                      'reviewed_runs': reviewed, 'gate': self.args.gate, 'config_sha256': sha256_file(self.args.config),
                      'started_at': iso(self.clock.now())}
        self.save()

    def save(self):
        write_atomic(self.dir / 'state.json', dumps(self.state))

    def keep(self, name, data):
        p = self.dir / 'files' / name
        write_new(p, data if isinstance(data, bytes) else data.encode())
        return p

    def record(self, step, rec):
        self.step_no += 1
        rec = dict(rec, step=step, dry_run=self.dry)
        write_new(self.dir / 'steps' / ('%02d-%s.json' % (self.step_no, step)), dumps(rec))

    def check(self, checks, name, value, limit, ok):
        checks.append({'check': name, 'value': round(value, 3) if isinstance(value, float) else value,
                       'limit': round(limit, 3) if isinstance(limit, float) else limit, 'ok': bool(ok)})
        return ok

    def delivery_cost(self):
        return max([self.rec['w3_max_s'] + self.observe_wall] + self.delivery_walls)

    def need(self, step):
        """Seconds that must remain before valid_until when `step` starts."""
        c = self.delivery_cost()
        later = {'evidence': [UPLOAD_TIMEOUT_S, c, VMCTL_TIMEOUT_S, c, VMCTL_TIMEOUT_S, HASH_TIMEOUT_S],
                 'prepare': [VMCTL_TIMEOUT_S, c, VMCTL_TIMEOUT_S, HASH_TIMEOUT_S],
                 'accept': [c, VMCTL_TIMEOUT_S, HASH_TIMEOUT_S],
                 'admit': [VMCTL_TIMEOUT_S, HASH_TIMEOUT_S],
                 'launch': []}[step]
        return sum(later) + c + self.cfg['launch_allowance_s'] + LAUNCH_MARGIN_S

    def now(self):
        """The Mac time used for every deadline: from the run's start, the larger of the
        wall and the monotonic elapsed time. A sleep (wall ahead) or a clock step
        forward counts by the wall clock, a step back by the monotonic one, so a clock
        anomaly never makes a deadline look further away than it is."""
        anchor = getattr(self, 'anchor', None)
        wall = self.clock.now()
        if anchor is None:
            return wall
        return anchor[0] + max(wall - anchor[0], self.clock.mono() - anchor[1])

    def drift(self):
        """Wall minus monotonic elapsed time since the run started (sleep or clock step)."""
        anchor = getattr(self, 'anchor', None)
        if anchor is None:
            return 0.0
        return (self.clock.now() - anchor[0]) - (self.clock.mono() - anchor[1])

    def gate_time(self, step, settlement, checks):
        """The per-step deadline checks; any failure stops before the step, recorded with its numbers."""
        try:
            return self.gate_checks(step, settlement, checks)
        except Stop as s:
            if getattr(self, 'dir', None) is not None:
                self.record('gate-' + step, {'outcome': s.code, 'reason': s.reason, 'settlement': s.settlement,
                                             'at': iso(self.now()), 'checks': checks})
            raise

    def gate_checks(self, step, settlement, checks):
        drift = self.drift()
        if not self.check(checks, 'clock_drift_s<=%d' % CLOCK_TOLERANCE_S, drift, CLOCK_TOLERANCE_S,
                          abs(drift) <= CLOCK_TOLERANCE_S) and step != 'launch':
            # Before the admission a stop is cheap. At I.5 a stop leaves an admitted transition that only
            # a cancellation settles (G18), and no chain follows it in this run, so the launch goes on if
            # the pessimistic time allows.
            raise Stop('clock_anomaly', settlement, 'the Mac wall clock moved %.1f s against its monotonic clock since the '
                       'run started (sleep or clock step); stopped before %s' % (drift, step))
        now = self.now()
        left = self.valid_until - now
        ok = self.check(checks, 'valid_until_left_s>=need_s', left, float(self.need(step)), left >= self.need(step))
        if step == 'evidence':
            age = now - self.accepted_at
            if not self.check(checks, 'acceptance_age_s<=%d' % ACCEPTANCE_MAX_AGE_S, age, ACCEPTANCE_MAX_AGE_S,
                              -CLOCK_TOLERANCE_S <= age <= ACCEPTANCE_MAX_AGE_S):
                raise Stop('target_qualification_stale', settlement,
                           'TARGET_CHALLENGE acceptance is %.1f s old at I.2 (limit %d s); wait for the next renewal'
                           % (age, ACCEPTANCE_MAX_AGE_S))
        if step in ('accept', 'admit'):
            spent = now + (self.delivery_cost() if step == 'accept' else 0) - self.prepare_sent
            ok = self.check(checks, 'admit_after_prepare_s<=%d' % PREPARE_TO_ADMIT_MAX_S, spent, PREPARE_TO_ADMIT_MAX_S,
                            spent <= PREPARE_TO_ADMIT_MAX_S) and ok
            room = self.preparation_expires - now - (self.delivery_cost() if step == 'accept' else 0)
            ok = self.check(checks, 'preparation_left_s>=%d' % VMCTL_TIMEOUT_S, room, VMCTL_TIMEOUT_S,
                            room >= VMCTL_TIMEOUT_S) and ok
        if not ok:
            raise Stop('deadline_' + step, settlement, 'the %s deadline would be missed; stopped before sending it' % step)
        return now

    # ---- subprocesses ---------------------------------------------------------
    def timeout(self, bound):
        return self.args.dry_run_timeout or bound

    def vmctl(self, argv, out_name, bound):
        argv = [self.cfg['vmctl']] + argv
        t0, w0 = self.now(), time.time()
        try:
            p = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=self.timeout(bound))
            rc, out, err = p.returncode, p.stdout, p.stderr
        except subprocess.TimeoutExpired as e:
            rc, out, err = None, e.stdout or b'', e.stderr or b''
        t1 = self.now()
        self.keep(out_name, out)
        self.keep(out_name + '.stderr', err[-4096:])
        return {'argv': argv, 'exit': rc, 'started_at': iso(t0), 'finished_at': iso(t1), 'wall_s': round(t1 - t0, 3),
                'local_wall_s': round(time.time() - w0, 3), 'stdout_sha256': sha256_bytes(out),
                'stderr_tail': err[-512:].decode(errors='replace')}, out, t0, t1

    def cp_args(self, *rest):
        c = self.cfg
        return list(rest) + ['--origin', c['origin'], '--ca-file', c['ca_file'], '--state-dir', c['admin_state_dir']]

    def compose(self, name, payload, values):
        data = (self.lab / 'm5_lab02' / payload).read_bytes()
        pin = DELIVER_SHA256 if payload == 'deliver.sh' else OBSERVE_QUALIFICATION_SHA256
        if sha256_bytes(data) != pin:
            raise Stop('payload_pin', self.unsent_settlement(), '%s changed since the preflight' % payload)
        for k, v in values:
            if not re.fullmatch(r'[A-Za-z0-9._/-]{1,128}', v):
                raise Stop('payload_value', self.unsent_settlement(), 'unsafe value for %s' % k)
        composed = ''.join('%s=%s\n' % kv_ for kv_ in values).encode() + data
        p = self.keep(name + '.sh', composed)
        return p, sha256_bytes(composed)

    def send(self, name, composed, bound):
        """One QGA call (send <evidence-dir> <composed.sh>); the evidence dir is new."""
        ev = self.dir / 'qga' / name
        t0, w0 = self.now(), time.time()
        with open(str(composed), 'rb') as stdin, open_new(self.dir / 'files' / (name + '.qga.stdout')) as so, \
                open_new(self.dir / 'files' / (name + '.qga.stderr')) as se:
            try:
                rc = subprocess.run([self.python, '-I', self.cfg['qga'], str(ev)], stdin=stdin, stdout=so, stderr=se,
                                    timeout=self.timeout(bound)).returncode
            except subprocess.TimeoutExpired:
                rc = None
        t1 = self.now()
        try:
            text = (ev / 'output.txt').read_text()
        except (OSError, UnicodeDecodeError):
            text = None
        return rc, text, t0, t1, round(time.time() - w0, 3)

    def unsent_settlement(self):
        if self.state['admission_sent']:
            return 'admitted_not_launched'
        return 'before_admission' if self.state['sent'] else 'none'

    def mark_sending(self, step):
        self.state['in_flight'] = step
        self.state['sent'].append({'step': step, 'at': iso(self.now())})
        if step == 'admit':
            self.state['admission_sent'] = True
        self.save()

    def mark_done(self, phase):
        self.state['in_flight'] = None
        self.state['phase'] = phase
        self.save()

    # ---- steps ---------------------------------------------------------------
    def read_checkpoint(self):
        c = self.cfg
        rec, out, _, _ = self.vmctl(self.cp_args('user', 'checkpoint') + ['--project', c['project'], '--checkpoint', c['checkpoint']],
                                    'checkpoint.json', VMCTL_TIMEOUT_S)
        try:
            if rec['exit'] != 0:
                raise ValueError('vmctl exit %s' % rec['exit'])
            o = json.loads(out.decode())
            m = o['suspend_receipt']['manifest']
            own = o['retry_ownership']
            ok = (o.get('id') == c['checkpoint'] and o.get('project_id') == c['project'] and o.get('machine_id') == c['machine']
                  and type(m) is dict and m.get('checkpoint_id') == c['checkpoint'] and type(m.get('source')) is dict
                  and isinstance(m['source'].get('node_id'), str) and o.get('node_id') == m['source']['node_id']
                  and type(own) is dict and own.get('version') == 2 and own.get('phase') == 'resume_retryable'
                  and own.get('resume') is None and type(own.get('retired_attempts')) is list and own['retired_attempts'])
            if not ok:
                raise ValueError('not the F.5 resume_retryable checkpoint of this machine')
        except (ValueError, KeyError, TypeError) as e:
            self.record('read-checkpoint', dict(rec, outcome='refused', reason=str(e)))
            raise Stop('checkpoint_unusable', 'none', 'vmctl user checkpoint: %s' % e)
        self.manifest, self.ownership, self.node_id = m, own, m['source']['node_id']
        self.state['ids'].update(node_id=self.node_id, checkpoint=c['checkpoint'])
        self.record('read-checkpoint', dict(rec, outcome='ok', node_id=self.node_id,
                                            manifest_json_sha256=sha256_bytes(json.dumps(m, sort_keys=True).encode()),
                                            retry_ownership_revision=own.get('revision')))

    def select_target(self):
        c = self.cfg
        values = [('STATE', M5_STATE)] + ([('DB', c['db'])] if 'db' in c else [])
        composed, csha = self.compose('observe-qualification', 'observe-qualification.sh', values)
        rc, text, t0, t1, local = self.send('observe-qualification', composed, OBSERVE_TIMEOUT_S)
        self.observe_wall = t1 - t0
        rec = {'composed_sha256': csha, 'qga_exit': rc, 'started_at': iso(t0), 'finished_at': iso(t1),
               'wall_s': round(t1 - t0, 3), 'local_wall_s': local, 'checks': []}
        try:
            if rc != 0 or not text:
                raise Stop('observe_failed', 'none', 'observe-qualification.sh exit %s' % rc)
            rec['output_sha256'] = sha256_bytes(text.encode())
            lines = text.splitlines()
            d = kv(text)
            if d.get('boot_id') != c['boot_id']:
                raise Stop('boot_changed', 'none', 'lab02 boot_id %s is not the recorded boot' % d.get('boot_id'))
            dates = [parse_time(l) for l in lines if re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z', l)]
            if len(dates) < 2 or not all(self.check(rec['checks'], 'guest_clock_in_bracket', g, iso(t0),
                                                    t0 - CLOCK_TOLERANCE_S - 1 <= g <= t1 + CLOCK_TOLERANCE_S) for g in (dates[0], dates[-1])):
                raise Stop('clock_skew', 'none', 'the lab02 clock is not within %d s of this Mac' % CLOCK_TOLERANCE_S)
            newest = [l for l in lines if l.startswith('newest_acceptance challenge=')]
            node_acc = [tokens(l) for l in lines if l.startswith('node_accepted ')]
            if len(newest) != 1 or len(node_acc) != 1:
                raise Stop('target_qualification_invalid', 'none', 'no single newest acceptance')
            n = tokens(newest[0])
            if not H32.fullmatch(n.get('challenge', '')) or not H64.fullmatch(n.get('provenance_sha256', '')):
                raise Stop('target_qualification_invalid', 'none', 'newest acceptance has no valid challenge/provenance')
            self.accepted_at, self.valid_until = parse_time(n['accepted_at']), parse_time(n['valid_until'])
            exes = {k.split('_main_pid')[0]: tokens(l).get('exe_sha256') for l in lines for k in ('helper_main_pid', 'node_main_pid')
                    if l.startswith(k + '=')}
            pending = text.split('===PENDING', 1)[1].split('rows_rc=', 1)[0].strip().splitlines() if '===PENDING' in text else None
            # Readiness is the CP's node_inventory view (===NODE), not the acceptance's `ready`: the CP
            # writes Ready: false into every qualification result (internal/enrollment/qualification.go),
            # so the node's persisted acceptance always prints ready=false.
            node_row = cp_node_row(text) or {}
            checks = [
                ('lane_helper==helper_b', n.get('lane_helper'), c['helper_b']),
                ('helper_exe==helper_b', exes.get('helper'), c['helper_b']),
                ('node_exe==helper_b', exes.get('node'), c['helper_b']),
                ('node_accepted==newest', node_acc[0].get('challenge'), n['challenge']),
                ('cp_node==node_id', node_row.get('node'), self.node_id),
                ('cp_inventory_state', node_row.get('inventory_state'), 'Ready'),
                ('cp_readiness_scope', node_row.get('readiness_scope'), 'linux_microvm'),
                ('cp_qualification_id==newest', node_row.get('qualification_id'), n['challenge']),
            ]
            for name, value, want in checks:
                if not self.check(rec['checks'], name, value, want, value == want):
                    raise Stop('target_qualification_invalid', 'none', '%s: %s' % (name, value))
            if not self.check(rec['checks'], 'target!=source', n['challenge'], self.rec['source_challenge_id'],
                              n['challenge'] != self.rec['source_challenge_id']):
                raise Stop('target_qualification_invalid', 'none', 'the newest acceptance is the source challenge')
            if pending is None or d.get('rows_rc') != '0' or not pending or not pending[0].startswith('challenge '):
                raise Stop('observe_failed', 'none', 'CP pending challenges unreadable')
            if not (self.check(rec['checks'], 'pending_at_node', d.get('pending_at_node'), 'none', d.get('pending_at_node') == 'none')
                    and self.check(rec['checks'], 'cp_pending_rows', len(pending) - 1, 0, len(pending) == 1)):
                raise Stop('target_qualification_pending', 'none', 'a qualification challenge is pending; wait for the renewal to finish')
            # The acceptance lives 15 minutes (internal/enrollment/qualification.go); a later valid_until
            # would make every deadline below look further away than the node's own check.
            if not self.check(rec['checks'], 'valid_until-accepted_at<=%d' % QUALIFICATION_LIFETIME_S,
                              self.valid_until - self.accepted_at, QUALIFICATION_LIFETIME_S,
                              0 < self.valid_until - self.accepted_at <= QUALIFICATION_LIFETIME_S + 1):
                raise Stop('target_qualification_invalid', 'none', 'valid_until is not within %d s of accepted_at'
                           % QUALIFICATION_LIFETIME_S)
        except ValueError as e:
            self.record('select-target', dict(rec, outcome='refused', reason=str(e)))
            raise Stop('observe_failed', 'none', 'observe-qualification output: %s' % e)
        except Stop as s:
            self.record('select-target', dict(rec, outcome=s.code, reason=s.reason))
            raise
        self.target = n
        self.state['ids'].update(target_challenge_id=n['challenge'], target_accepted_at=n['accepted_at'],
                                 target_valid_until=n['valid_until'], target_provenance_sha256=n['provenance_sha256'])
        self.save()
        self.record('select-target', dict(rec, outcome='ok', target_challenge_id=n['challenge'], epoch=n.get('epoch'),
                                          accepted_at=n['accepted_at'], valid_until=n['valid_until'],
                                          provenance_sha256=n['provenance_sha256']))

    def deliver(self, step, work, values):
        c = self.cfg
        dt = c['delivery_tool_sha256']
        base = [('TOOL8', dt[:8]), ('DAY', c['delivery_day']), ('TOOL_SHA', dt), ('MODE', 'deliver'), ('WORK', work),
                ('GATE', self.args.gate), ('NODE_SHA', c['helper_b']), ('NODE_UNIT_SHA', self.rec['node_unit_b'])]
        composed, csha = self.compose('deliver-' + work, 'deliver.sh', base + values)
        self.mark_sending(step)
        rc, text, t0, t1, local = self.send('deliver-' + work, composed, DELIVERY_TIMEOUT_S)
        self.delivery_walls.append(t1 - t0)
        d = kv(text or '')
        refused = [l for l in (text or '').splitlines() if l.startswith('refused: ')]
        if refused and rc == 2 and 'tool_exit' not in d:
            outcome = 'refused'
        elif rc is None or not (text or '').rstrip('\n').split('\n')[-1].startswith('tool_exit=') or d.get('tool_exit') != str(rc):
            outcome = 'uncertain'
        elif d['tool_exit'] == '0' and d.get('delivery_pass') == 'true' and d.get('node_receipt') == 'typed':
            outcome = 'pass'
        elif d['tool_exit'] == '4' and d.get('receipt_stage') == 'restored' and d.get('daemon_restored') == 'true':
            outcome = 'failed'   # deliver.sh exit 4: the wrapper finished, the daemon is back, no pass
        else:
            outcome = 'uncertain'
        rec = {'work': work, 'composed_sha256': csha, 'qga_exit': rc, 'started_at': iso(t0), 'finished_at': iso(t1),
               'wall_s': round(t1 - t0, 3), 'local_wall_s': local, 'outcome': outcome,
               'output_sha256': sha256_bytes(text.encode()) if text else None,
               'refused': refused[:1], 'checks': []}
        for k in ('tool_exit', 'delivery_pass', 'node_receipt', 'command_exit', 'command_result', 'daemon_restored',
                  'receipt_stage', 'delivery_wall_ms', 'delivery_started_at', 'delivery_finished_at', 'input_sha256',
                  'delivery_config_sha256'):
            rec[k] = d.get(k)
        return outcome, rec, text, t1

    def evidence(self):
        c = self.cfg
        checks = []
        self.gate_time('evidence', 'none', checks)
        selectors = {'version': 1, 'node_id': self.node_id, 'manifest': self.manifest, 'prior_ownership': self.ownership,
                     'policy': self.rec['policy'], 'source_challenge_id': self.rec['source_challenge_id'],
                     'target_challenge_id': self.target['challenge']}
        raw = (json.dumps(selectors, sort_keys=True) + '\n').encode()
        if len(raw) > 65536:
            raise Stop('selectors_too_large', 'none', 'selectors exceed the 64 KiB input bound')
        local = self.keep('selectors.json', raw)
        input_name = 'selectors-%s.json' % self.name
        target = STAGE % (c['delivery_tool_sha256'][:8], c['delivery_day']) + '/inputs/' + input_name
        self.mark_sending('upload')
        t0 = self.now()
        try:
            p = subprocess.run([self.python, '-I', c['upload'], str(local), target], stdin=subprocess.DEVNULL, capture_output=True,
                               timeout=self.timeout(UPLOAD_TIMEOUT_S))
            urc, uout = p.returncode, p.stdout
        except subprocess.TimeoutExpired:
            urc, uout = None, b''
        self.record('upload-selectors', {'target': target, 'sha256': sha256_bytes(raw), 'exit': urc, 'started_at': iso(t0),
                                         'finished_at': iso(self.now()), 'stdout': uout[-200:].decode(errors='replace'),
                                         'checks': checks})
        if urc != 0:
            raise Stop('upload_failed', 'before_admission', 'selectors upload exit %s' % urc)
        self.mark_done('selectors_uploaded')
        outcome, rec, text, _ = self.deliver('evidence', 'evidence-' + self.name,
                                             [('COMMAND', 'checkpoint-transition-evidence'), ('INPUT', input_name)])
        try:
            if outcome != 'pass':
                raise Stop('delivery_' + outcome, 'delivery_uncertain_before_admission' if outcome == 'uncertain' else 'before_admission',
                           'I.2 evidence delivery %s' % outcome)
            o = output_json(text)
            e = o.get('evidence')
            pairs = [('input_sha256', rec['input_sha256'], sha256_bytes(raw)), ('version', o.get('version'), 1),
                     ('execution_authorized', o.get('execution_authorized'), False),
                     ('policy_sha256==I.1', o.get('policy_sha256'), self.rec['policy_sha256']),
                     ('evidence.policy_sha256==I.1', (e or {}).get('policy_sha256'), self.rec['policy_sha256']),
                     ('evidence.checkpoint_id', (e or {}).get('checkpoint_id'), c['checkpoint']),
                     ('evidence.node_id', (e or {}).get('node_id'), self.node_id),
                     ('evidence.source.provenance==E.4', ((e or {}).get('source') or {}).get('provenance_sha256'), self.rec['source_provenance_sha256']),
                     ('evidence.target.provenance==S1', ((e or {}).get('target') or {}).get('provenance_sha256'), self.target['provenance_sha256'])]
            for name, value, want in pairs:
                if not self.check(rec['checks'], name, value, want, value == want and value is not None):
                    raise Stop('evidence_check_failed', 'before_admission', '%s: %r' % (name, value))
            if type(e) is not dict or not H64.fullmatch(str(o.get('evidence_sha256'))):
                raise Stop('evidence_check_failed', 'before_admission', 'no typed evidence')
        except ValueError as x:
            rec['outcome'] = 'unverifiable'
            self.record('i2-evidence', rec)
            raise Stop('evidence_check_failed', 'before_admission', str(x))
        except Stop as s:
            self.record('i2-evidence', dict(rec, stop=s.code))
            raise
        self.evidence_obj, self.evidence_sha = e, o['evidence_sha256']
        self.state['ids'].update(evidence_sha256=self.evidence_sha, policy_sha256=o['policy_sha256'])
        self.mark_done('evidence_delivered')
        self.record('i2-evidence', dict(rec, evidence_sha256=self.evidence_sha, evidence_json_sha256=sha256_bytes(json.dumps(e, sort_keys=True).encode())))

    def prepare(self):
        c = self.cfg
        checks = []
        self.gate_time('prepare', 'before_admission', checks)
        inp = self.keep('prepare-input.json', json.dumps({'policy_id': self.rec['policy_id'], 'artifact_policy_id': c['artifact_policy_id'],
                                                          'evidence': self.evidence_obj}, sort_keys=True) + '\n')
        request = 'm5-%s-%s-prepare' % (self.day, self.name)
        self.mark_sending('prepare')
        self.prepare_sent = self.now()
        rec, out, t0, t1 = self.vmctl(self.cp_args('user', 'checkpoint-transition-prepare') +
                                      ['--request', request, '--project', c['project'], '--machine', c['machine'], '--input-file', str(inp)],
                                      'prepare.json', VMCTL_TIMEOUT_S)
        rec.update(request=request, checks=checks, input_sha256=sha256_file(inp))
        try:
            if rec['exit'] != 0:
                raise Stop('cp_refused' if rec['exit'] is not None else 'cp_uncertain', 'before_admission',
                           'prepare: vmctl exit %s' % rec['exit'])
            o = json.loads(out.decode())
            p = o.get('preparation') or {}
            self.preparation_expires = parse_time(p.get('expires_at'))
            pairs = [('replayed', o.get('replayed'), False), ('execution_authorized', o.get('execution_authorized'), False),
                     ('project_id', p.get('project_id'), c['project']), ('machine_id', p.get('machine_id'), c['machine']),
                     ('policy_id', p.get('policy_id'), self.rec['policy_id']),
                     ('artifact_policy_id', p.get('artifact_policy_id'), c['artifact_policy_id']),
                     ('evidence==I.2', p.get('evidence'), self.evidence_obj)]
            for name, value, want in pairs:
                if not self.check(checks, name, value if name != 'evidence==I.2' else 'object', 'equal', value == want):
                    raise Stop('cp_check_failed', 'before_admission', 'prepare: %s differs' % name)
            if not H32.fullmatch(str(p.get('id'))):
                raise Stop('cp_check_failed', 'before_admission', 'prepare: no preparation ID')
            created = self.preparation_expires - PREPARATION_LIFETIME_S
            if not self.check(checks, 'cp_created_in_bracket', created, iso(t0),
                              t0 - CLOCK_TOLERANCE_S <= created <= t1 + CLOCK_TOLERANCE_S):
                raise Stop('clock_skew', 'before_admission', 'the CP clock is not within %d s of this Mac' % CLOCK_TOLERANCE_S)
        except ValueError as e:
            self.record('i3-prepare', dict(rec, outcome='unparsable', reason=str(e)))
            raise Stop('cp_check_failed', 'before_admission', 'prepare output: %s' % e)
        except Stop as s:
            self.record('i3-prepare', dict(rec, outcome=s.code, reason=s.reason))
            raise
        self.preparation_id = p['id']
        self.state['ids'].update(preparation_id=p['id'], preparation_expires_at=p['expires_at'], prepare_sent_at=iso(self.prepare_sent),
                                 prepare_request=request)
        self.mark_done('prepared')
        self.record('i3-prepare', dict(rec, outcome='ok', preparation_id=p['id'], expires_at=p['expires_at'],
                                       prepare_sent_at=iso(self.prepare_sent)))

    def accept(self):
        checks = []
        self.gate_time('accept', 'before_admission', checks)
        outcome, rec, text, _ = self.deliver('accept', 'accept-' + self.name,
                                             [('COMMAND', 'checkpoint-transition-accept'), ('PREPARATION', self.preparation_id),
                                              ('EVIDENCE_SHA', self.evidence_sha)])
        rec['checks'] = checks + rec['checks']
        try:
            if outcome != 'pass':
                raise Stop('delivery_' + outcome, 'delivery_uncertain_before_admission' if outcome == 'uncertain' else 'before_admission',
                           'I.3 acceptance delivery %s' % outcome)
            o = output_json(text)
            p = o.get('preparation') or {}
            for name, value, want in (('version', o.get('version'), 1), ('preparation.id', p.get('id'), self.preparation_id),
                                      ('execution_authorized', o.get('execution_authorized'), False)):
                if not self.check(rec['checks'], name, value, want, value == want):
                    raise Stop('accept_check_failed', 'before_admission', '%s: %r' % (name, value))
        except ValueError as x:
            self.record('i3-accept', dict(rec, outcome='unverifiable'))
            raise Stop('accept_check_failed', 'before_admission', str(x))
        except Stop as s:
            self.record('i3-accept', dict(rec, stop=s.code))
            raise
        self.mark_done('accepted')
        self.record('i3-accept', rec)

    def admit(self):
        c = self.cfg
        checks = []
        self.gate_time('admit', 'before_admission', checks)
        inp = self.keep('admit-input.json', json.dumps({'preparation_id': self.preparation_id}) + '\n')
        request = 'm5-%s-%s-transition' % (self.day, self.name)
        self.mark_sending('admit')
        rec, out, t0, t1 = self.vmctl(self.cp_args('user', 'checkpoint-transition-resume') +
                                      ['--request', request, '--project', c['project'], '--machine', c['machine'], '--input-file', str(inp)],
                                      'admit.json', VMCTL_TIMEOUT_S)
        rec.update(request=request, checks=checks)
        try:
            if rec['exit'] != 0:
                raise Stop('admission_uncertain', 'admission_uncertain', 'I.4: vmctl exit %s; an admission may exist' % rec['exit'])
            o = json.loads(out.decode())
            if not self.check(checks, 'replayed', o.get('replayed'), False, o.get('replayed') is False) or type(o.get('checkpoint')) is not dict:
                raise Stop('admission_check_failed', 'admitted_not_launched', 'I.4 answered a replayed or untyped admission')
        except ValueError as e:
            self.record('i4-admit', dict(rec, outcome='unparsable', reason=str(e)))
            raise Stop('admission_uncertain', 'admission_uncertain', 'I.4 output unparsable: %s' % e)
        except Stop as s:
            self.record('i4-admit', dict(rec, outcome=s.code, reason=s.reason))
            raise
        self.mark_done('admitted')
        self.record('i4-admit', dict(rec, outcome='ok'))
        hrec, hout, _, _ = self.vmctl(['checkpoint', 'command-hash', '--kind', 'transition-resume', '--input-file',
                                       str(self.dir / 'files' / 'admit.json')], 'command-hash.json', HASH_TIMEOUT_S)
        hrec['checks'] = []
        try:
            if hrec['exit'] != 0:
                raise ValueError('command-hash exit %s' % hrec['exit'])
            h = json.loads(hout.decode())
            for name, value, want in (('node_command', h.get('node_command'), 'checkpoint-transition-resume'),
                                      ('checkpoint_id', h.get('checkpoint_id'), c['checkpoint']), ('node_id', h.get('node_id'), self.node_id)):
                if not self.check(hrec['checks'], name, value, want, value == want):
                    raise ValueError('%s: %r' % (name, value))
            if not H64.fullmatch(str(h.get('command_sha256'))) or not H32.fullmatch(str(h.get('operation_id'))):
                raise ValueError('no typed command hash')
        except ValueError as e:
            self.record('i4-command-hash', dict(hrec, outcome='refused', reason=str(e)))
            raise Stop('command_hash_failed', 'admitted_not_launched', 'I.4 command hash: %s' % e)
        self.command = h
        self.state['ids'].update(transition_request=request, transition_operation_id=h['operation_id'],
                                 transition_command_sha256=h['command_sha256'])
        self.save()
        self.record('i4-command-hash', dict(hrec, outcome='ok', operation_id=h['operation_id'], command_sha256=h['command_sha256']))

    def launch(self):
        c = self.cfg
        checks = []
        self.gate_time('launch', 'admitted_not_launched', checks)
        outcome, rec, text, t1 = self.deliver('launch', 'launch-' + self.name,
                                              [('COMMAND', 'checkpoint-transition-resume'), ('CHECKPOINT', c['checkpoint']),
                                               ('COMMAND_SHA', self.command['command_sha256'])])
        rec['checks'] = checks + rec['checks']
        try:
            if outcome == 'refused':
                raise Stop('delivery_refused', 'admitted_not_launched', 'I.5 delivery refused before anything changed')
            if outcome != 'pass':
                raise Stop('delivery_' + outcome, 'launch_uncertain', 'I.5 launch delivery %s' % outcome)
            o = output_json(text)
            for name, value, want in (('version', o.get('version'), 1), ('checkpoint_id', o.get('checkpoint_id'), c['checkpoint']),
                                      ('command_sha256', o.get('command_sha256'), self.command['command_sha256']),
                                      ('delivery_completed', o.get('delivery_completed'), True)):
                if not self.check(rec['checks'], name, value, want, value == want):
                    raise Stop('launch_check_failed', 'launch_uncertain', '%s: %r' % (name, value))
            guest_done = parse_time(rec.get('delivery_finished_at'))
            if not (self.check(rec['checks'], 'mac_finished<valid_until', t1, self.valid_until, t1 < self.valid_until)
                    and self.check(rec['checks'], 'guest_finished<valid_until', guest_done, self.valid_until, guest_done < self.valid_until)):
                raise Stop('launch_after_valid_until', 'launched_check_failed', 'I.5 finished after the target acceptance expired')
        except ValueError as x:
            self.record('i5-launch', dict(rec, outcome='unverifiable'))
            raise Stop('launch_check_failed', 'launch_uncertain', str(x))
        except Stop as s:
            self.record('i5-launch', dict(rec, stop=s.code))
            raise
        self.mark_done('launched')
        self.record('i5-launch', rec)

    # ---- the chain -------------------------------------------------------------
    def run(self):
        self.preflight()
        self.open_run()
        self.anchor = (self.clock.now(), self.clock.mono())
        self.observe_wall, self.delivery_walls = 0.0, []
        self.record('preflight', {'w5_go_no_go': self.go, 'node_unit_b': self.rec['node_unit_b'],
                                  'source_challenge_id': self.rec['source_challenge_id'], 'policy_id': self.rec['policy_id'],
                                  'policy_sha256': self.rec['policy_sha256'], 'gate': self.args.gate,
                                  'deliver_sha256': DELIVER_SHA256, 'observe_qualification_sha256': OBSERVE_QUALIFICATION_SHA256,
                                  'tools': {k: self.cfg[k + '_sha256'] for k in ('vmctl', 'qga', 'upload')}})
        try:
            self.read_checkpoint()
            self.select_target()
            self.evidence()
            self.prepare()
            self.accept()
            self.admit()
            self.launch()
        except Stop as s:
            return self.finish(s)
        except Exception as e:  # an unexpected failure is a stop with an uncertain step
            step = self.state.get('in_flight')
            settlement = ('launch_uncertain' if step == 'launch' else 'admission_uncertain' if self.state['admission_sent']
                          else 'delivery_uncertain_before_admission' if step else self.unsent_settlement())
            return self.finish(Stop('driver_error', settlement, '%s: %s' % (type(e).__name__, e)))
        return self.finish(None)

    def finish(self, stop):
        now = self.now()
        if stop is None:
            self.state.update(phase='completed', settlement=None, exit=0, finished_at=iso(now))
        else:
            self.state.update(phase='stopped', stopped_during=self.state['in_flight'], in_flight=None, stop=stop.code, stop_reason=stop.reason, settlement=stop.settlement,
                              exit=SETTLEMENT[stop.settlement][0], finished_at=iso(now))
        self.save()
        ids = self.state['ids']
        summary = dict(ids, run=self.name, dry_run=self.dry, phase=self.state['phase'], stop=self.state.get('stop'),
                       settlement=self.state.get('settlement'), exit=self.state['exit'],
                       delivery_cost_s=round(self.delivery_cost(), 3) if hasattr(self, 'rec') else None,
                       observe_wall_s=round(self.observe_wall, 3), delivery_walls_s=[round(w, 3) for w in self.delivery_walls])
        write_new(self.dir / 'summary.json', dumps(summary))
        index = {}
        for p in sorted(self.dir.rglob('*')):
            if p.is_file() and p.name not in ('evidence-index.json', 'state.json'):
                index[str(p.relative_to(self.dir))] = sha256_file(p)
        write_new(self.dir / 'evidence-index.json', dumps(index))
        print('run=%s dir=%s' % (self.name, self.dir))
        for k in sorted(ids):
            print('%s=%s' % (k, ids[k]))
        print('phase=%s' % self.state['phase'])
        if stop is not None:
            print('stop=%s' % stop.code)
            print('stop_reason=%s' % stop.reason)
            print('settlement=%s' % stop.settlement)
            print('settlement_row=%s' % SETTLEMENT[stop.settlement][1])
        print('chain_exit=%d' % self.state['exit'])
        return self.state['exit']


def status(args):
    root = Path(os.path.realpath(args.work_root))
    runs = Driver.runs(root)
    if not runs:
        print('runs=none')
        return 0
    for d, s in runs:
        print('run=%s phase=%s admission_sent=%s in_flight=%s stop=%s settlement=%s exit=%s'
              % (d.name, s.get('phase'), str(bool(s.get('admission_sent'))).lower(), s.get('in_flight'),
                 s.get('stop'), s.get('settlement'), s.get('exit')))
        for k in sorted(s.get('ids') or {}):
            print('  %s=%s' % (k, s['ids'][k]))
        st = s.get('settlement')
        if st in SETTLEMENT:
            print('  settlement_row=%s' % SETTLEMENT[st][1])
            print('  next_run=%s' % ('allowed' if st in RERUN_FREE else 'after review (--after-review)'
                                     if st in RERUN_AFTER_REVIEW else 'never; typed settlement only'))
        elif s.get('phase') != 'completed':
            print('  settlement_row=unknown: the run did not finish (in_flight=%s); inspect before anything else' % s.get('in_flight'))
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(prog='m5_transition_chain.py', description='M5 transition chain driver (G14), runbook I.2-I.5')
    sub = p.add_subparsers(dest='cmd')
    for name in ('check', 'run'):
        s = sub.add_parser(name)
        s.add_argument('--config', required=True)
        s.add_argument('--dry-run', action='store_true')
        s.add_argument('--clock-file')
        s.add_argument('--dry-run-timeout', type=float)
        if name == 'run':
            s.add_argument('--work-root', required=True)
            s.add_argument('--gate', required=True, help='the M5-H6(e) go-ahead token, h6e')
            s.add_argument('--after-review', help='the review decision that allows a new run after a stopped one')
    s = sub.add_parser('status')
    s.add_argument('--work-root', required=True)
    args = p.parse_args(argv)
    if args.cmd == 'status':
        return status(args)
    if args.cmd not in ('check', 'run'):
        p.print_usage()
        return 2
    try:
        if args.cmd == 'run' and args.gate != GATE:
            raise Refused('--gate must be the M5-H6(e) go-ahead token %s, given before I.2' % GATE)
        d = Driver(args)
        if args.cmd == 'check':
            d.preflight()
            for k, v in sorted(d.go.items()):
                print('%s=%s' % (k, v))
            print('node_unit_b=%s' % d.rec['node_unit_b'])
            print('source_challenge_id=%s' % d.rec['source_challenge_id'])
            print('policy_id=%s policy_sha256=%s' % (d.rec['policy_id'], d.rec['policy_sha256']))
            print('check_exit=0')
            return 0
        return d.run()
    except Refused as e:
        print('refused: %s' % e)
        return 2


if __name__ == '__main__':
    sys.exit(main())
