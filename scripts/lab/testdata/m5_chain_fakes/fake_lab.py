"""Fakes for the M5 transition chain driver's dry run and tests (G14).

Loaded with runpy by fake_vmctl, fake_qga.py and fake_upload.py from the same
directory (they run under `python3 -I`, so no sibling import). They read
`scenario.json` next to them, append every call to `calls.jsonl`, and, when the
scenario names a `clock_file`, advance that shared fake clock by the step's
`durations` entry. Nothing here touches a network, lab02 or a real CP.

The QGA fake runs every composed payload under /bin/bash first: the real
deliver.sh and observe-qualification.sh validate every prepended value and then
refuse on the root/host check. Any other refusal is passed back exactly as the
real payload would print it, so a value the driver composes wrongly fails the
dry run. Behaviours per step (`behave`): pass (default), refused, exit4
(wrapper finished, CLI failed, daemon restored), exit3 (uncertain), transport
(runner exit 1, no output), hang (sleep `hang_s` real seconds), mismatch (typed
receipt with a wrong field), truncated (output.json differs from its hash), trailing
(a line after the verdict);
`jumps` moves the wall clock by that step's seconds without the monotonic one;
for vmctl steps: pass, exit1, hang, replayed, garbage, kill_driver (SIGKILL the driver).
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

HERE = Path(sys.argv[0]).resolve().parent
SC = json.loads((HERE / 'scenario.json').read_text())
IDS = SC['ids']
STAGE = '/opt/agents-cloud-lab/m5-delivery-%s-%s' % (SC['delivery_tool_sha256'][:8], SC['delivery_day'])


def now():
    c = SC.get('clock_file')
    return float(Path(c).read_text().strip()) if c else time.time()


def advance(step):
    c = SC.get('clock_file')
    d = SC.get('durations', {}).get(step, 0)
    if c and d:
        Path(c).write_text(repr(now() + d))
    # A Mac sleep (positive) or wall-clock step (either sign) during the step: the wall clock
    # moves, the driver's monotonic clock does not (<clock_file>.jump holds the running total).
    j = SC.get('jumps', {}).get(step, 0)
    if c and j:
        jf = Path(c + '.jump')
        Path(c).write_text(repr(now() + j))
        jf.write_text(repr((float(jf.read_text()) if jf.exists() else 0.0) + j))


def iso(t, ms=True):
    whole = time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(int(t)))
    return whole + ('.%03dZ' % int(round((t - int(t)) * 1000) % 1000) if ms else 'Z')


def log(entry):
    with open(str(HERE / 'calls.jsonl'), 'a') as f:
        f.write(json.dumps(dict(entry, at=now())) + '\n')


def behave(step):
    return SC.get('behave', {}).get(step, 'pass')


def hang():
    time.sleep(SC.get('hang_s', 30))


# ---- vmctl -----------------------------------------------------------------
def flags(argv):
    out, i = {}, 0
    while i < len(argv):
        if not argv[i].startswith('--') or i + 1 >= len(argv):
            raise SystemExit('fake vmctl: bad flags %r' % argv)
        out[argv[i][2:]] = argv[i + 1]
        i += 2
    return out


def owned_input(path):
    st = os.lstat(path)
    if not os.path.isabs(path) or st.st_uid != os.getuid() or st.st_nlink != 1 or st.st_mode & 0o022 or not os.path.isfile(path):
        raise SystemExit('fake vmctl: input must be an owned protected regular single-link absolute file')
    return json.loads(Path(path).read_text())


def vmctl(argv):
    if argv[:2] == ['checkpoint', 'command-hash']:
        f = flags(argv[2:])
        log({'tool': 'vmctl', 'op': 'command-hash', 'kind': f.get('kind')})
        mode = behave('hash')
        advance('hash')
        o = owned_input(f['input-file'])
        if mode == 'exit1':
            sys.stderr.write('admission response does not match the requested kind\n')
            return 1
        cp = o['checkpoint']
        print(json.dumps({'version': 1, 'kind': f['kind'], 'node_command': 'checkpoint-transition-resume',
                          'operation_id': IDS['operation'], 'checkpoint_id': cp['checkpoint_id'], 'node_id': IDS['node'],
                          'command_sha256': IDS['command_sha'] if mode != 'mismatch' else 'e' * 64}))
        return 0
    if argv[0] != 'user':
        raise SystemExit('fake vmctl: unknown command')
    action, f = argv[1], flags(argv[2:])
    for k in ('origin', 'ca-file', 'state-dir'):
        if k not in f:
            raise SystemExit('fake vmctl: missing --%s' % k)
    if not f['origin'].startswith('https://') or '.invalid' not in f['origin']:
        raise SystemExit('fake vmctl: refuses a real origin')
    step = {'checkpoint': 'checkpoint', 'checkpoint-transition-prepare': 'prepare', 'checkpoint-transition-resume': 'admit'}[action]
    log({'tool': 'vmctl', 'op': step, 'request': f.get('request'), 'project': f.get('project'), 'machine': f.get('machine')})
    mode = behave(step)
    start = now()
    if mode == 'hang':
        hang()
    if mode == 'kill_driver':     # the Mac side dies while the request is in flight
        os.kill(os.getppid(), 9)
    advance(step)
    if mode == 'exit1':
        sys.stderr.write('conflict\n')
        return 1
    if mode == 'garbage':
        print('not json')
        return 0
    if step == 'checkpoint':
        m = {'checkpoint_id': IDS['checkpoint'], 'created_at': iso(start - 3600),
             'source': {'node_id': IDS['node'], 'node_generation_sha256': IDS['source_generation'], 'suspend_operation_id': 'a' * 32},
             'resources': {'vcpu': 2, 'memory_mib': 2048, 'snapshot_mib': 6144, 'disk_mib': 6144}}
        own = {'version': 2, 'checkpoint_id': IDS['checkpoint'], 'revision': 3, 'phase': 'resume_retryable',
               'retired_attempts': [{'operation_id': 'c' * 32}]}
        if mode == 'wrong_phase':
            own['phase'] = 'resume_claimed'
        print(json.dumps({'id': IDS['checkpoint'], 'project_id': SC['project'], 'machine_id': SC['machine'], 'node_id': IDS['node'],
                          'state': 'suspended', 'suspend_receipt': {'version': 1, 'manifest': m}, 'retry_ownership': own}, indent=2))
        return 0
    inp = owned_input(f['input-file'])
    seen = HERE / 'requests.json'
    names = json.loads(seen.read_text()) if seen.exists() else []
    replayed = f['request'] in names or mode == 'replayed'
    seen.write_text(json.dumps(names + [f['request']]))
    if step == 'prepare':
        if set(inp) != {'policy_id', 'artifact_policy_id', 'evidence'}:
            raise SystemExit('fake vmctl: bad preparation input')
        cp_now = start + SC.get('cp_offset_s', 0)
        print(json.dumps({'preparation': {'id': IDS['preparation'], 'project_id': f['project'], 'machine_id': f['machine'],
                                          'policy_id': inp['policy_id'], 'artifact_policy_id': inp['artifact_policy_id'],
                                          'evidence': inp['evidence'], 'expires_at': iso(cp_now + 540)},
                          'replayed': replayed, 'execution_authorized': False}))
        return 0
    if set(inp) != {'preparation_id'} or inp['preparation_id'] != IDS['preparation']:
        sys.stderr.write('not_found\n')
        return 1
    print(json.dumps({'checkpoint': {'checkpoint_id': IDS['checkpoint'], 'command': {'version': 7, 'operation_id': IDS['operation']}},
                      'replayed': replayed}))
    return 0


# ---- upload ----------------------------------------------------------------
def upload(argv):
    source, target = argv
    log({'tool': 'upload', 'op': 'upload', 'target': target})
    advance('upload')
    if behave('upload') == 'exit1' or not target.startswith('/opt/agents-cloud-lab/'):
        sys.stderr.write('ssh: connect to host: No route to host\n')
        return 1
    dest = HERE / 'lab' / target.lstrip('/')
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, str(dest))
    print('uploaded', dest.stat().st_size)
    return 0


# ---- QGA runner --------------------------------------------------------------
def header(payload):
    values = {}
    for line in payload.splitlines():
        if '=' not in line or not line.split('=', 1)[0].isupper():
            break
        k, v = line.split('=', 1)
        values[k] = v
    return values


def real_validation(payload):
    """The real payload's own value checks: it must get as far as its root/host check."""
    env = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': str(HERE), 'LC_ALL': 'C'}
    p = subprocess.run(['/bin/bash', '-c', payload], capture_output=True, text=True, timeout=30, env=env, cwd=str(HERE))
    if p.stdout.startswith('refused: run as root') or p.stdout.startswith('refused: not lab02 (hostname)'):
        return None
    return p.stdout or 'refused: payload validation failed\n'


def observe(h, t0):
    o = SC.get('observe', {})
    target, older = IDS['target_challenge'], IDS['older_challenge']
    acc = t0 - o.get('age_s', 30)
    valid = acc + o.get('validity_s', 900)
    older_acc = acc - 840
    helper = o.get('lane_helper') or SC['helper_b']
    exe = o.get('node_exe') or SC['helper_b']
    g0 = t0 + o.get('guest_offset_s', 0)
    lines = [iso(g0, False), 'boot_id=%s' % (o.get('boot_id') or SC['boot_id']), 'database=ac_m5_0123456789ab',
             'state=%s' % h.get('STATE'), '===FILES',
             'helper_main_pid=2101 exe=/opt/agents-cloud-services/releases/%s/node-agent exe_sha256=%s' % (SC['helper_b'], SC['helper_b']),
             'node_main_pid=2102 exe=/opt/agents-cloud-services/releases/%s/node-agent exe_sha256=%s' % (SC['helper_b'], exe),
             'node_id=%s' % IDS['node'],
             'node_challenge id=%s epoch=8 generation=%s issued_at=%s expires_at=%s' % (target, IDS['target_generation'], iso(acc - 20), iso(acc + 280)),
             # The CP writes ready=false into every acceptance (internal/enrollment/qualification.go).
             'node_accepted challenge=%s epoch=8 scope=linux_smoke_only ready=%s accepted_at=%s valid_until=%s'
             % (o.get('node_accepted') or target, o.get('ready', 'false'), iso(acc), iso(valid)),
             'pending_at_node=%s' % ('d' * 32 if o.get('pending_node') else 'none'),
             # REV_S3 G5 change: the retention line and (below) the preflight digest summary; the driver checks neither.
             'retention_incomplete lines=0 shown=0 last_at=none last_prune=none last_outcome=none last_class=none last_consecutive_incomplete=none last_non_deferred=none',
             'accepted challenge=%s uid=0 mode=600 nlink=1 size=900 version=1 challenge_matches=yes epoch=7 accepted_at=%s valid_until=%s age_s=%d remaining_s=%d grant=present'
             % (older, iso(older_acc), iso(older_acc + 900), t0 - older_acc, older_acc + 900 - t0),
             'accepted challenge=%s uid=0 mode=600 nlink=1 size=900 version=1 challenge_matches=yes epoch=8 accepted_at=%s valid_until=%s age_s=%d remaining_s=%d grant=present'
             % (target, iso(acc), iso(valid), t0 - acc, valid - t0)]
    if not o.get('no_newest'):
        lines.append('newest_acceptance challenge=%s epoch=8 accepted_at=%s valid_until=%s age_s=%d remaining_s=%d provenance_sha256=%s lane_helper=%s'
                     % (o.get('newest') or target, iso(acc), iso(valid), t0 - acc, valid - t0,
                        SC['provenance'][o.get('newest') or target], helper))
        lines.append('preflight_digests distinct=1 newest_accepted_lane=%s' % ('5a' * 32))
    # The real ===NODE section: psql unaligned, ' ' between fields, timestamps with one space, an
    # unrevoked node's revoked_at empty (W3c qual-g/output.txt).
    pg = lambda t: time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(int(t))) + '.000000+00'
    node_row = '%s %s Validating %s t t 8 %s %s %s %s %s' % (
        o.get('cp_node') or IDS['node'], o.get('inventory_state', 'Ready'), o.get('readiness_scope', 'linux_microvm'),
        o.get('cp_qualification') or o.get('newest') or target, pg(valid), IDS['target_generation'], pg(t0 - 5),
        pg(t0 - 60) if o.get('revoked') else '')
    lines += ['===CP', '===NODE',
              'node inventory_state stored_state readiness_scope linux_smoke_current artifact_policy_approved qualification_epoch '
              'qualification_id qualification_valid_until reported_generation last_heartbeat_at revoked_at',
              node_row, '===QUALIFICATIONS',
              'challenge epoch generation_sha256', '===PENDING', 'challenge epoch issued_at expires_at observed_at']
    lines += ['%s 9 2026-11-20 10:00:00+00 2026-11-20 10:05:00+00 2026-11-20 10:00:01+00' % ('9' * 32)] * o.get('pending_cp', 0)
    lines += ['rows_rc=0']
    advance('observe')
    lines.append(iso(now() + o.get('guest_offset_s', 0), False))
    return 0, '\n'.join(lines) + '\n'


def delivery_output(h, step, mode, t0):
    work = h['WORK']
    out, rc = [], 0
    receipt_ok = mode in ('pass', 'mismatch', 'truncated', 'trailing')
    body = None
    if step == 'evidence':
        sel_path = HERE / 'lab' / STAGE.lstrip('/') / 'inputs' / h['INPUT']
        raw = sel_path.read_bytes()
        out.append('input_sha256=%s' % hashlib.sha256(raw).hexdigest())
        sel = json.loads(raw.decode())
        ev = {'version': 1, 'node_id': sel['node_id'], 'checkpoint_id': sel['manifest']['checkpoint_id'],
              'manifest_sha256': 'f' * 64, 'expected_ownership_sha256': '1' * 64, 'policy_sha256': IDS['policy_sha'],
              'source_node_generation_sha256': IDS['source_generation'], 'target_node_generation_sha256': IDS['target_generation'],
              'source': {'provenance_sha256': SC['provenance'].get(sel['source_challenge_id'], '0' * 64)},
              'target': {'provenance_sha256': SC.get('evidence_target_provenance') or SC['provenance'].get(sel['target_challenge_id'], '0' * 64)}}
        body = {'version': 1, 'evidence': ev, 'evidence_sha256': IDS['evidence_sha'], 'policy_sha256': IDS['policy_sha'],
                'execution_authorized': False}
        if mode == 'mismatch':
            body['policy_sha256'] = '2' * 64
    elif step == 'accept':
        if h.get('PREPARATION') != IDS['preparation'] or h.get('EVIDENCE_SHA') != IDS['evidence_sha']:
            receipt_ok, mode = False, 'exit4'
        body = {'version': 1, 'preparation': {'id': h.get('PREPARATION') if mode != 'mismatch' else '3' * 32,
                                              'accepted_at': iso(now())}, 'execution_authorized': False}
    elif step == 'launch':
        if h.get('COMMAND_SHA') != IDS['command_sha'] or h.get('CHECKPOINT') != IDS['checkpoint']:
            receipt_ok, mode = False, 'exit4'
        body = {'version': 1, 'checkpoint_id': h.get('CHECKPOINT'), 'command_sha256': h.get('COMMAND_SHA'),
                'delivery_completed': mode != 'mismatch'}
    advance(step)
    t1 = now()
    g = SC.get('observe', {}).get('guest_offset_s', 0)
    out += ['delivery_config_sha256=%s' % ('4' * 64), 'delivery_started_at=%s' % iso(t0 + g), 'delivery_finished_at=%s' % iso(t1 + g),
            'delivery_wall_ms=%d' % int((t1 - t0) * 1000), '== wrapper stderr (last 4 KiB)', '== receipt.json',
            json.dumps({'stage': 'restored', 'daemon_restored': True}), 'receipt_stage=restored',
            'command_exit=%s' % ('0' if receipt_ok else '1'), 'command_result=%s' % ('success' if receipt_ok else 'exit-code'),
            'daemon_restored=true']
    if receipt_ok:
        data = (json.dumps(body) + '\n').encode()
        digest = hashlib.sha256(data if mode != 'truncated' else data + b'x').hexdigest()
        out += ['== output.json (sha256 %s, first 64 KiB)' % digest, data.decode()]   # deliver.sh: head, then echo
    else:
        out += ['== error.txt (sha256 %s, first 64 KiB)' % ('5' * 64), 'helper refused', '']
    typed = mode in ('pass', 'truncated', 'trailing')
    out += ['node_receipt=%s' % ('typed' if typed else 'mismatch: fields differ from the request' if receipt_ok else 'absent'),
            'delivery_pass=%s' % ('true' if typed else 'false'),
            'ActiveState=active', 'SubState=running', 'MainPID=2102', 'NRestarts=0', '']
    if mode == 'exit3':
        rc = 3
    elif not typed:
        rc = 4
    out.append('tool_exit=%d' % rc)
    if mode == 'trailing':           # the verdict is not the last line: output garbled or cut
        out.append('garbled')
    return rc, '\n'.join(out) + '\n'


def qga(argv):
    ev = Path(argv[0])
    payload = sys.stdin.read()
    h = header(payload)
    kind = 'deliver' if 'MODE' in h else 'observe'
    step = h['WORK'].split('-')[0] if kind == 'deliver' else 'observe'
    log({'tool': 'qga', 'op': step, 'header': h})
    mode = behave(step)
    t0 = now()
    refused = real_validation(payload)
    if refused is None and kind == 'deliver':
        for k, want in (('NODE_SHA', SC['helper_b']), ('NODE_UNIT_SHA', SC['node_unit_b'])):
            if h.get(k) != want:
                refused = 'refused: %s differs from the installed node (fake)\n' % k
    if mode == 'refused':
        refused = 'refused: run %s already exists; never deliver twice\n' % h.get('WORK')
    if mode == 'transport':
        sys.stderr.write('ssh: connect to host 192.0.2.1 port 22: Operation timed out\n')
        return 1
    if mode == 'hang':
        hang()
    ev.mkdir(mode=0o700)
    (ev / 'payload.sh').write_text(payload)
    if refused is not None:
        rc, text = 2, refused
    elif kind == 'observe':
        rc, text = observe(h, t0)
    else:
        rc, text = delivery_output(h, step, mode, t0)
    (ev / 'qga.json').write_text(json.dumps({'pid': 4242, 'exited': True, 'exitcode': rc}))
    (ev / 'output.txt').write_text(text)
    (ev / 'stderr.txt').write_text('')
    print('guest_pid=4242')
    print(text)
    return rc


def main(tool):
    return {'vmctl': vmctl, 'qga': qga, 'upload': upload}[tool](sys.argv[1:])
