# lab02 QGA payload (route 2 of the M-B attempt-2 route, runbook
# docs/runbooks/m5-lab02-installed-transition.md, "Node unit reset-failed and
# start (M-B attempt-2 route 2)"; note docs/m5-node-renewal-crash.md): bring the
# node agent back once after its crash loop of 23 November, so that M-B.2 can
# revoke a running node.
# Required prepended value:
#   BOOT_ID=<lowercase boot UUID>   the boot the window runs in; refused otherwise
#
# It does only this, as root, in this order:
# 1. `systemctl show` of agents-cloud-node.service; unless it is exactly
#    ActiveState=failed SubState=failed it refuses and changes nothing; then
#    `systemctl show` of agents-cloud-helper.service (read only): the node unit
#    has Requires= on it, so a start would also start a stopped helper; unless
#    the helper is active/running it refuses and changes nothing;
# 2. `systemctl reset-failed agents-cloud-node.service`, once; unless that
#    returns 0 and leaves the unit inactive/dead with NRestarts=0 it stops and
#    does not start;
# 3. `systemctl start agents-cloud-node.service`, once;
# 4. observes for at most 120 s (every 3 s): the unit's state on each change,
#    and its journal since just before step 2, until the runbook's R3 gate is
#    met (active/running, NRestarts=0, Result=success, one main PID, two
#    deferred heartbeat lines of that PID at least 20 s apart, no exit), the
#    gate can no longer be met (a
#    `node agent failed` line, an exit, a revocation, NRestarts>0, or the unit
#    not active), or the 120 s pass;
# 5. prints the final `systemctl show` (node, then helper), the node journal lines since step 2
#    through node-journal.sh's redaction (the block between its "redaction" and
#    "units" markers, byte for byte), the heartbeat-accepted, deferred and exit
#    counts, an `r3` line with the gate's values, whether the helper kept its
#    main PID and invocation, and the verdict, `ended=`,
#    `actions=` and `complete=yes|no` last.
# It never acts on another unit (the helper is only read), never revokes, never runs the node agent or
# qualification-recover, and never repeats the reset or the start: a second
# send finds the unit not failed/failed and refuses. If the agent fails again,
# systemd's own Restart=on-failure acts, not this payload.
# Output is bounded.
set -u
set -o pipefail
refuse() { echo "refused: $*"; exit 2; }
if [ -n "${BOOT_ID+set}" ] && [[ $BOOT_ID =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]]; then
  :
else
  refuse 'BOOT_ID must be prepended as the lowercase boot UUID'
fi
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
[ "$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)" = "$BOOT_ID" ] || refuse 'not the boot BOOT_ID names (lab02 rebooted?)'
date -u +%FT%TZ
echo "boot_id=$BOOT_ID"
python3 -I - <<'PY' 2>&1 | cut -c1-600 | awk 'NR<=1500{print} END{if(NR>1500)print "output_truncated="NR-1500}'
import datetime, re, subprocess, sys, time

NODE = 'agents-cloud-node.service'
HELPER = 'agents-cloud-helper.service'
PROPS = ('Id', 'LoadState', 'ActiveState', 'SubState', 'Result', 'ExecMainCode', 'ExecMainStatus', 'ExecMainPID', 'MainPID',
         'NRestarts', 'ExecMainStartTimestamp', 'ExecMainExitTimestamp', 'ActiveEnterTimestamp', 'ActiveExitTimestamp',
         'InactiveEnterTimestamp', 'StateChangeTimestamp', 'InvocationID', 'NeedDaemonReload')
HELPER_PROPS = ('Id', 'LoadState', 'ActiveState', 'SubState', 'Result', 'MainPID', 'NRestarts', 'InvocationID')
VALUE = re.compile(r'[A-Za-z0-9 :._+/@=-]{0,120}')
LINE_MAX = 400
OBSERVE_S = 120
POLL_S = 3
SAMPLES_MAX = 60
HEAD, TAIL = 150, 50
GATE_SPAN_S = 20
incomplete = []
actions = []

# ---------- redaction ----------
WITHHOLD = re.compile(r'-----BEGIN|-----END|PRIVATE KEY|\beyJ[A-Za-z0-9_-]{2,}\.|(?i:authorization\s*[:=]|\bbearer\s+[A-Za-z0-9._~+/=-]|\bcookie\s*:|set-cookie)')
# Userinfo up to the token's last @ (a password may hold @ or /), with or without a scheme.
USERINFO = re.compile(r'((?:[A-Za-z][A-Za-z0-9+.-]{0,20}:)?//)[^\s"\'<>]*@')
USERPASS = re.compile(r'(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}:[^\s"\'<>]*@(?=[A-Za-z0-9\[(])')
QUERY = re.compile(r'(://[^\s?#"\']*)\?[^\s"\'<>]*')
SENSITIVE = r'(?:token|secret|pass(?:w(?:or)?d|phrase)?|pwd|credential|api[_-]?key|private[_-]?key|key|auth|cookie|session|signature|ticket|dsn)'
# The separator may be a non-printable byte (printed as ?); a quoted value is
# replaced through its closing quote (escapes included), an unquoted one up to
# the next blank or quote.
SEP = r'["\']?[\s?]*[=:][\s?]*'
KEYVALUE = re.compile(r'(?i)(\b[A-Za-z0-9_.-]*' + SENSITIVE + r'[A-Za-z0-9_.-]*' + SEP + r')("(?:[^"\\]|\\.)*"?|\'[^\']*\'?|[^\s"\']+)')
MIXED = re.compile(r'[A-Za-z0-9+/_-]{24,}={0,2}')
LONGRUN = re.compile(r'[A-Za-z0-9+_-]{33,}')
DIGEST = re.compile(r'[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}')
IDENT = re.compile(r'[a-z][a-z0-9]*(?:[_.-][a-z0-9]+)*')
AFTER = re.compile(r'(?i)' + SENSITIVE + SEP + r'["\']?(?!<redacted>)[^\s"\']')
# A credential word followed by a blank and a value-like word (6+ characters
# with a digit or a capital) is withheld: `token X`, `--password X`.
SPACED = re.compile(r'(?i:\b(?:passw(?:or)?d|passwd|pwd|secrets?|tokens?|credentials?|private[ _-]?key|api[ _-]?key)["\']?[\s?]+["\']?)'
                    r'(?!<redacted>|<opaque>|<userinfo>)(?=[^\s"\']{6,})(?=[^\s"\']*[0-9A-Z])')


def opaque(m):
    t = m.group(0)
    if re.search(r'[A-Z]', t) and re.search(r'[a-z]', t) and re.search(r'[0-9]', t):
        return '<opaque>'
    return t


def longrun(m):
    t = m.group(0)
    if DIGEST.fullmatch(t) or (IDENT.fullmatch(t) and re.search(r'[_.-]', t)):
        return t
    return '<opaque>'


def redact(text):
    """(redacted line, None) or (None, reason) when the line is withheld."""
    text = ''.join(c if ' ' <= c <= '~' else ('    ' if c == '\t' else '?') for c in text)
    if WITHHOLD.search(text):
        return None, 'withheld'
    text = USERINFO.sub(r'\1<userinfo>@', text)
    text = USERPASS.sub('<userinfo>@', text)
    text = QUERY.sub(r'\1?<query>', text)
    text = KEYVALUE.sub(lambda m: m.group(1) + '<redacted>', text)
    text = MIXED.sub(opaque, text)
    text = LONGRUN.sub(longrun, text)
    if AFTER.search(text) or SPACED.search(text):
        return None, 'withheld'
    if len(text) > LINE_MAX:
        text = text[:LINE_MAX] + '...(+%d)' % (len(text) - LINE_MAX)
    return text, None


# ---------- unit ----------
def show(unit=NODE, props=PROPS):
    """(rc, {property: printable value}) of a unit (read only)."""
    try:
        r = subprocess.run(['systemctl', 'show', '-p', ','.join(props), unit], capture_output=True, timeout=30)
    except Exception as e:
        return 'error_' + type(e).__name__, {}
    got = {}
    for line in r.stdout.decode('utf-8', 'replace').splitlines()[:64]:
        k, sep, v = line.partition('=')
        if sep and k in props and k not in got:
            got[k] = v if VALUE.fullmatch(v) else '<unprintable>'
    return r.returncode, got


def unit_line(label, rc, got, unit=NODE, props=PROPS):
    return '%s unit=%s rc=%s %s' % (label, unit, rc, ' '.join('%s=%s' % (k, got.get(k, '<absent>').replace(' ', '_')) for k in props))


def helper_running(rc, got):
    return rc == 0 and got.get('ActiveState') == 'active' and got.get('SubState') == 'running' and got.get('MainPID', '0') not in ('0', '<unprintable>')


def act(verb, timeout):
    """One systemctl action on the node unit; its exit status, or None if it did not return."""
    actions.append(verb)
    try:
        r = subprocess.run(['systemctl', verb, NODE], capture_output=True, timeout=timeout)
    except Exception as e:
        print('%s error %s' % (verb, type(e).__name__))
        incomplete.append(verb)
        return None
    print('%s rc=%d' % (verb, r.returncode))
    return r.returncode


def finish(code, ended):
    print('ended=%s' % ended)
    print('actions=%s' % (','.join(actions) or 'none'))
    print('complete=%s%s' % ('no' if incomplete else 'yes', (' incomplete=' + ','.join(incomplete)) if incomplete else ''))
    sys.exit(code)


# ---------- journal ----------
JTIME = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}(?:Z|\+00:00)')
JIDENT = re.compile(r'[A-Za-z0-9_.@-]{1,40}(?:\[[0-9]{1,10}\])?')
CLASSES = (('heartbeat_deferred', re.compile(r'^Heartbeat accepted; qualification unavailable')),
           ('heartbeat_accepted', re.compile(r'^Heartbeat accepted$')),
           ('agent_failed', re.compile(r'^node agent failed: ')),
           ('revoked', re.compile(r'^node revoked by control plane')),
           ('control_plane_unavailable', re.compile(r'^Control plane unavailable; retrying')),
           ('reconciliation_incomplete', re.compile(r'^Runtime reconciliation incomplete')),
           ('exit', re.compile(r'Main process exited, code=')),
           ('result', re.compile(r"Failed with result '")),
           ('restart_counter', re.compile(r'Scheduled restart job, restart counter is at ')),
           ('start_limit', re.compile(r'Start request repeated too quickly')),
           ('started', re.compile(r'^Started ')),
           ('qualification_line', re.compile(r'(?i)qualif')))


def journal(since):
    """[(timestamp or None, ident or None, raw message)] since the epoch second, or None."""
    args = ['journalctl', '-u', NODE, '-b', '--utc', '--since', '@%d' % since, '-o', 'short-iso-precise', '--no-pager', '-q']
    try:
        r = subprocess.run(args, capture_output=True, timeout=60)
    except Exception as e:
        return None, 'error_' + type(e).__name__
    if r.returncode != 0:
        return None, 'rc_%d' % r.returncode
    out = []
    for line in r.stdout.decode('utf-8', 'replace').splitlines():
        at, _, rest = line.partition(' ')
        _, _, rest = rest.partition(' ')  # the host name
        ident, sep, message = rest.partition(': ')
        if JTIME.fullmatch(at) and sep and JIDENT.fullmatch(ident):
            out.append((at, ident, message))
        else:
            out.append((None, None, line))
    return out, None


def seconds(at):
    return datetime.datetime.strptime(at[:26], '%Y-%m-%dT%H:%M:%S.%f').replace(tzinfo=datetime.timezone.utc).timestamp()


def classify(lines):
    counts = {}
    for at, ident, message in lines:
        if at is None:
            continue
        for name, pattern in CLASSES:
            if pattern.search(message):
                c = counts.setdefault(name, [0, at, at, message])
                c[0] += 1
                c[2] = at
    deferred = [(seconds(at), ident) for at, ident, message in lines if at and CLASSES[0][1].search(message)]
    span = int(deferred[-1][0] - deferred[0][0]) if len(deferred) >= 2 else 0
    idents = sorted(set(ident for _, ident in deferred))
    return counts, span, idents


def n(counts, name):
    return counts.get(name, [0])[0]


def gate(st, counts, span, idents, pids):
    """R3: one running main process, and the deferred heartbeat lines are that process's."""
    return (idents == ['node-agent[%s]' % st.get('ExecMainPID')] and st.get('ActiveState') == 'active' and st.get('SubState') == 'running' and st.get('NRestarts') == '0'
            and st.get('Result') == 'success' and n(counts, 'heartbeat_deferred') >= 2 and span >= GATE_SPAN_S
            and n(counts, 'agent_failed') == 0 and n(counts, 'exit') == 0 and n(counts, 'revoked') == 0 and len(pids) == 1)


def lost(st, counts):
    """The gate can no longer be met in this observation."""
    return (n(counts, 'agent_failed') > 0 or n(counts, 'exit') > 0 or n(counts, 'revoked') > 0
            or st.get('NRestarts', '0') != '0' or st.get('ActiveState') not in ('active', 'activating'))


# ---------- the one reset and start ----------
def main():
    rc, before = show()
    print(unit_line('before', rc, before))
    if rc != 0 or before.get('ActiveState') != 'failed' or before.get('SubState') != 'failed':
        print('refused: the node unit is not exactly failed/failed (ActiveState=%s SubState=%s rc=%s); nothing changed'
              % (before.get('ActiveState', '<absent>'), before.get('SubState', '<absent>'), rc))
        finish(2, 'refused')
    hrc, helper = show(HELPER, HELPER_PROPS)
    print(unit_line('helper_before', hrc, helper, HELPER, HELPER_PROPS))
    if not helper_running(hrc, helper):
        print('refused: the helper unit is not active/running (ActiveState=%s SubState=%s rc=%s); the node unit requires it, so a start '
              'would start it; nothing changed' % (helper.get('ActiveState', '<absent>'), helper.get('SubState', '<absent>'), hrc))
        finish(2, 'refused')
    since = int(time.time()) - 1
    print('journal_since=@%d' % since)
    if act('reset-failed', 30) != 0:
        print('stopped: reset-failed did not succeed; not started')
        finish(3, 'reset-failed')
    rc, reset = show()
    print(unit_line('after_reset', rc, reset))
    if rc != 0 or reset.get('ActiveState') != 'inactive' or reset.get('SubState') != 'dead' or reset.get('NRestarts') != '0':
        print('stopped: the unit is not inactive/dead with NRestarts=0 after reset-failed; not started')
        finish(3, 'reset-failed')
    started = time.monotonic()  # the deadline and the sample times; the wall clock gives only --since
    act('start', 60)
    print('===OBSERVE max_s=%d poll_s=%d' % (OBSERVE_S, POLL_S))
    last, samples, pids, ended = None, 0, [], 'deadline'
    counts, span, idents, st, lines = {}, 0, [], {}, []
    while True:
        rc, st = show()
        pid = st.get('ExecMainPID', '<absent>')
        if pid not in ('0', '<absent>') and pid not in pids:
            pids.append(pid)
        key = tuple(st.get(k, '<absent>') for k in ('ActiveState', 'SubState', 'NRestarts', 'ExecMainPID', 'Result'))
        if key != last:
            samples += 1
            if samples <= SAMPLES_MAX:
                print('sample t=+%ds rc=%s ActiveState=%s SubState=%s NRestarts=%s ExecMainPID=%s Result=%s'
                      % ((int(time.monotonic() - started), rc) + key))
            last = key
        got, err = journal(since)
        if got is not None:
            lines = got
            counts, span, idents = classify(lines)
        if gate(st, counts, span, idents, pids):
            ended = 'gate-met'
            break
        if lost(st, counts):
            ended = 'gate-lost'
            break
        if time.monotonic() - started >= OBSERVE_S:
            break
        time.sleep(POLL_S)
    print('samples=%d printed=%d' % (samples, min(samples, SAMPLES_MAX)))
    rc, st = show()
    print(unit_line('final', rc, st))
    if rc != 0:
        incomplete.append('final_show')
    pid = st.get('ExecMainPID', '<absent>')
    if pid not in ('0', '<absent>') and pid not in pids:
        pids.append(pid)
    hrc, helper_final = show(HELPER, HELPER_PROPS)
    print(unit_line('helper_final', hrc, helper_final, HELPER, HELPER_PROPS))
    helper_kept = helper_running(hrc, helper_final) and all(helper_final.get(k) == helper.get(k) for k in ('MainPID', 'InvocationID'))
    print('===JOURNAL unit=%s since=@%d' % (NODE, since))
    got, err = journal(since)
    if got is None:
        print('journal unreadable %s' % err)
        incomplete.append('journal')
    else:
        lines = got
        counts, span, idents = classify(lines)
        print('journal lines=%d unparsed=%d' % (len(lines), sum(1 for x in lines if x[0] is None)))
        withheld = 0
        shown = lines[:HEAD] + lines[max(HEAD, len(lines) - TAIL):]
        for i, (at, ident, message) in enumerate(shown):
            if i == HEAD and len(lines) > HEAD + TAIL:
                print('lines_skipped=%d' % (len(lines) - HEAD - TAIL))
            text, reason = redact(message)
            if reason:
                withheld += 1
                text = '<withheld>'
            print('%s %s %s' % (at, ident, text) if at else '~ %s' % text)
        print('journal_end printed=%d withheld=%d' % (len(shown), withheld))
    print('===SUMMARY')
    for name, _ in CLASSES:
        if name in counts:
            c, first, last_at, message = counts[name]
            value = ''
            if name in ('agent_failed', 'revoked', 'result', 'exit'):
                text, reason = redact(message)
                value = ' value=' + (text or '<withheld>')[:200]
            print('summary %s count=%d first=%s last=%s%s' % (name, c, first, last_at, value))
    verdict = 'pass' if got is not None and gate(st, counts, span, idents, pids) and helper_kept else 'fail'
    print('r3 active_state=%s sub_state=%s nrestarts=%s result=%s main_pids=%s heartbeat_deferred=%d deferred_from=%s deferred_span_s=%d '
          'heartbeat_accepted=%d agent_failed=%d exits=%d revoked=%d helper_kept=%s verdict=%s'
          % (st.get('ActiveState', '<absent>'), st.get('SubState', '<absent>'), st.get('NRestarts', '<absent>'),
             st.get('Result', '<absent>'), ','.join(pids[:8]) or 'none', n(counts, 'heartbeat_deferred'),
             ','.join(i for i in idents[:4] if JIDENT.fullmatch(i)) or 'none', span,
             n(counts, 'heartbeat_accepted'), n(counts, 'agent_failed'), n(counts, 'exit'), n(counts, 'revoked'),
             'yes' if helper_kept else 'no', verdict))
    finish(0, ended)


try:
    main()
except SystemExit:
    raise
except Exception as e:
    print('observer_error %s' % type(e).__name__)
    incomplete.append('observer')
    finish(4, 'observer-error')
PY
