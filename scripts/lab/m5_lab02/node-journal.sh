# lab02 QGA payload (read-only): the node agent's and helper's unit journals for
# one UTC window, their systemd state and the exit status of the last main
# process, for diagnosing the node agent's crash loop of 23 November (runbook
# docs/runbooks/m5-lab02-installed-transition.md, "Node agent journal
# observation after the M-B.1 stop"; note docs/m5-node-renewal-crash.md).
# Required prepended values:
#   SINCE=YYYY-MM-DDTHH:MM:SSZ   window start (UTC)
#   UNTIL=YYYY-MM-DDTHH:MM:SSZ   window end (UTC), after SINCE, at most 3600 s later
# Optional:
#   CHALLENGE=<32 hex>   also print the helper's smoke journal records for this
#        qualification operation (the challenge ID): the names under the
#        qualification lane's and the legacy operations directory that start
#        with it, and fixed fields of its intent and receipt (success, error code,
#        times, generation, every evidence flag, the network failed stage and
#        counters; never the host generation's body)
#
# It prints, for this boot only:
# - ===UNITS: `systemctl show` of the node, helper, control-plane and network
#   units: state, Result, ExecMainCode/ExecMainStatus (the last main process's
#   exit), NRestarts, the start/exit/state-change timestamps, the start limit,
#   memory accounting; each value only in a fixed printable form;
# - ===JOURNAL per unit (node, helper, control plane): the unit's journal lines
#   in [SINCE, UNTIL] (`journalctl -u UNIT -b --utc --since @S --until @U`, with
#   systemd's own lines about the unit), redacted (below), at most 400 characters
#   each, the first and last lines of each unit up to a fixed count, lines_skipped=
#   between; a printed helper timing line adds its fields whole (TIMING below);
# - ===SUMMARY per unit, over every line of the window (not only the printed
#   ones): exit lines (`node agent failed: …` and `revocation detail`) grouped
#   by redacted message, systemd's exit, result, restart-counter, start and
#   start-limit lines, panics, OOM kills, the revocation line and the
#   heartbeat/retry lines, each with count and first/last timestamp;
# - ===KERNEL: this window's kernel lines that name an OOM kill, a segfault, a
#   trap or the node agent (at most 40, redacted);
# - with CHALLENGE, ===SMOKE-JOURNAL (above);
# - complete=yes|no last.
# Redaction (fail closed): a line naming a PEM block, a private key, a JWT, an
# Authorization/Bearer/Cookie header, or a credential word followed by a blank
# and a value-like word (`token X`) is withheld whole (counted); URL userinfo
# (with or without a scheme, up to the last @) and query strings, the value
# after any credential-like key (token, secret, pass/password, credential, key,
# auth, cookie, session, signature, ticket, dsn; a quoted value through its
# closing quote), and opaque runs (mixed-case base64-like runs of 24+, long
# non-digest hex or lowercase-alphanumeric runs) are replaced; non-printable
# bytes print as ?.
# Output is bounded. It writes nothing.
set -u
refuse() { echo "refused: $*"; exit 2; }
STAMP='^([0-9]{4})-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])T([01][0-9]|2[0-3]):([0-5][0-9]):([0-5][0-9])Z$'
epoch() { # UTC calendar fields to seconds since 1970 (days from civil)
  local y=$((10#$1)) m=$((10#$2)) d=$((10#$3)) era yoe doy doe
  if [ $m -le 2 ]; then y=$((y - 1)); m=$((m + 9)); else m=$((m - 3)); fi
  era=$((y / 400)); yoe=$((y - era * 400))
  doy=$(( (153 * m + 2) / 5 + d - 1 ))
  doe=$((yoe * 365 + yoe / 4 - yoe / 100 + doy))
  echo $(( (era * 146097 + doe - 719468) * 86400 + 10#$4 * 3600 + 10#$5 * 60 + 10#$6 ))
}
if [ -n "${SINCE+set}" ] && [[ $SINCE =~ $STAMP ]]; then
  S=$(epoch "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}" "${BASH_REMATCH[4]}" "${BASH_REMATCH[5]}" "${BASH_REMATCH[6]}")
else
  refuse 'SINCE must be prepended as YYYY-MM-DDTHH:MM:SSZ (UTC)'
fi
if [ -n "${UNTIL+set}" ] && [[ $UNTIL =~ $STAMP ]]; then
  U=$(epoch "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}" "${BASH_REMATCH[4]}" "${BASH_REMATCH[5]}" "${BASH_REMATCH[6]}")
else
  U=0
fi
[ "$U" -gt "$S" ] && [ $((U - S)) -le 3600 ] || refuse 'UNTIL must be prepended as YYYY-MM-DDTHH:MM:SSZ (UTC), after SINCE and at most 3600 s later'
if [ -n "${CHALLENGE+set}" ]; then
  [[ $CHALLENGE =~ ^[0-9a-f]{32}$ ]] || refuse 'CHALLENGE must be prepended as 32 lowercase hex'
fi
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
date -u +%FT%TZ
echo "boot_id=$(cat /proc/sys/kernel/random/boot_id)"
echo "window since=$SINCE until=$UNTIL since_epoch=$S until_epoch=$U"
python3 -I - "$S" "$U" "${CHALLENGE:--}" /etc/agents-cloud-services/smoke-profile.json <<'PY' 2>&1 | cut -c1-600 | awk 'NR<=1500{print} END{if(NR>1500)print "output_truncated="NR-1500}'
import json, os, re, stat, subprocess, sys

since, until, challenge, profile_path = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4]
NODE = 'agents-cloud-node.service'
UNITS = (NODE, 'agents-cloud-helper.service', 'agents-cloud-control-plane.service', 'agents-cloud-network.service')
# (unit, first lines printed, last lines printed)
JOURNALS = ((NODE, 300, 100), ('agents-cloud-helper.service', 150, 50), ('agents-cloud-control-plane.service', 60, 20))
PROPS = ('Id', 'LoadState', 'ActiveState', 'SubState', 'Result', 'ExecMainCode', 'ExecMainStatus', 'ExecMainPID', 'MainPID',
         'NRestarts', 'ExecMainStartTimestamp', 'ExecMainExitTimestamp', 'ActiveEnterTimestamp', 'ActiveExitTimestamp',
         'InactiveEnterTimestamp', 'StateChangeTimestamp', 'StartLimitBurst', 'StartLimitIntervalUSec', 'RestartUSec',
         'MemoryCurrent', 'MemoryPeak', 'MemoryMax', 'InvocationID', 'UnitFileState', 'NeedDaemonReload')
VALUE = re.compile(r'[A-Za-z0-9 :._+/@=-]{0,120}')
LINE_MAX = 400
incomplete = []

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


# ---------- units ----------
def units():
    print('===UNITS')
    for unit in UNITS:
        try:
            r = subprocess.run(['systemctl', 'show', '-p', ','.join(PROPS), unit], capture_output=True, timeout=30)
            got = {}
            for line in r.stdout.decode('utf-8', 'replace').splitlines()[:64]:
                k, sep, v = line.partition('=')
                if sep and k in PROPS and k not in got:
                    got[k] = v if VALUE.fullmatch(v) else '<unprintable>'
            print('unit=%s rc=%d %s' % (unit, r.returncode, ' '.join('%s=%s' % (k, got.get(k, '<absent>').replace(' ', '_')) for k in PROPS)))
            if r.returncode != 0:
                incomplete.append('units:' + unit)
        except Exception as e:
            print('unit=%s unreadable %s' % (unit, type(e).__name__))
            incomplete.append('units:' + unit)


# ---------- journals ----------
JTIME = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}(?:Z|\+00:00)')
JIDENT = re.compile(r'[A-Za-z0-9_.@-]{1,40}(?:\[[0-9]{1,10}\])?')


def journal(args, label):
    """[(timestamp or None, ident or None, raw message)] of this window, or None."""
    try:
        r = subprocess.run(args, capture_output=True, timeout=60)
    except Exception as e:
        print('journal %s unreadable %s' % (label, type(e).__name__))
        incomplete.append('journal:' + label)
        return None
    out = []
    for line in r.stdout.decode('utf-8', 'replace').splitlines():
        at, _, rest = line.partition(' ')
        _, _, rest = rest.partition(' ')  # the host name
        ident, sep, message = rest.partition(': ')
        if JTIME.fullmatch(at) and sep and JIDENT.fullmatch(ident):
            out.append((at, ident, message))
        else:
            out.append((None, None, line))
    print('journal %s rc=%d lines=%d unparsed=%d' % (label, r.returncode, len(out), sum(1 for x in out if x[0] is None)))
    if r.returncode != 0:
        incomplete.append('journal:' + label)
        return None
    return out


# TIMING: the helper's checkpoint_suspend_timing event (REV_S5, C5;
# internal/localhelper/checkpoint_resume_diagnostic.go) is longer than LINE_MAX,
# and its stages_ms map sorts snapshot_create near the end, so the cut line
# loses it. After each such printed helper line, one suspend_timing line gives
# the event's fields whole, each only in a fixed form: IDs as 32 hex, outcome
# and stage as the emitted enums (else <unlisted>), milliseconds as integers
# 0..3600000 (else invalid), the known stages in entry order and a count of
# other stage names (never the names). It is never printed for a withheld line.
# About 400 characters at most; the cut journal line above it is unchanged.
TIMING_UNIT = 'agents-cloud-helper.service'
TIMING_LINE = re.compile(r'(?:[0-9]{4}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} )?(\{"version":1,"event":"checkpoint_suspend_timing",.*\})')
TIMING_STAGES = ('dispatch', 'lock_wait', 'admission', 'capture_prepare', 'pause', 'snapshot_create', 'capture_copy', 'publish',
                 'source_exit', 'receipt')
TIMING_OUTCOMES = ('completed', 'replayed', 'failed')


def timing(message):
    """The suspend_timing line of one helper timing event, or None for any other line."""
    m = TIMING_LINE.fullmatch(message)
    if not m:
        return None
    try:
        doc = json.loads(m.group(1))
        if not isinstance(doc, dict):
            raise ValueError('not_an_object')
    except Exception:
        return 'suspend_timing invalid'

    def ms(key, d=doc):
        if key not in d:
            return 'absent'
        v = d[key]
        return str(v) if isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 3600000 else 'invalid'

    def word(key, allowed):
        v = doc.get(key)
        return 'absent' if key not in doc else v if v in allowed else '<unlisted>'
    stages = doc.get('stages_ms')
    if isinstance(stages, dict):
        shown = ','.join('%s:%s' % (k, ms(k, stages)) for k in TIMING_STAGES if k in stages) or 'none'
        other = sum(1 for k in stages if k not in TIMING_STAGES)
    else:
        shown, other = 'absent' if 'stages_ms' not in doc else 'invalid', 0
    return 'suspend_timing checkpoint_id=%s operation_id=%s outcome=%s stage=%s grant_budget_ms=%s total_ms=%s stages_ms=%s unlisted_stages=%d' % (
        f(doc, 'id', 'checkpoint_id'), f(doc, 'id', 'operation_id'), word('outcome', TIMING_OUTCOMES), word('stage', TIMING_STAGES),
        ms('grant_budget_ms'), ms('total_ms'), shown, other)


def show(entry, withheld, timed=False):
    at, ident, message = entry
    text, reason = redact(message)
    if reason:
        withheld[0] += 1
        text = '<withheld>'
    print('%s %s %s' % (at, ident, text) if at else '~ %s' % text)
    extra = timing(message) if timed and at and not reason else None
    if extra:
        print(extra)


# Summary classes: (name, pattern, group). A group keys on the redacted match.
SYSTEMD = [('exit', re.compile(r'Main process exited, code=([a-z]{1,16}), status=([0-9A-Za-z/_-]{1,24})'), True),
           ('result', re.compile(r"Failed with result '([a-z-]{1,32})'"), True),
           ('restart_counter', re.compile(r'Scheduled restart job, restart counter is at ([0-9]{1,6})'), True),
           ('start_limit', re.compile(r'Start request repeated too quickly'), False),
           ('failed_to_start', re.compile(r'^Failed to start '), False),
           ('started', re.compile(r'^Started '), False),
           ('stopped', re.compile(r'^Stopped '), False),
           ('oom', re.compile(r"OOM killer|'oom-"), False)]
AGENT = [('agent_failed', re.compile(r'^node agent failed: (.*)$'), True),
         ('revocation_detail', re.compile(r'^revocation detail: (.*)$'), True),
         ('revoked', re.compile(r'^node revoked by control plane'), False),
         ('panic', re.compile(r'^(?:panic|fatal error): (.*)$'), True),
         ('heartbeat_accepted', re.compile(r'^Heartbeat accepted$'), False),
         ('heartbeat_qualification_deferred', re.compile(r'^Heartbeat accepted; qualification unavailable'), False),
         ('control_plane_unavailable', re.compile(r'^Control plane unavailable; retrying'), False),
         ('reconciliation_incomplete', re.compile(r'^Runtime reconciliation incomplete'), False),
         ('qualification_line', re.compile(r'(?i)qualif'), False)]


def summary(unit, lines):
    groups = {}
    for at, ident, message in lines:
        if at is None:
            continue
        for name, pattern, grouped in SYSTEMD + AGENT:
            m = pattern.search(message)
            if not m:
                continue
            key = ''
            if grouped:
                key, reason = redact(' '.join(m.groups()))
                key = (key or '<withheld>')[:200]
            g = groups.setdefault((name, key), [0, at, at])
            g[0] += 1
            g[2] = at
    print('===SUMMARY unit=%s groups=%d' % (unit, len(groups)))
    for (name, key), (n, first, last) in sorted(groups.items(), key=lambda kv: (kv[1][1], kv[0]))[:60]:
        print('summary %s count=%d first=%s last=%s%s' % (name, n, first, last, (' value=' + key) if key else ''))


def journals():
    window = ['--since', '@%d' % since, '--until', '@%d' % until, '-o', 'short-iso-precise', '--no-pager', '-q']
    for unit, head, tail in JOURNALS:
        print('===JOURNAL unit=%s' % unit)
        lines = journal(['journalctl', '-u', unit, '-b', '--utc'] + window, 'unit=' + unit)
        if lines is None:
            continue
        withheld, timed = [0], unit == TIMING_UNIT
        for entry in lines[:head]:
            show(entry, withheld, timed)
        if len(lines) > head + tail:
            print('lines_skipped=%d' % (len(lines) - head - tail))
        for entry in lines[max(head, len(lines) - tail):]:
            show(entry, withheld, timed)
        print('journal_end unit=%s printed=%d withheld=%d' % (unit, min(len(lines), head + tail), withheld[0]))
        summary(unit, lines)
    print('===KERNEL')
    lines = journal(['journalctl', '-k', '-b', '--utc'] + window, 'kernel')
    if lines is not None:
        kernel = re.compile(r'(?i)oom|out of memory|killed process|segfault|traps:|general protection|node-agent')
        hits = [x for x in lines if kernel.search(x[2])]
        withheld = [0]
        for entry in hits[:40]:
            show(entry, withheld)
        print('kernel_matches=%d printed=%d withheld=%d' % (len(hits), min(len(hits), 40), withheld[0]))


# ---------- the helper's smoke journal for one challenge ----------
WORKSPACE = re.compile(r'/[A-Za-z0-9._-]{1,64}(?:/[A-Za-z0-9._-]{1,64}){0,15}')


def read(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size < 1 or st.st_size > limit:
            raise ValueError('not_a_bounded_regular_file')
        return os.read(fd, limit + 1)[:limit], st
    finally:
        os.close(fd)


FORMS = {'bool': lambda v: 'yes' if v is True else 'no' if v is False else None,
         'int': lambda v: str(v) if isinstance(v, int) and not isinstance(v, bool) and -1 <= v < 1 << 62 else None,
         'hex': lambda v: v if isinstance(v, str) and re.fullmatch(r'[0-9a-f]{64}', v) else None,
         'id': lambda v: v if isinstance(v, str) and re.fullmatch(r'[0-9a-f]{32}', v) else None,
         'word': lambda v: v if isinstance(v, str) and re.fullmatch(r'[a-z0-9][a-z0-9_.-]{0,47}', v) else None,
         'time': lambda v: v if isinstance(v, str) and re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]{8,18}(?:Z|[+-][0-9]{2}:[0-9]{2})', v) else None,
         'boot': lambda v: v if isinstance(v, str) and re.fullmatch(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', v) else None,
         'state': lambda v: v if isinstance(v, str) and re.fullmatch(r'[A-Za-z]{1,24}', v) else None,
         'limit': lambda v: v if isinstance(v, str) and re.fullmatch(r'[0-9a-z ]{1,40}', v) else None}


def f(doc, form, *path):
    v = doc
    for k in path:
        if not isinstance(v, dict) or k not in v:
            return 'absent'
        v = v[k]
    if v is None:
        return 'null'
    if v == '':
        return 'empty'
    out = FORMS[form](v)
    return 'invalid' if out is None else out


def receipt(doc):
    e = doc.get('evidence') if isinstance(doc.get('evidence'), dict) else {}
    print('receipt operation=%s version=%s scope=%s ready=%s success=%s error_code=%s started_at=%s completed_at=%s'
          % (f(doc, 'id', 'operation_id'), f(doc, 'int', 'version'), f(doc, 'word', 'scope'), f(doc, 'bool', 'ready'),
             f(doc, 'bool', 'success'), f(doc, 'word', 'error_code'), f(doc, 'time', 'started_at'), f(doc, 'time', 'completed_at')))
    g = doc.get('host_generation')
    print('receipt generation_sha256=%s profile_sha256=%s host_generation=%s architecture=%s preflight_policy_sha256=%s helper_sha256=%s'
          % (f(doc, 'hex', 'generation_sha256'), f(doc, 'hex', 'profile_sha256'), 'present' if isinstance(g, dict) else 'absent',
             f(doc, 'word', 'host_generation', 'architecture'), f(doc, 'hex', 'host_generation', 'preflight_policy_sha256'),
             f(doc, 'hex', 'host_generation', 'helper_sha256')))
    print('evidence vm_state=%s guest_ready=%s guest_boot_id=%s block_probe_verified=%s cleanup_verified=%s cgroup_verified=%s '
          'network_namespace_verified=%s chroot_verified=%s runtime_uid=%s seccomp_mode=%s'
          % (f(e, 'state', 'vm_state'),
             f(e, 'bool', 'guest_ready'), f(e, 'boot', 'guest_boot_id'), f(e, 'bool', 'block_probe_verified'),
             f(e, 'bool', 'cleanup_verified'), f(e, 'bool', 'cgroup_verified'), f(e, 'bool', 'network_namespace_verified'),
             f(e, 'bool', 'chroot_verified'), f(e, 'int', 'runtime_uid'), f(e, 'int', 'seccomp_mode')))
    limits = e.get('cgroup_limits') if isinstance(e.get('cgroup_limits'), dict) else {}
    print('evidence cgroup_limits %s' % ' '.join('%s=%s' % (k, f(limits, 'limit', k).replace(' ', '_')) for k in ('memory.max', 'cpu.max', 'pids.max')))
    s = e.get('storage')
    if isinstance(s, dict):
        print('evidence storage mode=%s probe_bytes=%s %s' % (f(s, 'word', 'mode'), f(s, 'int', 'probe_bytes'), ' '.join(
            '%s=%s' % (k, f(s, 'bool', k)) for k in ('clone_verified', 'independent_writes', 'reopened_verified', 'root_image_cloned',
                                                      'data_image_cloned', 'source_images_unchanged'))))
    else:
        print('evidence storage=%s' % ('null' if s is None else 'invalid'))
    n = e.get('network')
    if isinstance(n, dict):
        stage = n.get('failed_stage', '')
        print('evidence network mode=%s failed_stage=%s %s' % (
            f(n, 'word', 'mode'), 'none' if stage == '' else (stage if isinstance(stage, str) and re.fullmatch(r'[a-z0-9][a-z0-9-]{0,39}', stage) else 'invalid'),
            ' '.join('%s=%s' % (k, f(n, 'bool', k)) for k in ('dns', 'http', 'tcp_443', 'private_denied', 'metadata_denied', 'gateway_denied',
                                                               'other_port_denied', 'spoofed_ip_denied', 'spoofed_mac_denied', 'ipv6_denied'))))
        counters = n.get('counters') if isinstance(n.get('counters'), dict) else {}
        shown = sorted(k for k in counters if isinstance(k, str) and re.fullmatch(r'[a-z0-9_]{1,40}', k))[:24]
        print('evidence network_counters %s count=%d' % (' '.join('%s=%s' % (k, f(counters, 'int', k)) for k in shown) or 'none', len(counters)))
    else:
        print('evidence network=%s' % ('null' if n is None else 'invalid'))


def smoke_journal():
    print('===SMOKE-JOURNAL challenge=%s' % challenge)
    try:
        raw, st = read(profile_path, 65536)
        print('smoke_profile uid=%d mode=%o size=%d' % (st.st_uid, stat.S_IMODE(st.st_mode), st.st_size))
        ws = json.loads(raw.decode('utf-8')).get('workspace')
    except Exception as e:
        print('smoke_profile unreadable %s' % type(e).__name__)
        incomplete.append('smoke_profile')
        return
    if not isinstance(ws, str) or not WORKSPACE.fullmatch(ws) or '/../' in ws + '/' or '/./' in ws + '/':
        print('workspace=invalid')
        incomplete.append('workspace')
        return
    print('workspace=%s' % ws)
    for label, d in (('lane', ws + '/qualification/operations'), ('legacy', ws + '/operations')):
        try:
            st = os.lstat(d)
        except FileNotFoundError:
            print('dir %s absent' % label)
            continue
        except OSError as e:
            print('dir %s unreadable %s' % (label, type(e).__name__))
            incomplete.append('dir:' + label)
            continue
        if not stat.S_ISDIR(st.st_mode):
            print('dir %s not_a_directory' % label)
            incomplete.append('dir:' + label)
            continue
        try:
            names = os.listdir(d)
        except OSError as e:
            print('dir %s unreadable %s' % (label, type(e).__name__))
            incomplete.append('dir:' + label)
            continue
        mine = sorted(n for n in names if n.startswith(challenge))
        print('dir %s entries=%d matching=%d' % (label, len(names), len(mine)))
        for name in mine[:16]:
            shown = name if re.fullmatch(r'[0-9a-f]{32}\.[a-z.]{1,32}', name) else '<unprintable>'
            try:
                s = os.lstat(d + '/' + name)
                print('entry %s %s uid=%d mode=%o size=%d' % (label, shown, s.st_uid, stat.S_IMODE(s.st_mode), s.st_size))
            except OSError as e:
                print('entry %s %s unreadable %s' % (label, shown, type(e).__name__))
        for kind in ('intent', 'receipt'):
            path = '%s/%s.%s.json' % (d, challenge, kind)
            if not os.path.lexists(path):
                continue
            try:
                raw, st = read(path, 65536)
                doc = json.loads(raw.decode('utf-8'))
                if not isinstance(doc, dict):
                    raise ValueError('not_an_object')
            except Exception as e:
                print('%s %s unreadable %s' % (kind, label, type(e).__name__))
                incomplete.append('%s:%s' % (kind, label))
                continue
            print('%s %s uid=%d mode=%o size=%d' % (kind, label, st.st_uid, stat.S_IMODE(st.st_mode), st.st_size))
            if kind == 'intent':
                print('intent operation=%s started_at=%s generation_sha256=%s profile_sha256=%s'
                      % (f(doc, 'id', 'operation_id'), f(doc, 'time', 'started_at'), f(doc, 'hex', 'generation_sha256'), f(doc, 'hex', 'profile_sha256')))
            else:
                receipt(doc)


try:
    units()
    journals()
    if challenge != '-':
        smoke_journal()
except Exception as e:
    print('observer_error %s' % type(e).__name__)
    incomplete.append('observer')
print('complete=%s%s' % ('no' if incomplete else 'yes', (' incomplete=' + ','.join(incomplete)) if incomplete else ''))
PY
