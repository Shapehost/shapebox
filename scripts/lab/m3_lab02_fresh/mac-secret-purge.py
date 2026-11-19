"""Mac-side purge of the 19 November installation's retired operator secrets (H3' = purge).

Runs on the operator Mac only, under /usr/bin/python3 -I (3.9), never on lab02. It is
the Mac half of docs/runbooks/m3-lab02-fresh-cycle.md, section "Purge archived secrets
(H3')"; the lab02 half is cmd/lab-m3-purge. Three steps, each a separate run:

  plan    --dir D --state S          inventory D, write S/plan.json (0600), print its sha256
  apply   --dir D --state S --plan-sha256 SHA
                                     re-verify everything, unlink each planned file once
                                     (journal under S/steps), write S/receipt.json
  observe --dir D                    read-only listing of D (names, identities, sha256)

D must be exactly ~/.local/share/agents-cloud-tools/m3-lab02-install-20261119-retired (a
0700 directory owned by the caller, no symlink on its path). S is a new 0700 directory
outside D. Only regular, single-link files whose names the allowlist (SECRET_RULES)
matches are removed; every other path is kept and listed, and anything unexpected (a
symlink, a hardlink, a special file, a path or identity that changed since plan) refuses
before the first removal. Each file is unlinked by name through a descriptor of its
directory, after its identity is checked again through that descriptor. Plan and apply
also refuse while any allowlisted name is still in the installation's
~/.local/share/agents-cloud-tools/m3-lab02-install-20261119/private ($I1/private): this
helper never moves files, so a purge that left those copies behind would be partial.
observe lists them (names only). Nothing is overwritten: see the runbook for what unlink
does on APFS (snapshots, Time Machine).
"""
import argparse
import hashlib
import json
import os
import re
import stat
import sys

TOOLS = os.path.join('.local', 'share', 'agents-cloud-tools')
NAME = 'm3-lab02-install-20261119-retired'
I1_PRIVATE = os.path.join('m3-lab02-install-20261119', 'private')
RETAINED = '20261118'
VERSION = 1
MAX_FILE = 64 << 20
MAX_RECORD = 16 << 20

# (class, regex on the path relative to D). Whole-path matches only.
SECRET_RULES = (
    ('account-password', r'[a-z][a-z-]*\.password'),
    ('bootstrap-token', r'bootstrap\.token'),
    ('enrollment-ticket', r'node\.ticket'),
    ('task-ssh-private-key', r'm3-forward-key'),
    # The CLI session (cookie and CSRF token, internal/userclient). The request records
    # beside it hold idempotency keys and request bodies, not credentials: they are kept.
    ('cli-session', r'state-[a-z][a-z-]*/session\.json'),
)
SECRET_LIKE = re.compile(r'(?i)(key|token|ticket|secret|passw|credential|session|cookie)')


class Refused(Exception):
    pass


def classify(rel, kind):
    if kind != 'file':
        return None
    hits = [c for c, rx in SECRET_RULES if re.fullmatch(rx, rel)]
    if len(hits) > 1:
        raise Refused('ambiguous classification for %s' % rel)
    return hits[0] if hits else None


def bound_dir(d):
    """The retired directory, exactly, without following any link."""
    home = os.path.realpath(os.path.expanduser('~'))
    want = os.path.join(home, TOOLS, NAME)
    if os.path.abspath(d) != want or os.path.realpath(d) != want:
        raise Refused('directory must be exactly %s (no symlink on its path)' % want)
    st = os.lstat(d)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != 0o700:
        raise Refused('%s must be a 0700 directory owned by you' % d)
    return want


def sha256_fd(fd, size):
    h = hashlib.sha256()
    left = size
    while True:
        b = os.read(fd, 1 << 20)
        if not b:
            break
        left -= len(b)
        if left < 0:
            raise Refused('file grew while hashing')
        h.update(b)
    if left != 0:
        raise Refused('file shrank while hashing')
    return h.hexdigest()


def record(path, rel, dir_fd=None, times=None):
    """The identity of one path (sha256 for a file), without following a link. With
    dir_fd, path is a name in that directory. times receives the hashed file's
    (st_ctime_ns, st_mtime_ns)."""
    st = os.lstat(path, dir_fd=dir_fd)
    r = {'dev': st.st_dev, 'ino': st.st_ino, 'uid': st.st_uid, 'mode': '%04o' % stat.S_IMODE(st.st_mode)}
    if stat.S_ISDIR(st.st_mode):
        r['kind'] = 'dir'
    elif stat.S_ISREG(st.st_mode):
        if st.st_nlink != 1:
            raise Refused('refusing hardlinked file %s' % rel)
        if st.st_size > MAX_FILE:
            raise Refused('file exceeds bound %s' % rel)
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dir_fd)
        try:
            fst = os.fstat(fd)
            if (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino):
                raise Refused('file replaced while hashing %s' % rel)
            r.update(kind='file', size=st.st_size, sha256=sha256_fd(fd, st.st_size))
            after = os.fstat(fd)
            if after.st_mtime_ns != fst.st_mtime_ns or after.st_ctime_ns != fst.st_ctime_ns:
                raise Refused('file changed while hashing %s' % rel)
            if times is not None:
                times[:] = [after.st_ctime_ns, after.st_mtime_ns]
        finally:
            os.close(fd)
    elif stat.S_ISLNK(st.st_mode):
        raise Refused('refusing symlink %s' % rel)
    else:
        raise Refused('refusing special file %s' % rel)
    if st.st_uid != os.getuid():
        raise Refused('foreign owner on %s' % rel)
    return r


def inventory(d):
    out = {'.': record(d, '.')}
    dev = out['.']['dev']

    def walk(rel):
        for n in sorted(os.listdir(os.path.join(d, rel) if rel else d)):
            child = n if not rel else rel + '/' + n
            r = record(os.path.join(d, child), child)
            if r['dev'] != dev:
                raise Refused('refusing nested filesystem at %s' % child)
            out[child] = r
            if r['kind'] == 'dir':
                walk(child)
            if len(out) > 100000:
                raise Refused('inventory exceeds bound')
    walk('')
    return out


def canonical(v):
    return (json.dumps(v, sort_keys=True, separators=(',', ':')) + '\n').encode()


def write_new(path, v):
    raw = canonical(v)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, raw)
        os.fsync(fd)
    finally:
        os.close(fd)
    fsync_dir(os.path.dirname(path))
    return hashlib.sha256(raw).hexdigest()


def fsync_dir(p):
    fd = os.open(p, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def read_record(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as f:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != 0o600 or st.st_size > MAX_RECORD:
            raise Refused('unprotected record %s' % path)
        raw = f.read(MAX_RECORD + 1)
    return raw, hashlib.sha256(raw).hexdigest()


def leftovers():
    """Allowlisted names still in $I1/private (names only; nothing is opened or read)."""
    home = os.path.realpath(os.path.expanduser('~'))
    root = os.path.join(home, TOOLS, I1_PRIVATE)
    if not os.path.lexists(root):
        return []
    if os.path.realpath(root) != root or not stat.S_ISDIR(os.lstat(root).st_mode):
        raise Refused('%s is not a directory without a symlink on its path' % root)
    out = []

    def walk(rel):
        for n in sorted(os.listdir(os.path.join(root, rel) if rel else root)):
            child = n if not rel else rel + '/' + n
            if stat.S_ISDIR(os.lstat(os.path.join(root, child)).st_mode):
                walk(child)
            else:
                out.extend((c, child) for c, rx in SECRET_RULES if re.fullmatch(rx, child))
    walk('')
    return out


def require_no_leftovers():
    left = leftovers()
    if left:
        raise Refused('%d allowlisted file(s) still in $I1/private (%s): this helper does not move files; '
                      'archive them into the retired directory first (runbook part M) or stop'
                      % (len(left), ', '.join(rel for _, rel in left[:8])))


def open_parent(d, rel, before):
    """A descriptor of rel's directory, opened from D down without following links, each
    directory the inode the plan recorded; and rel's last component."""
    def check(fd, key):
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode) or (st.st_dev, st.st_ino) != (before[key]['dev'], before[key]['ino']):
            raise Refused('directory %s is not the one the plan recorded' % key)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(d, flags)
    try:
        check(fd, '.')
        parts = rel.split('/')
        for i, c in enumerate(parts[:-1]):
            nfd = os.open(c, flags, dir_fd=fd)
            os.close(fd)
            fd = nfd
            check(fd, '/'.join(parts[:i + 1]))
    except BaseException:
        os.close(fd)
        raise
    return fd, parts[-1]


def state_dir(s, d, create):
    s = os.path.abspath(s)
    if os.path.realpath(s) != s or s == d or s.startswith(d + os.sep) or d.startswith(s + os.sep):
        raise Refused('state directory must be outside the retired directory, with no symlink on its path')
    if create and not os.path.lexists(s):
        os.mkdir(s, 0o700)
        fsync_dir(os.path.dirname(s))
    st = os.lstat(s)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != 0o700:
        raise Refused('state directory must be a 0700 directory owned by you')
    return s


def derive(d):
    inv = inventory(d)
    removals, kept_like = [], []
    for rel in sorted(inv):
        if rel == '.':
            continue
        c = classify(rel, inv[rel]['kind'])
        if c:
            if int(inv[rel]['mode'], 8) & 0o077:
                raise Refused('secret %s is readable by others (mode %s)' % (rel, inv[rel]['mode']))
            removals.append({'index': len(removals), 'class': c, 'rel': rel, 'record': inv[rel]})
        elif inv[rel]['kind'] == 'file' and SECRET_LIKE.search(os.path.basename(rel)) and not rel.endswith('.pub'):
            kept_like.append(rel)
    if RETAINED in d:
        raise Refused('refusing a retained-installation path')
    return inv, removals, kept_like


def plan(d, s):
    d = bound_dir(d)
    require_no_leftovers()
    s = state_dir(s, d, True)
    for n in ('plan.json', 'steps', 'receipt.json'):
        if os.path.lexists(os.path.join(s, n)):
            raise Refused('purge state already exists; this is a one-run tool')
    inv, removals, kept_like = derive(d)
    if not removals:
        raise Refused('nothing in the allowlist to remove')
    p = {'version': VERSION, 'dir': d, 'rules': [list(r) for r in SECRET_RULES], 'before': inv,
         'removals': removals, 'kept_secret_like': kept_like}
    sha = write_new(os.path.join(s, 'plan.json'), p)
    return sha, p


def step_path(s, i, kind):
    return os.path.join(s, 'steps', '%03d.%s.json' % (i, kind))


def apply(d, s, sha):
    d = bound_dir(d)
    require_no_leftovers()
    s = state_dir(s, d, False)
    if not re.fullmatch(r'[0-9a-f]{64}', sha or ''):
        raise Refused('exact plan sha256 required')
    raw, got = read_record(os.path.join(s, 'plan.json'))
    if got != sha:
        raise Refused('plan differs from the reviewed sha256')
    p = json.loads(raw)
    if p.get('version') != VERSION or p.get('dir') != d or p.get('rules') != [list(r) for r in SECRET_RULES]:
        raise Refused('plan is not bound to this directory and allowlist')
    steps = os.path.join(s, 'steps')
    if not os.path.lexists(steps):
        os.mkdir(steps, 0o700)
        fsync_dir(s)
    allowed = {os.path.basename(step_path(s, r['index'], k)) for r in p['removals'] for k in ('intent', 'done')}
    for n in os.listdir(steps):
        if n not in allowed:
            raise Refused('unexpected journal entry %s' % n)

    def step(r, kind):
        rec = {'plan_sha256': sha, 'index': r['index'], 'rel': r['rel'], 'record': r['record']}
        if kind == 'done':
            rec['removed'] = True
        return rec

    gone, maybe = set(), set()
    for r in p['removals']:
        state = {}
        for kind in ('intent', 'done'):
            path = step_path(s, r['index'], kind)
            if os.path.lexists(path):
                body, _ = read_record(path)
                want = step(r, kind)
                forms = [canonical(want)]
                if kind == 'done':
                    want2 = dict(want, absent_at_resume=True)
                    forms.append(canonical(want2))
                if body not in forms:
                    raise Refused('journal record %s differs from the plan' % path)
                state[kind] = True
        if state.get('done') and not state.get('intent'):
            raise Refused('completion without intent for %s' % r['rel'])
        if state.get('done'):
            gone.add(r['index'])
        elif state.get('intent'):
            maybe.add(r['index'])
    # The whole directory must equal the plan, less the journal's removals.
    now = inventory(d)
    want = dict(p['before'])
    for r in p['removals']:
        if r['index'] in gone or (r['index'] in maybe and r['rel'] not in now):
            del want[r['rel']]
    if now != want:
        extra = sorted(set(now) - set(want))
        changed = sorted(k for k in want if now.get(k) != want[k])
        raise Refused('directory differs from the plan: new %s, changed or missing %s' % (extra[:5], changed[:5]))
    removed = []
    for r in p['removals']:
        path = os.path.join(d, r['rel'])
        if r['index'] in gone:
            if os.path.lexists(path):
                raise Refused('purged file reappeared: %s' % r['rel'])
            body, _ = read_record(step_path(s, r['index'], 'done'))
            removed.append(dict(r, absent_at_resume=b'absent_at_resume' in body))
            continue
        fd, name = open_parent(d, r['rel'], p['before'])
        try:
            try:
                os.lstat(name, dir_fd=fd)
            except FileNotFoundError:
                if r['index'] not in maybe:
                    raise Refused('%s is absent without an intent' % r['rel'])
                os.fsync(fd)
                write_new(step_path(s, r['index'], 'done'), dict(step(r, 'done'), absent_at_resume=True))
                removed.append(dict(r, absent_at_resume=True))
                continue
            seen = []
            if record(name, r['rel'], dir_fd=fd, times=seen) != r['record']:
                raise Refused('refusing %s: it is not the file the plan recorded' % r['rel'])
            if r['index'] not in maybe:
                write_new(step_path(s, r['index'], 'intent'), step(r, 'intent'))
            # Last look through the same directory descriptor: the same inode, unchanged
            # since it was hashed (ctime moves on any write, chmod, chown or new link).
            last = os.lstat(name, dir_fd=fd)
            rec = r['record']
            if ((last.st_dev, last.st_ino, last.st_nlink, last.st_size) != (rec['dev'], rec['ino'], 1, rec['size'])
                    or [last.st_ctime_ns, last.st_mtime_ns] != seen):
                raise Refused('refusing %s: changed after it was verified' % r['rel'])
            os.unlink(name, dir_fd=fd)
            os.fsync(fd)
        finally:
            os.close(fd)
        write_new(step_path(s, r['index'], 'done'), step(r, 'done'))
        removed.append(dict(r, absent_at_resume=False))
    after = inventory(d)
    final = {k: v for k, v in p['before'].items() if k not in {r['rel'] for r in p['removals']}}
    if after != final:
        raise Refused('directory differs from the plan after the purge')
    rc = {'version': VERSION, 'dir': d, 'plan_sha256': sha, 'removed': removed, 'kept': sorted(k for k in after if k != '.'),
          'before_sha256': hashlib.sha256(canonical(p['before'])).hexdigest(), 'after_sha256': hashlib.sha256(canonical(after)).hexdigest(),
          'overwrite': 'none: unlink only; APFS snapshots and backups are out of scope (see the runbook)'}
    path = os.path.join(s, 'receipt.json')
    if os.path.lexists(path):
        body, _ = read_record(path)
        if body != canonical(rc):
            raise Refused('existing receipt differs')
        return hashlib.sha256(body).hexdigest(), rc
    return write_new(path, rc), rc


def observe(d):
    d = bound_dir(d)
    inv = inventory(d)
    lines = []
    for rel in sorted(inv):
        r = inv[rel]
        c = classify(rel, r['kind']) if rel != '.' else None
        digest = r.get('sha256', '-')
        if c == 'enrollment-ticket':
            digest = 'withheld'
        lines.append('%s %d %s %d %s %s%s' % (r['kind'], r['uid'], r['mode'], r.get('size', 0), digest, rel, ' class=' + c if c else ''))
    return lines


def observe_leftovers():
    """Names only: allowlisted files still in $I1/private."""
    left = leftovers()
    return ['still_in_i1_private %s %s' % (c, rel) for c, rel in left] + ['i1_private_matches=%d' % len(left)]


def main(argv):
    ap = argparse.ArgumentParser(prog='mac-secret-purge.py')
    ap.add_argument('action', choices=('plan', 'apply', 'observe'))
    ap.add_argument('--dir', required=True)
    ap.add_argument('--state')
    ap.add_argument('--plan-sha256')
    a = ap.parse_args(argv)
    try:
        if a.action == 'observe':
            if a.state or a.plan_sha256:
                raise Refused('observe takes only --dir')
            lines = observe(a.dir)
            print('\n'.join(lines))
            print('\n'.join(observe_leftovers()))
            print('secret_matches=%d' % sum(' class=' in x for x in lines))
        elif a.action == 'plan':
            if not a.state or a.plan_sha256:
                raise Refused('plan takes --dir and --state')
            sha, p = plan(a.dir, a.state)
            for r in p['removals']:
                digest = 'withheld' if r['class'] == 'enrollment-ticket' else r['record']['sha256']
                print('remove %s %s mode=%s size=%d ino=%d sha256=%s' % (r['class'], r['rel'], r['record']['mode'], r['record']['size'], r['record']['ino'], digest))
            for k in sorted(p['before']):
                if k != '.' and k not in {r['rel'] for r in p['removals']}:
                    print('keep %s %s' % (p['before'][k]['kind'], k))
            for k in p['kept_secret_like']:
                print('kept_secret_like %s' % k)
            print('plan_sha256=%s removals=%d' % (sha, len(p['removals'])))
        else:
            if not a.state or not a.plan_sha256:
                raise Refused('apply takes --dir, --state and --plan-sha256')
            sha, rc = apply(a.dir, a.state, a.plan_sha256)
            for r in rc['removed']:
                print('removed %s %s absent_at_resume=%s' % (r['class'], r['rel'], str(r['absent_at_resume']).lower()))
            print('kept=%d receipt_sha256=%s' % (len(rc['kept']), sha))
    except (Refused, OSError, ValueError) as e:
        print('refused: %s' % e)
        return 2
    return 0


if __name__ == '__main__':
    if not sys.flags.isolated:
        print('refused: run with python3 -I')
        sys.exit(2)
    sys.exit(main(sys.argv[1:]))
