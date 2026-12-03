#!/usr/bin/env python3
"""Failed-d03 witness retirement, phase 3: the operator-side orchestration driver.

See docs/runbooks/failed-d03-witness-retirement.md ("Phase 3 driver"). This file
replaces the private driver that stopped the first phase 3 window
(docs/reports/failed-d03-witness-retirement-phase3-2026-11-17.md). Its bytes are
part of the execution review: the reviewed SHA-256 is pinned in the runbook.

Subcommands, each invoked separately:

  precheck  read-only checks on the operator, lab02 and the endpoint
  restage   rename the stale endpoint archive-window/ to archive-window-attempt-1/,
            make it read-only, create a fresh archive-window/ holding the report
            copy, and create a new empty lab02 output directory
  window    the phase 3 window: fresh observations, every stop-condition gate,
            then the approved archive command, dispatched exactly once

Every remote check runs in one embedded helper (REMOTE_HELPER) that prints a
fixed line grammar. The driver never greps or cuts remote output: every output
line must match exactly one known form, every value is taken from exactly one
line, every hash is exactly 64 lowercase hex digits, and anything else stops the
window before the archive.

Exit status: 0 done; 1 stopped, archive NOT run; 2 usage; 4 the archive was
dispatched and did not report success, or its outcome is unknown. After exit 4
never rerun: read the durable phase on the endpoint read-only and stop for review.
"""
import argparse
import base64
import binascii
import dataclasses
import hashlib
import json
import os
import re
import signal
import stat
import subprocess
import sys
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

HEX64 = re.compile(r'[0-9a-f]{64}')
LABEL = re.compile(r'[a-z0-9_]{1,64}')
NAME = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}')
SAFE_PATH = re.compile(r'/[A-Za-z0-9_./-]{0,4095}')
SSH_ALIAS = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}')
LAB02_PAYLOAD_LIMIT = 96 * 1024  # QGA passes the payload as one argv string (Linux limit 128 KiB)


class Stop(Exception):
    """A stop condition. Before dispatch, the archive has NOT run."""

    def __init__(self, code: str, detail: str = ''):
        super().__init__(code)
        self.code, self.detail = code, detail


def require(ok, code: str, detail: str = ''):
    if not ok:
        raise Stop(code, detail)


# --------------------------------------------------------------------------
# Pins and layout. Production values match the runbook; tests replace them.
# --------------------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class Pins:
    report_sha256: str = '8a17711d05e584f9b3afd36340e6ab7ea3d2c7f64310fe2cdfce12f841f31d4a'
    manifest_sha256: str = 'f0534cd31f7f23b58483b18019b172534c57933d491cee32ab43e2503a7dfca1'
    manifest_entries: int = 14
    parent_observe_sha256: str = '9c2fc155af9505bcb91546200cb736b6ca376c8e9ff384cdeff73478238e26a1'
    qga_runner_sha256: str = '47478b0b1a1f531a4f986e6ffceff6d56bb840a9c582fe12f03df1176f48860e'
    parent_baseline_sha256: str = 'e0ee8c13a774435375a7ddc7e192a6782fa7d0a7add13dcc3a29626aca58deed'
    cp_observe_sha256: str = 'ed709d411d0bd710c6ac989b3c78be3b6560721b8409235fb46e4ebd4c8d2b5c'
    validator_sha256: str = '1c9e9c26793dfca2529a1bc451d4d0634946d04d0593eec55413a994828a03b0'
    typed_receipts_sha256: str = '2f2060bd6c60d8c4db9809e6c4956a6265feb277c9cd8a58b497105eb9d71562'
    receipts_sha256: str = 'ce4c1483c4b2e0247a154db5f1b95f92efb1a9b66d0113ff9391180998fb7cdb'
    lab02_boot_id: str = 'd7a1d856-0f6c-4926-9782-064907e41b68'
    lab02_vm_uuid: str = 'cb9d447f-5fc1-4e42-9358-4db0d7925d83'
    lab02_hostname: str = 'agents-cloud-m0-02'
    operator_pids: Tuple[str, ...] = ('48179', '48189')
    residue: Tuple[str, ...] = ('/run/agents-cloud-fleet-identity.lock', '/run/agents-cloud-helper-network.lock', '/run/netns')
    endpoint_machine_id: str = '049e085666244635bd3195e5bf230590'
    endpoint_unit: str = 'agents-cloud-network-endpoint.service'
    endpoint_pid: int = 45134
    endpoint_start_ticks: int = 15902706
    endpoint_sequence: int = 8249
    endpoint_unit_sha256: str = '6c5be20401a151f0a0a74cd0026cdd5b886a8409f30b3b699b89ce19a510eaf9'
    endpoint_binary_sha256: str = 'a1a5ae8eee3c0b1e9ea2d351286f1f1751ecd7b8587a35033a6c6c8ad3140ade'
    endpoint_journal_sha256: str = '4ab3e61266bef1aecea37a08a2441bccaa47af1f10e84d38abe8f0b5c5baf879'
    run_id: str = 'd03ddde7a37f4c9e528131d0dde59bf1'
    transitions: Tuple[str, ...] = (
        '5ad656aafa6c8b5a0960ae1d41f24a7a', '68a7787ae9a77155f9b1de5a9e41810f',
        'failed-5ad656aafa6c8b5a0960ae1d41f24a7a', 'failed-741cc689bc222f651edf76e8d7c9d2c7',
        'rotation-d03ddde7a37f4c9e528131d0dde59bf1', 'unaccepted-7d0b22c60caafaeaa90b10bfe13e5778',
        'unaccepted-cdc7ad8a8cb103a578760c6c00bf1eb1')
    # The stale attempt-1 archive-window/ (phase 3 report): name -> (sha256, mode).
    attempt1: Tuple[Tuple[str, str, int], ...] = (
        ('endpoint.json', '4c643819177b0bee831a7f5025552d6f4a0b807b60ec69a630cd790d4d236d46', 0o600),
        ('result.json', '8a17711d05e584f9b3afd36340e6ab7ea3d2c7f64310fe2cdfce12f841f31d4a', 0o400),
        ('terminal.json', '5f37d8f536ed246aff0b5148e990ceb6fbb0dd1bc24eeeecbed26e945dfa0dcc', 0o400))
    remote_budget_s: int = 270   # checked on the endpoint immediately before the archive
    local_budget_s: int = 240    # checked on the operator immediately before dispatch

    @property
    def archive_target(self) -> str:
        return 'failed-' + self.run_id


APPROVED_ENDPOINT_DIR = '/opt/agents-cloud-witness-d03-f5db89f9088d'


@dataclasses.dataclass(frozen=True)
class Layout:
    # Test-only prefixes: production values are '' and the helper checks real paths.
    endpoint_root: str = ''
    lab02_root: str = ''
    owner: Tuple[int, int] = (0, 0)
    systemctl: str = 'systemctl'
    endpoint_dir: str = APPROVED_ENDPOINT_DIR
    transitions_dir: str = '/var/lib/agents-cloud-endpoint-transitions'
    lab02_workdir: str = '/opt/agents-cloud-lab/recovery-a0432516-20261117/private/witness-retirement-f5db89f9088d'
    lab02_receipts: str = '/opt/agents-cloud-lab/recovery-a0432516-20261117/private/final-typed-receipts-1/receipts.json'
    lab02_dsn_file: str = '/opt/.agents-cloud-recovery-d03d/work/database.url'
    lab02_units: Tuple[str, ...] = ('agents-cloud-node', 'agents-cloud-helper', 'agents-cloud-network', 'ac-d03-recovery-cp-a0432516')
    lab02_install_paths: Tuple[str, ...] = ('/opt/agents-cloud', '/etc/agents-cloud', '/var/lib/agents-cloud/control-plane', '/usr/local/lib/agents-cloud')
    lab02_account: str = 'agents-cloud'

    @property
    def window(self) -> str:
        return self.endpoint_dir + '/archive-window'

    @property
    def attempt1(self) -> str:
        return self.endpoint_dir + '/archive-window-attempt-1'


PRODUCTION_PINS = Pins()
PRODUCTION_LAYOUT = Layout()

# Phase 3 condition 5, verbatim. Never edit; the runbook block must equal it.
APPROVED_ARCHIVE_COMMAND = (
    'D=/opt/agents-cloud-witness-d03-f5db89f9088d\n'
    'python3 -B $D/pkg/archive_network_d03_witness.py \\\n'
    '  --report $D/archive-window/result.json \\\n'
    '  --terminal-evidence $D/archive-window/terminal.json \\\n'
    '  --endpoint-observation $D/archive-window/endpoint.json \\\n'
    '  --expected-machine-id 049e085666244635bd3195e5bf230590 \\\n'
    '  --expected-unit-sha256 6c5be20401a151f0a0a74cd0026cdd5b886a8409f30b3b699b89ce19a510eaf9\n')


def approved_archive_argv(endpoint_dir: str = APPROVED_ENDPOINT_DIR) -> List[str]:
    d = endpoint_dir
    return ['python3', '-B', d + '/pkg/archive_network_d03_witness.py',
            '--report', d + '/archive-window/result.json',
            '--terminal-evidence', d + '/archive-window/terminal.json',
            '--endpoint-observation', d + '/archive-window/endpoint.json',
            '--expected-machine-id', '049e085666244635bd3195e5bf230590',
            '--expected-unit-sha256', '6c5be20401a151f0a0a74cd0026cdd5b886a8409f30b3b699b89ce19a510eaf9']


def render_archive_command(layout: Layout) -> str:
    require(layout.endpoint_dir == APPROVED_ENDPOINT_DIR, 'archive_command_dir')
    if not layout.endpoint_root:
        return APPROVED_ARCHIVE_COMMAND
    # Tests only: the same text with the fake root prefixed to D.
    return APPROVED_ARCHIVE_COMMAND.replace('D=/opt/', 'D=' + safe(layout.endpoint_root) + '/opt/', 1)


# --------------------------------------------------------------------------
# The remote helper. It runs as `python3 -I -c "$H" <op> <base64 JSON>` on lab02,
# on the endpoint and (for local pins) on the operator. It must contain no single
# quote, because the payload assigns it with H='...'.
# --------------------------------------------------------------------------

REMOTE_HELPER = r"""
import base64, ctypes, hashlib, json, os, re, stat, subprocess, sys, time
from datetime import datetime, timezone
ROOT = __ROOT__
OWNER = __OWNER__
SYSTEMCTL = __SYSTEMCTL__
LABEL = re.compile("[a-z0-9_]{1,64}")
MANIFEST_LINE = re.compile("([0-9a-f]{64})  ([A-Za-z0-9_][A-Za-z0-9_.-]{0,127})")


class Fail(Exception):
    pass


def need(ok, label):
    if not ok:
        raise Fail(label)


def p(path):
    need(type(path) is str and path.startswith("/") and "\x00" not in path, "bad_path")
    need(".." not in path.split("/"), "bad_path")
    return ROOT + path


def read_nofollow(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        need(stat.S_ISREG(st.st_mode), "not_regular")
        parts, total = [], 0
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            total += len(chunk)
            need(total <= limit, "too_large")
            parts.append(chunk)
        return st, b"".join(parts)
    finally:
        os.close(fd)


def digest(path):
    st, raw = read_nofollow(path, 64 << 20)
    return st, hashlib.sha256(raw).hexdigest()


def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def manifest_lines(raw, count):
    text = raw.decode("ascii")
    need(text.endswith("\n") and "\r" not in text, "manifest_format")
    lines = text[:-1].split("\n")
    need(len(lines) == count, "manifest_count")
    out = []
    for line in lines:
        m = MANIFEST_LINE.fullmatch(line)
        need(m is not None, "manifest_line")
        out.append((m.group(1), m.group(2)))
    need(len(set(n for _, n in out)) == count, "manifest_duplicate")
    return out


def parse_time(value):
    need(type(value) is str, "time_type")
    t = datetime.fromisoformat(value.replace("Z", "+00:00"))
    need(t.tzinfo is not None, "time_zone")
    return t.timestamp()


def systemctl_show(name, props):
    r = subprocess.run([SYSTEMCTL, "show", name, "--property=" + ",".join(sorted(props))],
                       stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
    need(r.returncode == 0, "systemctl_rc")
    text = r.stdout.decode("utf-8")
    need(text.endswith("\n"), "systemctl_format")
    got = {}
    for line in text[:-1].split("\n"):
        key, sep, value = line.partition("=")
        need(sep == "=" and key in props and key not in got, "systemctl_format")
        got[key] = value
    need(set(got) == set(props), "systemctl_format")
    return got


def check_one(c):
    t, cid = c["t"], c["id"]
    need(LABEL.fullmatch(cid) is not None, "bad_label")
    if t == "text":
        _, raw = read_nofollow(p(c["path"]), 4096)
        need(raw == (c["want"] + "\n").encode("ascii"), cid)
    elif t == "file":
        st, d = digest(p(c["path"]))
        need(d == c["sha256"], cid)
        if "mode" in c:
            need(stat.S_IMODE(st.st_mode) == c["mode"], cid + "_mode")
        if c.get("owner"):
            need((st.st_uid, st.st_gid) == OWNER, cid + "_owner")
        if "nlink" in c:
            need(st.st_nlink == c["nlink"], cid + "_nlink")
    elif t == "dir":
        st = os.lstat(p(c["path"]))
        need(stat.S_ISDIR(st.st_mode) and stat.S_IMODE(st.st_mode) == c["mode"], cid)
        need((st.st_uid, st.st_gid) == OWNER, cid + "_owner")
    elif t == "entries":
        need(sorted(os.listdir(p(c["path"]))) == sorted(c["want"]), cid)
    elif t == "absent":
        need(not os.path.lexists(p(c["path"])), cid)
    elif t == "manifest":
        if "manifest_path" in c:
            _, raw = read_nofollow(p(c["manifest_path"]), 65536)
        else:
            raw = base64.b64decode(c["manifest_b64"], validate=True)
        need(hashlib.sha256(raw).hexdigest() == c["manifest_sha256"], cid + "_file")
        lines = manifest_lines(raw, c["count"])
        d = p(c["dir"])
        need(sorted(os.listdir(d)) == sorted(n for _, n in lines), cid + "_entries")
        for want, name in lines:
            need(digest(os.path.join(d, name))[1] == want, cid)
    elif t == "nopycache":
        def walk_error(error):
            raise Fail(cid + "_walk")
        for _, dirs, files in os.walk(p(c["path"]), onerror=walk_error):
            need("__pycache__" not in dirs and "__pycache__" not in files, cid)
    elif t == "unit":
        need(systemctl_show(c["name"], c["props"]) == c["props"], cid)
    elif t == "start_ticks":
        _, raw = read_nofollow(p("/proc/%d/stat" % c["pid"]), 4096)
        text = raw.decode("utf-8", "replace")
        head, sep, rest = text.rpartition(") ")
        need(sep == ") " and head.startswith("%d (" % c["pid"]), cid)
        fields = rest.split(" ")
        need(len(fields) >= 20 and fields[19] == str(c["want"]), cid)
    elif t == "account_absent":
        import grp, pwd
        for lookup in (pwd.getpwnam, grp.getgrnam):
            try:
                lookup(c["name"])
            except KeyError:
                continue
            raise Fail(cid)
    elif t == "elapsed":
        _, raw = read_nofollow(p(c["path"]), 65536)
        e = time.time() - parse_time(json.loads(raw)["observed_at"])
        print("ELAPSED %.3f" % e)
        need(0 <= e <= c["max"], cid)
    elif t == "one_of":
        for alt in c["alternatives"]:
            try:
                for sub in alt["checks"]:
                    check_one(sub)
            except Exception:
                continue
            print("STATE %s %s" % (cid, alt["name"]))
            return
        raise Fail(cid)
    else:
        raise Fail("unknown_check")


def op_check(a):
    for c in a["checks"]:
        try:
            check_one(c)
        except Fail:
            raise
        except Exception:
            raise Fail(c["id"])
    print("CHECK_OK " + a["label"])


def op_put(a):
    data = base64.b64decode("".join(sys.stdin.read().split()), validate=True)
    need(hashlib.sha256(data).hexdigest() == a["sha256"], "put_input_hash")
    d = p(a["dir"])
    need(sorted(os.listdir(d)) == sorted(a["entries_before"]), "put_entries_before")
    path = os.path.join(d, a["name"])
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, a["mode"])
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    fsync_dir(d)
    st, d2 = digest(path)
    need(d2 == a["sha256"] and stat.S_IMODE(st.st_mode) == a["mode"] and st.st_nlink == 1, "put_verify")
    need((st.st_uid, st.st_gid) == OWNER, "put_owner")
    print("PUT_OK %s %s" % (a["name"], d2))


def op_mkdir(a):
    path = p(a["path"])
    need(not os.path.lexists(path), "mkdir_exists")
    os.mkdir(path, a["mode"])
    fsync_dir(os.path.dirname(path))
    st = os.lstat(path)
    need(stat.S_ISDIR(st.st_mode) and stat.S_IMODE(st.st_mode) == a["mode"] and os.listdir(path) == [], "mkdir_verify")
    need((st.st_uid, st.st_gid) == OWNER, "mkdir_owner")
    print("MKDIR_OK " + os.path.basename(path))


def op_rename(a):
    src, dst = p(a["src"]), p(a["dst"])
    need(os.path.dirname(src) == os.path.dirname(dst), "rename_parent")
    need(not os.path.lexists(dst), "rename_target_exists")
    libc = ctypes.CDLL(None, use_errno=True)
    if hasattr(libc, "renameat2"):
        rc = libc.renameat2(-100, os.fsencode(src), -100, os.fsencode(dst), 1)  # AT_FDCWD, RENAME_NOREPLACE
    elif hasattr(libc, "renamex_np"):
        rc = libc.renamex_np(os.fsencode(src), os.fsencode(dst), 4)  # RENAME_EXCL (test hosts only)
    else:
        raise Fail("rename_noreplace_unavailable")
    need(rc == 0, "rename_failed")
    fsync_dir(os.path.dirname(dst))
    need(not os.path.lexists(src) and os.path.isdir(dst) and not os.path.islink(dst), "rename_verify")
    print("RENAME_OK %s %s" % (os.path.basename(src), os.path.basename(dst)))


def op_chmod(a):
    for item in a["items"]:
        path = p(item["path"])
        need(not stat.S_ISLNK(os.lstat(path).st_mode), "chmod_link")
        os.chmod(path, item["mode"])
    print("CHMOD_OK %d" % len(a["items"]))


def op_report(a):
    out = {}
    for f in a["files"]:
        st, raw = read_nofollow(p(f["path"]), 16 << 20)
        e = dict(sha256=hashlib.sha256(raw).hexdigest(), size=len(raw), mode=stat.S_IMODE(st.st_mode),
                 uid=st.st_uid, gid=st.st_gid, nlink=st.st_nlink)
        if f.get("b64"):
            e["b64"] = base64.b64encode(raw).decode("ascii")
        need(f["name"] not in out, "report_duplicate")
        out[f["name"]] = e
    print("REPORT " + json.dumps(out, sort_keys=True, separators=(",", ":")))


def main():
    op = sys.argv[1] if len(sys.argv) > 1 else ""
    try:
        if op == "mark":
            need(len(sys.argv) == 3 and LABEL.fullmatch(sys.argv[2]) is not None, "mark_args")
            print("MARK %s %s" % (sys.argv[2], datetime.now(timezone.utc).isoformat(timespec="microseconds")))
        elif op == "tool":
            need(len(sys.argv) == 4 and LABEL.fullmatch(sys.argv[2]) is not None and sys.argv[3].isdigit(), "tool_args")
            data = sys.stdin.buffer.read()
            print("TOOL %s %d %s" % (sys.argv[2], int(sys.argv[3]), base64.b64encode(data).decode("ascii")))
        else:
            ops = dict(check=op_check, put=op_put, mkdir=op_mkdir, rename=op_rename, chmod=op_chmod, report=op_report)
            need(op in ops and len(sys.argv) == 3, "helper_args")
            ops[op](json.loads(base64.b64decode(sys.argv[2], validate=True)))
    except Fail as error:
        label = str(error)
        print("STOP " + (label if LABEL.fullmatch(label) else "helper_bad_label"))
        sys.exit(1)
    except Exception as error:
        print("STOP helper_" + re.sub("[^a-z0-9_]", "", (op + "_" + type(error).__name__).lower())[:50])
        sys.exit(1)


main()
"""


def render_helper(root: str, owner: Tuple[int, int], systemctl: str) -> str:
    text = (REMOTE_HELPER.replace('__ROOT__', json.dumps(root))
            .replace('__OWNER__', '(%d, %d)' % owner)
            .replace('__SYSTEMCTL__', json.dumps(systemctl)))
    require("'" not in text and '__ROOT__' not in text, 'helper_render')
    return text


# --------------------------------------------------------------------------
# Payload construction. Every embedded path is checked against SAFE_PATH and
# double-quoted; every structured argument is base64 JSON.
# --------------------------------------------------------------------------

def safe(path: str) -> str:
    require(type(path) is str and SAFE_PATH.fullmatch(path) is not None and '..' not in path.split('/'), 'unsafe_path', path)
    return path


def b64json(value) -> str:
    return base64.b64encode(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).decode()


def label(value: str) -> str:
    require(LABEL.fullmatch(value) is not None, 'bad_label', value)
    return value


class Payload:
    def __init__(self, kind: str, root: str, layout: Layout, umask: bool = True):
        self.kind, self.root = label(kind), root
        helper = render_helper(root, layout.owner, layout.systemctl)
        # The archive payload keeps the session umask, as the approved archive template did.
        self.lines = ['set -u'] + (['umask 077'] if umask else []) + ["H='" + helper + "'", 'stop(){ echo "STOP $1"; exit 1; }']

    def path(self, path: str) -> str:
        """A host path as a quoted shell word (with the test-only root prefix)."""
        return '"' + safe(self.root + safe(path)) + '"'

    def call(self, op: str, args, stop_label: str, stdin_b64: Optional[str] = None):
        line = 'python3 -I -c "$H" %s %s' % (op, b64json(args))
        if stdin_b64 is None:
            self.lines.append(line + ' </dev/null || stop ' + label(stop_label))
            return
        require(re.fullmatch(r'[A-Za-z0-9+/]*={0,2}', stdin_b64) is not None, 'bad_stdin_b64')
        self.lines.append(line + " <<'B64DATA' || stop " + label(stop_label))
        self.lines.extend(stdin_b64[i:i + 76] for i in range(0, len(stdin_b64), 76))
        self.lines.append('B64DATA')

    def mark(self, name: str):
        self.lines.append('python3 -I -c "$H" mark %s </dev/null' % label(name))

    def check(self, stop_label: str, checks: List[dict]):
        self.call('check', {'label': label(stop_label), 'checks': checks}, stop_label)

    def tool(self, name: str, words: List[str], stderr: Optional[str] = None):
        """Run a pinned tool; record its exact stdout and exit status as one TOOL line."""
        err = ' 2>' + self.path(stderr) if stderr else ''
        self.lines.append('out=$(' + ' '.join(words) + err + ' </dev/null); rc=$?')
        self.lines.append('printf "%%s" "$out" | python3 -I -c "$H" tool %s "$rc" || stop tool_%s' % (label(name), name))
        self.lines.append('test "$rc" = 0 || stop ' + name)

    def sha256sum(self, directory: str, names: List[str]):
        for n in names:
            require(re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_./-]*', n) is not None and '..' not in n.split('/'), 'bad_name', n)
        self.lines.append('( cd %s && sha256sum -- %s ) </dev/null || stop sha256sum' % (self.path(directory), ' '.join(names)))

    def raw(self, line: str):
        self.lines.append(line)

    def text(self, ok: bool = True) -> str:
        return '\n'.join(self.lines + (['echo PAYLOAD_OK ' + self.kind] if ok else [])) + '\n'


# --------------------------------------------------------------------------
# Strict output parsing.
# --------------------------------------------------------------------------

LINE_FORMS = (
    ('mark', re.compile(r'MARK ([a-z0-9_]{1,64}) (\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}\+00:00)')),
    ('check', re.compile(r'CHECK_OK ([a-z0-9_]{1,64})')),
    ('state', re.compile(r'STATE ([a-z0-9_]{1,64}) ([a-z0-9_]{1,64})')),
    ('tool', re.compile(r'TOOL ([a-z0-9_]{1,64}) (\d{1,3}) ([A-Za-z0-9+/]*={0,2})')),
    ('report', re.compile(r'REPORT (\{.*\})')),
    ('put', re.compile(r'PUT_OK ([A-Za-z0-9_][A-Za-z0-9_.-]{0,127}) ([0-9a-f]{64})')),
    ('mkdir', re.compile(r'MKDIR_OK ([A-Za-z0-9_][A-Za-z0-9_.-]{0,127})')),
    ('rename', re.compile(r'RENAME_OK ([A-Za-z0-9_][A-Za-z0-9_.-]{0,127}) ([A-Za-z0-9_][A-Za-z0-9_.-]{0,127})')),
    ('chmod', re.compile(r'CHMOD_OK (\d{1,3})')),
    ('elapsed', re.compile(r'ELAPSED (-?\d{1,12}\.\d{3})')),
    ('sha256sum', re.compile(r'([0-9a-f]{64})  ([A-Za-z0-9_][A-Za-z0-9_./-]{0,255})')),
    ('stop', re.compile(r'STOP ([a-z0-9_]{1,64})')),
    ('ok', re.compile(r'PAYLOAD_OK ([a-z0-9_]{1,64})')),
)


@dataclasses.dataclass
class Result:
    rc: int
    out: str
    err: str = ''


@dataclasses.dataclass
class Parsed:
    kind: str
    lines: List[str]
    items: Dict[str, List[tuple]]

    def one(self, form: str, what: str) -> tuple:
        return exactly_one(self.items[form], self.kind + '_' + what)


def exactly_one(values: list, code: str):
    require(len(values) == 1, code + '_count', str(len(values)))
    return values[0]


def split_lines(text: str, kind: str) -> List[str]:
    require('\r' not in text and '\x00' not in text, kind + '_output_control')
    require(text.endswith('\n'), kind + '_output_unterminated')
    return text[:-1].split('\n')


def classify(lines: List[str], kind: str) -> Dict[str, List[tuple]]:
    items = {name: [] for name, _ in LINE_FORMS}
    for line in lines:
        for name, form in LINE_FORMS:
            m = form.fullmatch(line)
            if m:
                items[name].append(m.groups())
                break
        else:
            raise Stop(kind + '_unexpected_output', line[:160])
    return items


def parse_payload(result: Result, kind: str) -> Parsed:
    """Accept only rc 0, the known line grammar, no STOP, and PAYLOAD_OK <kind> last."""
    lines = split_lines(result.out, kind) if result.out else []
    items = classify(lines, kind)
    if items['stop']:
        raise Stop(kind + '_stop_' + items['stop'][0][0], ' '.join(s[0] for s in items['stop']))
    require(result.rc == 0, kind + '_exit_status', str(result.rc))
    require(items['ok'] == [(kind,)] and lines[-1] == 'PAYLOAD_OK ' + kind, kind + '_not_ok')
    return Parsed(kind, lines, items)


def sha256sum_hash(lines: List[str], name: str) -> str:
    """The hash from exactly one GNU `sha256sum` line for exactly `name`.

    Only a line of the form '<64 lowercase hex><two spaces><name>' counts. Any
    other line that mentions or ends in the name (a `stat` line, say) is ignored.
    Zero or several such lines stop the window.
    """
    form = re.compile(r'([0-9a-f]{64})  ' + re.escape(name))
    hits = [m.group(1) for m in map(form.fullmatch, lines) if m]
    require(len(hits) == 1, 'sha256sum_line', '%s: %d matches' % (name, len(hits)))
    return hits[0]


def b64strict(data: str, code: str) -> bytes:
    try:
        return base64.b64decode(data, validate=True)
    except (binascii.Error, ValueError, TypeError):
        raise Stop(code + '_base64')


def tool_output(parsed: Parsed, name: str) -> Tuple[int, dict]:
    tool, rc, data = exactly_one([t for t in parsed.items['tool'] if t[0] == name], parsed.kind + '_tool_' + name)
    try:
        raw = b64strict(data, parsed.kind + '_tool_' + name).decode('utf-8')
    except UnicodeDecodeError:
        raise Stop(parsed.kind + '_tool_' + name + '_utf8')
    require('\n' not in raw, parsed.kind + '_tool_' + name + '_lines')
    try:
        value = json.loads(raw)
    except ValueError:
        raise Stop(parsed.kind + '_tool_' + name + '_json')
    require(type(value) is dict, parsed.kind + '_tool_' + name + '_json')
    return int(rc), value


REPORT_KEYS = {'sha256', 'size', 'mode', 'uid', 'gid', 'nlink'}


def decode_report(parsed: Parsed, with_bytes: List[str], hash_only: List[str]) -> Dict[str, Tuple[dict, Optional[bytes]]]:
    try:
        report = json.loads(parsed.one('report', 'report')[0])
    except ValueError:
        raise Stop(parsed.kind + '_report_json')
    require(type(report) is dict and set(report) == set(with_bytes) | set(hash_only), parsed.kind + '_report_names')
    out = {}
    for name, entry in report.items():
        want = REPORT_KEYS | ({'b64'} if name in with_bytes else set())
        require(type(entry) is dict and set(entry) == want, parsed.kind + '_report_keys')
        require(type(entry['sha256']) is str and HEX64.fullmatch(entry['sha256']) is not None, parsed.kind + '_report_sha')
        raw = None
        if name in with_bytes:
            require(type(entry['b64']) is str, parsed.kind + '_report_b64')
            raw = b64strict(entry['b64'], parsed.kind + '_report')
            require(hashlib.sha256(raw).hexdigest() == entry['sha256'] and len(raw) == entry['size'],
                    parsed.kind + '_transfer_hash', name)
        out[name] = (entry, raw)
    return out


# --------------------------------------------------------------------------
# Check lists.
# --------------------------------------------------------------------------

def endpoint_host_checks(pins: Pins, layout: Layout, manifest_raw: bytes) -> List[dict]:
    d = layout.endpoint_dir
    return [
        {'t': 'text', 'id': 'machine', 'path': '/etc/machine-id', 'want': pins.endpoint_machine_id},
        {'t': 'manifest', 'id': 'manifest', 'dir': d + '/pkg', 'manifest_b64': base64.b64encode(manifest_raw).decode(),
         'manifest_sha256': pins.manifest_sha256, 'count': pins.manifest_entries},
        {'t': 'nopycache', 'id': 'pycache', 'path': d},
        {'t': 'unit', 'id': 'service', 'name': pins.endpoint_unit,
         'props': {'ActiveState': 'active', 'SubState': 'running', 'MainPID': str(pins.endpoint_pid), 'NRestarts': '0'}},
        {'t': 'start_ticks', 'id': 'start_ticks', 'pid': pins.endpoint_pid, 'want': pins.endpoint_start_ticks},
        {'t': 'entries', 'id': 'transitions', 'path': layout.transitions_dir, 'want': list(pins.transitions)},
        {'t': 'absent', 'id': 'target_exists', 'path': layout.transitions_dir + '/' + pins.archive_target},
    ]


def lab02_pin_checks(pins: Pins, layout: Layout) -> List[dict]:
    w = layout.lab02_workdir
    return [
        {'t': 'text', 'id': 'boot', 'path': '/proc/sys/kernel/random/boot_id', 'want': pins.lab02_boot_id},
        {'t': 'manifest', 'id': 'manifest', 'dir': w + '/pkg', 'manifest_path': w + '/package-manifest.sha256',
         'manifest_sha256': pins.manifest_sha256, 'count': pins.manifest_entries},
        {'t': 'nopycache', 'id': 'pycache', 'path': w},
        {'t': 'file', 'id': 'cp_observe_hash', 'path': w + '/d03-cp-observe', 'sha256': pins.cp_observe_sha256},
        {'t': 'file', 'id': 'validator_hash', 'path': w + '/failed-network-terminal', 'sha256': pins.validator_sha256},
        {'t': 'file', 'id': 'report_hash', 'path': w + '/result.json', 'sha256': pins.report_sha256},
        {'t': 'file', 'id': 'typed_receipts_hash', 'path': w + '/typed-receipts.json', 'sha256': pins.typed_receipts_sha256},
        {'t': 'file', 'id': 'receipts_hash', 'path': layout.lab02_receipts, 'sha256': pins.receipts_sha256},
    ]


def window_files_checks(path: str, files: List[Tuple[str, str, int]], dir_mode: int, prefix: str) -> List[dict]:
    checks = [{'t': 'dir', 'id': prefix + '_dir', 'path': path, 'mode': dir_mode},
              {'t': 'entries', 'id': prefix + '_entries', 'path': path, 'want': [n for n, _, _ in files]}]
    for name, sha, mode in files:
        checks.append({'t': 'file', 'id': prefix + '_' + name.split('.')[0], 'path': path + '/' + name,
                       'sha256': sha, 'mode': mode, 'owner': True, 'nlink': 1})
    return checks


# --------------------------------------------------------------------------
# Transport. Tests substitute `ssh` on PATH and a fake QGA runner.
# --------------------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class Config:
    record_dir: str
    tools_dir: str
    parent_observe: str
    qga_runner: str
    endpoint_ssh: str
    operator_python: str
    host_python: str
    lab02_outdir: str
    report_copy: Optional[str] = None
    phase2b_window: Optional[str] = None


class Transport:
    def __init__(self, cfg: Config):
        require(SSH_ALIAS.fullmatch(cfg.endpoint_ssh) is not None, 'bad_ssh_alias')
        self.cfg = cfg
        self.calls: List[Tuple[str, str]] = []
        self.archive_dispatched = False

    def endpoint(self, script: str, timeout: Optional[float] = 900, archive: bool = False) -> Result:
        if archive:
            require(not self.archive_dispatched, 'archive_already_dispatched')
            self.archive_dispatched = True
        self.calls.append(('endpoint', script))
        argv = ['ssh', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', self.cfg.endpoint_ssh, 'bash -s']
        try:
            r = subprocess.run(argv, input=script.encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
        except subprocess.TimeoutExpired:
            return Result(124, '', 'timeout')
        return Result(r.returncode, r.stdout.decode('utf-8', 'replace'), r.stderr.decode('utf-8', 'replace'))

    def lab02(self, script: str, evidence_dir: str) -> Result:
        self.calls.append(('lab02', script))
        require(len(script.encode()) <= LAB02_PAYLOAD_LIMIT, 'lab02_payload_too_large')
        require(not os.path.lexists(evidence_dir), 'lab02_evidence_exists')
        try:
            r = subprocess.run([self.cfg.host_python, self.cfg.qga_runner, evidence_dir], input=script.encode(),
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=900)
        except subprocess.TimeoutExpired:
            return Result(124, '', 'timeout')
        text, etext = (read_text(os.path.join(evidence_dir, n)) for n in ('output.txt', 'stderr.txt'))
        return Result(r.returncode, text, etext + r.stderr.decode('utf-8', 'replace'))

    def local(self, argv: List[str]) -> Result:
        self.calls.append(('local', ' '.join(argv)))
        r = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=900)
        return Result(r.returncode, r.stdout.decode('utf-8', 'replace'), r.stderr.decode('utf-8', 'replace'))

    def now(self) -> datetime:
        return datetime.now(timezone.utc)


# --------------------------------------------------------------------------
# Operator-side helpers.
# --------------------------------------------------------------------------

def read_text(path: str) -> str:
    if not os.path.isfile(path):
        return ''
    with open(path, 'rb') as f:
        return f.read().decode('utf-8', 'replace')


def sha256_file(path: str) -> str:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as f:
        require(stat.S_ISREG(os.fstat(f.fileno()).st_mode), 'not_regular', path)
        return hashlib.sha256(f.read()).hexdigest()


def read_file(path: str) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as f:
        require(stat.S_ISREG(os.fstat(f.fileno()).st_mode), 'not_regular', path)
        return f.read()


class Recorder:
    """A new owner-only directory. Every file in it is an exclusive create."""

    def __init__(self, path: str):
        require(os.path.isabs(path), 'record_dir_relative')
        require(not os.path.lexists(path), 'record_dir_exists', path)
        os.mkdir(path, 0o700)
        self.dir = path

    def path(self, name: str) -> str:
        require(NAME.fullmatch(name) is not None, 'bad_name', name)
        return os.path.join(self.dir, name)

    def write(self, name: str, data, mode: int = 0o600) -> str:
        path = self.path(name)
        raw = data.encode() if isinstance(data, str) else data
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
        with os.fdopen(fd, 'wb') as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(path, mode)
        return path

    def subdir(self, name: str) -> str:
        path = self.path(name)
        os.mkdir(path, 0o700)
        return path


def say(line: str):
    print(line, flush=True)


def mark(name: str, now: Optional[datetime] = None):
    say('MARK %s %s' % (name, (now or datetime.now(timezone.utc)).isoformat(timespec='microseconds')))


def ts(value) -> datetime:
    require(type(value) is str, 'time_type')
    t = datetime.fromisoformat(value.replace('Z', '+00:00'))
    require(t.tzinfo is not None, 'time_zone')
    return t


def local_checks(cfg: Config, pins: Pins, extra: List[dict]) -> bytes:
    """Run the same helper locally on the operator's tools. Returns the verified manifest bytes."""
    manifest = os.path.join(cfg.tools_dir, 'package-manifest.sha256')
    checks = [
        {'t': 'manifest', 'id': 'local_manifest', 'dir': os.path.join(cfg.tools_dir, 'pkg'), 'manifest_path': manifest,
         'manifest_sha256': pins.manifest_sha256, 'count': pins.manifest_entries},
        {'t': 'nopycache', 'id': 'local_pycache', 'path': cfg.tools_dir},
        {'t': 'file', 'id': 'parent_observe_hash', 'path': cfg.parent_observe, 'sha256': pins.parent_observe_sha256},
        {'t': 'file', 'id': 'qga_runner_hash', 'path': cfg.qga_runner, 'sha256': pins.qga_runner_sha256},
    ] + extra
    helper = render_helper('', (os.getuid(), os.getgid()), 'systemctl')
    r = subprocess.run([sys.executable, '-I', '-c', helper, 'check', b64json({'label': 'local', 'checks': checks})],
                       stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=300)
    parsed = parse_payload(Result(r.returncode, r.stdout.decode('utf-8', 'replace') + 'PAYLOAD_OK local\n'), 'local')
    # PAYLOAD_OK is synthetic here, so the helper's own CHECK_OK line is the proof that the checks ran.
    require(parsed.items['check'] == [('local',)], 'local_check_ok')
    raw = read_file(manifest)
    require(hashlib.sha256(raw).hexdigest() == pins.manifest_sha256, 'local_manifest_file')
    return raw


def copy_in(rec: Recorder, source: str, name: str, sha: str) -> str:
    raw = read_file(source)
    require(hashlib.sha256(raw).hexdigest() == sha, name.split('.')[0] + '_hash')
    path = rec.write(name, raw, 0o400)
    require(sha256_file(path) == sha, name.split('.')[0] + '_hash')
    return path


def one_json_line(text: str, code: str) -> dict:
    require(text.endswith('\n') and text.count('\n') == 1, code + '_stdout')
    try:
        value = json.loads(text)
    except ValueError:
        raise Stop(code + '_stdout')
    require(type(value) is dict, code + '_stdout')
    return value


# --------------------------------------------------------------------------
# Gates (local, read-only). Each returns only if every condition holds.
# --------------------------------------------------------------------------

ABSENCE = {'controller_exited', 'all_owned_lineages_absent', 'owned_cgroups_absent', 'owned_namespaces_absent',
           'services_absent', 'install_paths_absent', 'account_absent', 'forwarding_removed', 'parent_baseline_preserved'}


def _gate(mode: str, conditions: List[Tuple[str, object]]):
    fails = []
    for name, fn in conditions:
        try:
            ok = fn()
        except (KeyError, TypeError, ValueError, AttributeError, IndexError):
            ok = False
        if ok is not True:
            fails.append(name)
    if fails:
        raise Stop('gate_' + mode, ' '.join(fails))
    say('GATE_OK ' + mode)


def str_ts(value) -> datetime:
    """ts() for a gate condition: a non-string or zone-less time fails the condition instead of stopping outside the gate."""
    if type(value) is not str:
        raise TypeError('time_type')
    t = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if t.tzinfo is None:
        raise ValueError('time_zone')
    return t


def gate_lab02(pins: Pins, raw: Dict[str, bytes], op: dict, cp_obs: dict):
    """cp_obs is the d03-cp-observe summary; its observed_at is the CP snapshot's own."""
    a, o, t, cp = (json.loads(raw[n]) for n in ('absence-observation.json', 'observation.json', 'terminal.json', 'cp-acceptance.json'))
    fs = lambda: a['filesystem_61002']
    residue = sorted(pins.residue)
    _gate('lab02', [
        ('operator', lambda: op['parent_baseline_preserved'] is True and op['operator_pids_absent'] == {k: True for k in pins.operator_pids}),
        ('operator_baseline', lambda: op['parent_baseline_sha256'] == pins.parent_baseline_sha256),
        ('absence_host', lambda: a['vm_boot_id'] == pins.lab02_boot_id and a['vm_uuid'] == pins.lab02_vm_uuid and a['hostname'] == pins.lab02_hostname),
        ('absence_derived', lambda: set(a['derived']) == ABSENCE - {'parent_baseline_preserved'} and all(v is True for v in a['derived'].values())),
        ('residue', lambda: sorted(a['residual_dangling_gid_paths']) == residue and sorted(x['path'] for x in fs()['residual']) == residue and fs()['residual_count'] == len(residue)),
        ('residue_owner', lambda: all(x['uid'] == 0 and x['gid'] == 61002 for x in fs()['residual'])),
        ('scan_violation_or_unreadable', lambda: fs()['violation_count'] == 0 and fs()['violations'] == [] and fs()['unreadable'] == []),
        ('anchors', lambda: len(fs()['anchors']) == 4 and all(v == {'gid': 0, 'kind': 'dir', 'mode': 448, 'uid': 0} for v in fs()['anchors'].values())),
        ('install_paths', lambda: a['install_paths'] == {'mounts': [], 'present': []}),
        ('processes', lambda: all(v is False for v in a['processes']['named_pids_present'].values()) and a['processes']['flagged_count'] == 0),
        ('account', lambda: a['account']['match_count'] == 0 and not any(a['account']['resolves'].values())),
        ('namespaces', lambda: a['namespaces'] == {'links': ['enp1s0', 'lo'], 'netns_entries': []}),
        ('services', lambda: a['services']['unit_paths_count'] == 0 and all(v['LoadState'] == 'not-found' and v['ActiveState'] == 'inactive' and v['MainPID'] == '0' for v in a['services']['show'].values())),
        ('cgroups', lambda: a['cgroups']['owned_present'] == [] and a['cgroups']['owned_by_id_count'] == 0 and a['cgroups']['vmm_named_count'] == 0),
        ('observation_absence', lambda: set(o['absence']) == ABSENCE | {'observation_sha256', 'installation_plan_sha256', 'controller_qga_pid'} and all(o['absence'][k] is True for k in ABSENCE)),
        ('observation_binds_absence', lambda: o['absence']['observation_sha256'] == hashlib.sha256(raw['absence-observation.json']).hexdigest()),
        ('observation_host', lambda: o['vm_boot_id'] == pins.lab02_boot_id and o['vm_uuid'] == pins.lab02_vm_uuid),
        ('terminal_equals_observation', lambda: t['absence'] == o['absence'] and t['cp_acceptance'] == o['cp_acceptance'] == cp and t['observed_at'] == o['observed_at']),
        ('cp', lambda: cp['primary_deleted'] is True and cp['peer_deleted'] is True and cp['remaining_machine_holds'] == 0 and cp['remaining_checkpoint_holds'] == 0),
        ('terminal_pins', lambda: t['validator_sha256'] == pins.validator_sha256 and t['receipt_input_sha256'] == pins.receipts_sha256),
        ('terminal_report', lambda: t['report_sha256'] == pins.report_sha256),
        # The CP database is on lab02's loopback, so its snapshot time and the absence observation share
        # lab02's clock, and the payload runs the CP observer first: a later CP time is not a real snapshot time.
        ('cp_observed_at', lambda: str_ts(cp_obs['observed_at']) <= str_ts(a['observed_at'])),
        ('terminal_observed_at_is_earliest', lambda: str_ts(t['observed_at']) == min(
            str_ts(op['parent_observed_at']), str_ts(op['observed_at']), str_ts(a['observed_at']), str_ts(cp_obs['observed_at']))),
    ])


def gate_endpoint(pins: Pins, e: dict):
    want = dict(binary_sha256=pins.endpoint_binary_sha256, journal_authenticated=True, journal_sha256=pins.endpoint_journal_sha256,
                lock_binding_verified=True, machine_id=pins.endpoint_machine_id, run_id=pins.run_id,
                scope='failed_endpoint_readonly_observation', sequence=pins.endpoint_sequence, service_active=True,
                service_pid=pins.endpoint_pid, service_start_ticks=pins.endpoint_start_ticks,
                state_entries=['owner.lock', 'state.json'], unit_sha256=pins.endpoint_unit_sha256)
    conditions = [('endpoint_' + k, (lambda k=k, v=v: e[k] == v and type(e[k]) is type(v))) for k, v in sorted(want.items())]
    conditions.append(('endpoint_observed_at', lambda: ts(e['observed_at']) is not None))
    _gate('endpoint', conditions)


def gate_plan(pins: Pins, p: dict, terminal_raw: bytes, endpoint_raw: bytes):
    _gate('plan', [
        ('plan_flags', lambda: p['execution_allowed'] is False and p['requires_separate_execution_review'] is True and p['credential_generated'] is False and p['new_run_id'] is None),
        ('plan_binds_fresh', lambda: p['terminal_evidence_sha256'] == hashlib.sha256(terminal_raw).hexdigest() and p['endpoint_evidence_sha256'] == hashlib.sha256(endpoint_raw).hexdigest()),
        ('plan_endpoint', lambda: p['endpoint'] == json.loads(endpoint_raw)),
        ('plan_archive', lambda: p['archive'] == '/var/lib/agents-cloud-endpoint-transitions/' + pins.archive_target),
    ])


def gate_times(pins: Pins, t: dict, e: dict, op: dict, a: dict, cp_obs: dict, now: datetime) -> float:
    t0 = ts(t['observed_at'])
    obs = {'parent': ts(op['parent_observed_at']), 'operator': ts(op['observed_at']),
           'absence': ts(a['observed_at']), 'cp': ts(cp_obs['observed_at']), 'endpoint': ts(e['observed_at'])}
    for k, v in obs.items():
        say('offset_%s %.3f' % (k, (v - t0).total_seconds()))
    elapsed = (now - t0).total_seconds()
    say('elapsed_now %.3f' % elapsed)
    _gate('times', [
        ('earliest', lambda: all(t0 <= v for v in obs.values())),
        ('elapsed_over_local_budget', lambda: 0 <= elapsed <= pins.local_budget_s),
    ])
    return elapsed


# --------------------------------------------------------------------------
# Payloads.
# --------------------------------------------------------------------------

def lab02_outdir(layout: Layout, name: str) -> str:
    require(re.fullmatch(r'archive-window-[0-9]{1,3}', name) is not None, 'bad_lab02_outdir', name)
    return layout.lab02_workdir + '/' + name


def lab02_precheck_payload(pins: Pins, layout: Layout, outdir_name: str) -> str:
    o = lab02_outdir(layout, outdir_name)
    s = Payload('lab02_precheck', layout.lab02_root, layout)
    checks = lab02_pin_checks(pins, layout)
    for unit in layout.lab02_units:
        checks.append({'t': 'unit', 'id': 'unit_' + re.sub('[^a-z0-9]', '_', unit), 'name': unit,
                       'props': {'LoadState': 'not-found', 'ActiveState': 'inactive'}})
    for i, path in enumerate(layout.lab02_install_paths):
        checks.append({'t': 'absent', 'id': 'install_path_%d' % i, 'path': path})
    checks.append({'t': 'account_absent', 'id': 'account', 'name': layout.lab02_account})
    checks.append({'t': 'one_of', 'id': 'lab02_outdir', 'alternatives': [
        {'name': 'absent', 'checks': [{'t': 'absent', 'id': 'a', 'path': o}]},
        {'name': 'empty', 'checks': [{'t': 'dir', 'id': 'd', 'path': o, 'mode': 0o700},
                                     {'t': 'entries', 'id': 'e', 'path': o, 'want': []}]}]})
    s.check('lab02_precheck', checks)
    return s.text()


def endpoint_precheck_payload(pins: Pins, layout: Layout, manifest_raw: bytes) -> str:
    s = Payload('endpoint_precheck', layout.endpoint_root, layout)
    checks = endpoint_host_checks(pins, layout, manifest_raw)
    staged = [('result.json', pins.report_sha256, 0o400)]
    checks.append({'t': 'one_of', 'id': 'archive_window', 'alternatives': [
        {'name': 'absent', 'checks': [{'t': 'absent', 'id': 'a', 'path': layout.window}]},
        {'name': 'staged', 'checks': window_files_checks(layout.window, staged, 0o700, 'w')},
        {'name': 'attempt1_stale', 'checks': window_files_checks(layout.window, list(pins.attempt1), 0o700, 'w')}]})
    preserved = [(n, h, 0o400) for n, h, _ in pins.attempt1]
    checks.append({'t': 'one_of', 'id': 'attempt1', 'alternatives': [
        {'name': 'absent', 'checks': [{'t': 'absent', 'id': 'a', 'path': layout.attempt1}]},
        {'name': 'preserved', 'checks': window_files_checks(layout.attempt1, preserved, 0o500, 'p')}]})
    s.check('endpoint_precheck', checks)
    return s.text()


def endpoint_restage_payload(pins: Pins, layout: Layout, manifest_raw: bytes, report_raw: bytes) -> str:
    s = Payload('restage_endpoint', layout.endpoint_root, layout)
    s.mark('restage_start')
    pre = endpoint_host_checks(pins, layout, manifest_raw)
    pre.append({'t': 'absent', 'id': 'attempt1_exists', 'path': layout.attempt1})
    pre += window_files_checks(layout.window, list(pins.attempt1), 0o700, 'stale')
    s.check('restage_pre', pre)
    s.call('rename', {'src': layout.window, 'dst': layout.attempt1}, 'restage_rename')
    items = [{'path': layout.attempt1 + '/' + n, 'mode': 0o400} for n, _, _ in pins.attempt1]
    s.call('chmod', {'items': items + [{'path': layout.attempt1, 'mode': 0o500}]}, 'restage_read_only')
    preserved = [(n, h, 0o400) for n, h, _ in pins.attempt1]
    s.check('restage_preserved', window_files_checks(layout.attempt1, preserved, 0o500, 'preserved'))
    s.call('mkdir', {'path': layout.window, 'mode': 0o700}, 'restage_mkdir')
    s.call('put', {'dir': layout.window, 'name': 'result.json', 'mode': 0o400, 'entries_before': [],
                   'sha256': pins.report_sha256}, 'restage_report', base64.b64encode(report_raw).decode())
    s.check('restage_post', window_files_checks(layout.window, [('result.json', pins.report_sha256, 0o400)], 0o700, 'fresh'))
    s.mark('restage_done')
    return s.text()


def lab02_restage_payload(pins: Pins, layout: Layout, outdir_name: str, create: bool) -> str:
    o = lab02_outdir(layout, outdir_name)
    s = Payload('restage_lab02' if create else 'restage_lab02_pre', layout.lab02_root, layout)
    s.check('restage_lab02_pre', [
        {'t': 'text', 'id': 'boot', 'path': '/proc/sys/kernel/random/boot_id', 'want': pins.lab02_boot_id},
        {'t': 'absent', 'id': 'lab02_outdir_exists', 'path': o}])
    if create:
        s.call('mkdir', {'path': o, 'mode': 0o700}, 'restage_lab02_mkdir')
    return s.text()


def lab02_window_payload(pins: Pins, layout: Layout, outdir_name: str, op_raw: bytes) -> str:
    w, r, o = layout.lab02_workdir, layout.lab02_receipts, lab02_outdir(layout, outdir_name)
    s = Payload('lab02_window', layout.lab02_root, layout)
    P = s.path
    s.mark('lab02_start')
    s.check('lab02_pins', lab02_pin_checks(pins, layout) + [
        {'t': 'dir', 'id': 'outdir', 'path': o, 'mode': 0o700},
        {'t': 'entries', 'id': 'outdir_not_empty', 'path': o, 'want': []}])
    s.call('put', {'dir': o, 'name': 'operator-observation.json', 'mode': 0o600, 'entries_before': [],
                   'sha256': hashlib.sha256(op_raw).hexdigest()}, 'operator_stage', base64.b64encode(op_raw).decode())
    s.mark('cp')
    s.tool('cp', [P(w + '/d03-cp-observe'), '--database-url-file', P(layout.lab02_dsn_file),
                  '--typed-receipts', P(w + '/typed-receipts.json'), '--output-dir', P(o + '/cp-window')],
           stderr=o + '/cp-window.stderr')
    s.mark('observe')
    s.tool('observe', ['python3', '-B', P(w + '/pkg/observe_network_d03_absence.py'), 'observe',
                       '--output', P(o + '/absence-observation.json')])
    s.mark('observation')
    s.tool('observation', ['python3', '-B', P(w + '/pkg/observe_network_d03_absence.py'), 'observation',
                           '--report', P(w + '/result.json'), '--absence-observation', P(o + '/absence-observation.json'),
                           '--operator-observation', P(o + '/operator-observation.json'),
                           '--cp-observation', P(o + '/cp-window/cp-observation.json'),
                           '--cp-acceptance', P(o + '/cp-window/cp-acceptance.json'), '--output', P(o + '/observation.json')])
    s.mark('collector')
    s.tool('collector', ['python3', '-B', P(w + '/pkg/collect_network_d03_terminal.py'), '--report', P(w + '/result.json'),
                         '--receipts', P(r), '--observation', P(o + '/observation.json'),
                         '--validator', P(w + '/failed-network-terminal'), '--validator-sha256', pins.validator_sha256,
                         '--output', P(o + '/terminal.json')], stderr=o + '/collector.stderr')
    s.mark('lab02_done')
    s.check('lab02_pins_end', lab02_pin_checks(pins, layout))
    files = [('terminal.json', 'terminal.json', True), ('absence-observation.json', 'absence-observation.json', True),
             ('observation.json', 'observation.json', True), ('cp-acceptance.json', 'cp-window/cp-acceptance.json', True),
             ('operator-observation.json', 'operator-observation.json', False),
             ('cp-observation.json', 'cp-window/cp-observation.json', False),
             ('cp-window.stderr', 'cp-window.stderr', False), ('collector.stderr', 'collector.stderr', False)]
    s.call('report', {'files': [{'name': n, 'path': o + '/' + rel, 'b64': b} for n, rel, b in files]}, 'report')
    s.sha256sum(o, ['terminal.json', 'absence-observation.json', 'observation.json', 'cp-window/cp-acceptance.json',
                    'operator-observation.json', 'cp-window/cp-observation.json'])
    return s.text()


def endpoint_window_payload(pins: Pins, layout: Layout, manifest_raw: bytes, terminal_raw: bytes) -> str:
    a = layout.window
    s = Payload('endpoint_window', layout.endpoint_root, layout)
    s.mark('endpoint_start')
    s.check('endpoint_pins', endpoint_host_checks(pins, layout, manifest_raw) +
            window_files_checks(a, [('result.json', pins.report_sha256, 0o400)], 0o700, 'staged'))
    s.call('put', {'dir': a, 'name': 'terminal.json', 'mode': 0o400, 'entries_before': ['result.json'],
                   'sha256': hashlib.sha256(terminal_raw).hexdigest()}, 'put_terminal', base64.b64encode(terminal_raw).decode())
    s.mark('endpoint_observer')
    s.tool('endpoint_observer', ['python3', '-B', s.path(layout.endpoint_dir + '/pkg/observe_network_d03_endpoint.py'),
                                 '--output', s.path(a + '/endpoint.json')])
    s.mark('endpoint_done')
    s.check('endpoint_pins_end', endpoint_host_checks(pins, layout, manifest_raw) + [
        {'t': 'entries', 'id': 'archive_window_entries', 'path': a, 'want': ['endpoint.json', 'result.json', 'terminal.json']},
        {'t': 'file', 'id': 'report_hash', 'path': a + '/result.json', 'sha256': pins.report_sha256, 'mode': 0o400, 'owner': True, 'nlink': 1}])
    s.call('report', {'files': [{'name': 'endpoint.json', 'path': a + '/endpoint.json', 'b64': True},
                                {'name': 'terminal.json', 'path': a + '/terminal.json', 'b64': False}]}, 'report')
    s.sha256sum(a, ['endpoint.json', 'terminal.json', 'result.json'])
    return s.text()


def archive_payload(pins: Pins, layout: Layout, manifest_raw: bytes, terminal_sha: str, endpoint_sha: str) -> str:
    require(HEX64.fullmatch(terminal_sha) is not None and HEX64.fullmatch(endpoint_sha) is not None, 'archive_render_hash')
    a = layout.window
    s = Payload('archive', layout.endpoint_root, layout, umask=False)
    files = [('endpoint.json', endpoint_sha, 0o600), ('result.json', pins.report_sha256, 0o400), ('terminal.json', terminal_sha, 0o400)]
    s.check('archive_precheck', endpoint_host_checks(pins, layout, manifest_raw) +
            window_files_checks(a, files, 0o700, 'archive_window') +
            [{'t': 'elapsed', 'id': 'timing_270', 'path': a + '/terminal.json', 'max': pins.remote_budget_s}])
    s.mark('archive_start')
    s.raw('echo ARCHIVE_STDOUT_BEGIN')
    s.raw(render_archive_command(layout).rstrip('\n'))
    s.raw('rc=$?')
    s.raw('echo; echo ARCHIVE_STDOUT_END')
    s.mark('archive_end')
    s.raw('echo "ARCHIVE_RC $rc"')
    s.raw('exit 0')
    return s.text(ok=False)


# --------------------------------------------------------------------------
# Subcommands.
# --------------------------------------------------------------------------

def print_marks(parsed: Parsed):
    for name, when in parsed.items['mark']:
        say('MARK %s %s' % (name, when))


def cmd_precheck(cfg: Config, pins: Pins, layout: Layout, tx: Transport) -> int:
    rec = Recorder(cfg.record_dir)
    manifest_raw = local_checks(cfg, pins, [])
    say('CHECK_OK local')
    script = lab02_precheck_payload(pins, layout, cfg.lab02_outdir)
    rec.write('lab02-precheck.sh', script)
    r = tx.lab02(script, rec.path('lab02-precheck-qga'))
    rec.write('lab02-precheck.out', r.out)
    parsed = parse_payload(r, 'lab02_precheck')
    for name, value in parsed.items['state']:
        say('STATE lab02 %s %s' % (name, value))
    script = endpoint_precheck_payload(pins, layout, manifest_raw)
    rec.write('endpoint-precheck.sh', script)
    r = tx.endpoint(script)
    rec.write('endpoint-precheck.out', r.out)
    parsed = parse_payload(r, 'endpoint_precheck')
    for name, value in parsed.items['state']:
        say('STATE endpoint %s %s' % (name, value))
    say('PRECHECK_OK')
    return 0


def cmd_restage(cfg: Config, pins: Pins, layout: Layout, tx: Transport) -> int:
    require(cfg.report_copy is not None, 'report_copy_required')
    rec = Recorder(cfg.record_dir)
    manifest_raw = local_checks(cfg, pins, [{'t': 'file', 'id': 'report_copy_hash', 'path': cfg.report_copy, 'sha256': pins.report_sha256}])
    report_raw = read_file(cfg.report_copy)
    require(hashlib.sha256(report_raw).hexdigest() == pins.report_sha256, 'report_copy_hash')
    # 1. Read-only: the new lab02 output directory must not exist yet.
    script = lab02_restage_payload(pins, layout, cfg.lab02_outdir, create=False)
    r = tx.lab02(script, rec.path('lab02-restage-pre-qga'))
    rec.write('lab02-restage-pre.out', r.out)
    parse_payload(r, 'restage_lab02_pre')
    # 2. Endpoint: verify the stale attempt-1 bytes, rename without replacing, freeze, restage.
    script = endpoint_restage_payload(pins, layout, manifest_raw, report_raw)
    r = tx.endpoint(script)
    rec.write('endpoint-restage.out', r.out)
    rec.write('endpoint-restage.err', r.err)
    parsed = parse_payload(r, 'restage_endpoint')
    print_marks(parsed)
    require(parsed.one('rename', 'rename') == ('archive-window', 'archive-window-attempt-1'), 'restage_rename_names')
    require(parsed.one('put', 'put') == ('result.json', pins.report_sha256), 'restage_report_hash')
    # 3. Lab02: the new empty output directory.
    script = lab02_restage_payload(pins, layout, cfg.lab02_outdir, create=True)
    r = tx.lab02(script, rec.path('lab02-restage-qga'))
    rec.write('lab02-restage.out', r.out)
    parsed = parse_payload(r, 'restage_lab02')
    require(parsed.one('mkdir', 'mkdir') == (cfg.lab02_outdir,), 'restage_lab02_name')
    say('RESTAGE_OK')
    return 0


def cmd_window(cfg: Config, pins: Pins, layout: Layout, tx: Transport) -> int:
    require(cfg.phase2b_window is not None, 'phase2b_window_required')
    rec = Recorder(cfg.record_dir)
    mark('driver_start')
    manifest_raw = local_checks(cfg, pins, [])
    pkg = os.path.join(cfg.tools_dir, 'pkg')
    baseline = copy_in(rec, os.path.join(cfg.phase2b_window, 'parent-baseline.json'), 'parent-baseline.json', pins.parent_baseline_sha256)
    report = copy_in(rec, os.path.join(cfg.phase2b_window, 'result.json'), 'result.json', pins.report_sha256)

    # 4.1 Parent observation and the operator check.
    mark('parent')
    parent_out = rec.path('parent-observation.json')
    r = tx.local([cfg.host_python, cfg.parent_observe, parent_out])
    require(r.rc == 0 and r.out == 'parent_observation_saved\n', 'parent_observe', str(r.rc))
    st = os.lstat(parent_out)
    require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and stat.S_IMODE(st.st_mode) == 0o600, 'parent_observation_file')
    mark('operator')
    op_out = rec.path('operator-observation.json')
    r = tx.local([cfg.operator_python, '-B', os.path.join(pkg, 'observe_network_d03_absence.py'), 'operator',
                  '--parent-baseline', baseline, '--parent-baseline-sha256', pins.parent_baseline_sha256,
                  '--parent-observation', parent_out, '--output', op_out])
    require(r.rc == 0, 'operator', str(r.rc))
    summary = one_json_line(r.out, 'operator')
    op_raw = read_file(op_out)
    require(summary.get('observed') is True and summary.get('preserved_and_absent') is True and summary.get('execution_allowed') is False
            and summary.get('operator_observation_sha256') == hashlib.sha256(op_raw).hexdigest(), 'operator_summary')
    op = json.loads(op_raw)

    # 4.2 Lab02: operator file, CP observation, absence, observation, collector.
    mark('lab02')
    script = lab02_window_payload(pins, layout, cfg.lab02_outdir, op_raw)
    rec.write('lab02-window.sh', script)
    r = tx.lab02(script, rec.path('lab02-window-qga'))
    rec.write('lab02-window.out', r.out)
    mark('lab02_returned')
    parsed = parse_payload(r, 'lab02_window')
    print_marks(parsed)
    _, cp = tool_output(parsed, 'cp')
    require(cp.get('accepted') is True and cp.get('execution_allowed') is False, 'cp_observe_summary')
    _, ob = tool_output(parsed, 'observe')
    require(ob.get('observed') is True and ob.get('lab02_absent') is True and ob.get('false_fields') == []
            and ob.get('residual_dangling_gid_paths') == len(pins.residue), 'observe_summary')
    _, asm = tool_output(parsed, 'observation')
    require(asm.get('assembled') is True and asm.get('execution_allowed') is False, 'observation_summary')
    _, col = tool_output(parsed, 'collector')
    require(col.get('assembled') is True and col.get('execution_allowed') is False, 'collector_summary')
    with_bytes = ['terminal.json', 'absence-observation.json', 'observation.json', 'cp-acceptance.json']
    rep = decode_report(parsed, with_bytes, ['operator-observation.json', 'cp-observation.json', 'cp-window.stderr', 'collector.stderr'])
    sums = {'terminal.json': 'terminal.json', 'absence-observation.json': 'absence-observation.json',
            'observation.json': 'observation.json', 'cp-acceptance.json': 'cp-window/cp-acceptance.json',
            'operator-observation.json': 'operator-observation.json', 'cp-observation.json': 'cp-window/cp-observation.json'}
    for name, line_name in sums.items():
        require(sha256sum_hash(parsed.lines, line_name) == rep[name][0]['sha256'], 'lab02_transfer_hash', name)
    raw_dir = rec.subdir('lab02-raw')
    raw = {}
    for name in with_bytes:
        path = os.path.join(raw_dir, name)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400)
        with os.fdopen(fd, 'wb') as f:
            f.write(rep[name][1])
        require(sha256_file(path) == rep[name][0]['sha256'], 'lab02_transfer_hash', name)
        raw[name] = rep[name][1]
    terminal_sha = rep['terminal.json'][0]['sha256']
    require(col.get('terminal_sha256') == terminal_sha, 'terminal_transfer_hash')
    require(ob.get('observation_sha256') == rep['absence-observation.json'][0]['sha256'], 'absence_transfer_hash')
    require(asm.get('observation_json_sha256') == rep['observation.json'][0]['sha256'], 'observation_transfer_hash')
    require(cp.get('observation_sha256') == rep['cp-observation.json'][0]['sha256'], 'cp_observation_hash')
    require(rep['operator-observation.json'][0]['sha256'] == hashlib.sha256(op_raw).hexdigest(), 'operator_stage_hash')
    term = rep['terminal.json'][0]
    require(term['mode'] == 0o400 and term['nlink'] == 1 and (term['uid'], term['gid']) == layout.owner, 'terminal_file')
    say('lab02_stderr_bytes cp %d collector %d' % (rep['cp-window.stderr'][0]['size'], rep['collector.stderr'][0]['size']))
    gate_lab02(pins, raw, op, cp)

    # 4.3 and 4.4 Endpoint: stage terminal.json, then the endpoint observer.
    mark('endpoint')
    terminal_raw = raw['terminal.json']
    script = endpoint_window_payload(pins, layout, manifest_raw, terminal_raw)
    rec.write('endpoint-window.sh', script)
    r = tx.endpoint(script)
    rec.write('endpoint-window.out', r.out)
    rec.write('endpoint-window.err', r.err)
    mark('endpoint_returned')
    parsed = parse_payload(r, 'endpoint_window')
    print_marks(parsed)
    require(parsed.one('put', 'put') == ('terminal.json', terminal_sha), 'put_terminal_hash')
    _, eo = tool_output(parsed, 'endpoint_observer')
    require(eo.get('observed') is True and eo.get('execution_allowed') is False and eo.get('sequence') == pins.endpoint_sequence, 'endpoint_observer_summary')
    rep = decode_report(parsed, ['endpoint.json'], ['terminal.json'])
    endpoint_sha = rep['endpoint.json'][0]['sha256']
    require(sha256sum_hash(parsed.lines, 'endpoint.json') == endpoint_sha, 'endpoint_transfer_hash')
    require(sha256sum_hash(parsed.lines, 'terminal.json') == terminal_sha == rep['terminal.json'][0]['sha256'], 'endpoint_terminal_hash')
    require(sha256sum_hash(parsed.lines, 'result.json') == pins.report_sha256, 'endpoint_report_hash')
    require(eo.get('endpoint_observation_sha256') == endpoint_sha, 'endpoint_observer_hash')
    end = rep['endpoint.json'][0]
    require(end['mode'] == 0o600 and end['nlink'] == 1 and (end['uid'], end['gid']) == layout.owner, 'endpoint_file')
    endpoint_raw = rep['endpoint.json'][1]
    endpoint_path = rec.write('endpoint.json', endpoint_raw, 0o400)
    require(sha256_file(endpoint_path) == endpoint_sha, 'endpoint_transfer_hash')
    e = json.loads(endpoint_raw)
    gate_endpoint(pins, e)

    # 4.5 The planner, for the record.
    mark('planner')
    plan_path = rec.path('plan.json')
    r = tx.local([cfg.operator_python, '-B', os.path.join(pkg, 'plan_network_d03_retirement.py'), '--report', report,
                  '--terminal-evidence', os.path.join(raw_dir, 'terminal.json'), '--endpoint-observation', endpoint_path,
                  '--output', plan_path])
    require(r.rc == 0, 'planner', str(r.rc))
    summary = one_json_line(r.out, 'planner')
    plan_raw = read_file(plan_path)
    require(summary.get('prepared_only') is True and summary.get('execution_allowed') is False
            and summary.get('plan_sha256') == hashlib.sha256(plan_raw).hexdigest(), 'planner_summary')
    gate_plan(pins, json.loads(plan_raw), terminal_raw, endpoint_raw)
    for name, data in [('parent-observation.json', read_file(parent_out)), ('operator-observation.json', op_raw),
                       ('terminal.json', terminal_raw), ('endpoint.json', endpoint_raw), ('plan.json', plan_raw)]:
        say('sha256 %s %s' % (hashlib.sha256(data).hexdigest(), name))

    # 5. The archive, exactly once.
    script = archive_payload(pins, layout, manifest_raw, terminal_sha, endpoint_sha)
    rec.write('archive-endpoint.sh', script)
    gate_times(pins, json.loads(terminal_raw), e, op, json.loads(raw['absence-observation.json']), cp, tx.now())
    rec.write('archive-dispatched', 'archive dispatched once\n', 0o400)
    mark('archive_dispatch')
    r = tx.endpoint(script, timeout=None, archive=True)
    mark('archive_returned')
    rec.write('archive-call.out', r.out)
    rec.write('archive-call.err', r.err)
    return interpret_archive(r)


def interpret_archive(r: Result) -> int:
    """Report the archive call. Remote lines are echoed with a 'remote ' prefix."""
    say('ssh_rc %d' % r.rc)
    lines = r.out.split('\n')
    if 'ARCHIVE_STDOUT_BEGIN' not in lines:
        for l in lines:
            if l:
                say('remote ' + l)
        stops = [l[5:] for l in lines if re.fullmatch(r'STOP [a-z0-9_]{1,64}', l)]
        if r.rc == 1 and stops and 'CHECK_OK archive_precheck' not in lines:
            raise Stop('archive_precheck', ' '.join(stops))
        say('ARCHIVE_OUTCOME_UNKNOWN: no archive marker and no clean precheck stop. Do not rerun.')
        return 4
    begin = lines.index('ARCHIVE_STDOUT_BEGIN')
    for l in lines[:begin]:
        if l:
            say('remote ' + l)
    tail = lines[begin + 1:]
    end = tail.index('ARCHIVE_STDOUT_END') if 'ARCHIVE_STDOUT_END' in tail else len(tail)
    say('ARCHIVE_STDOUT_BEGIN')
    say('\n'.join(tail[:end]))
    say('ARCHIVE_STDOUT_END')
    rcs = [l for l in tail[end:] if re.fullmatch(r'ARCHIVE_RC \d{1,3}', l)]
    for l in tail[end + 1:]:
        if l:
            say('remote ' + l)
    if r.rc == 0 and len(rcs) == 1 and rcs[0] == 'ARCHIVE_RC 0':
        say('ARCHIVE_DONE: record the receipt above in the phase 3 report.')
        return 0
    say('ARCHIVE_NOT_CONFIRMED: do not rerun. Read the durable phase read-only and stop for review.')
    return 4


def parse_args(argv: Optional[List[str]]):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='command', required=True)
    for name in ('precheck', 'restage', 'window'):
        p = sub.add_parser(name)
        p.add_argument('--record-dir', required=True, help='new private directory for this run (must not exist)')
        p.add_argument('--tools-dir', required=True, help='holds pkg/ and package-manifest.sha256')
        p.add_argument('--parent-observe', required=True)
        p.add_argument('--qga-runner', required=True)
        p.add_argument('--endpoint-ssh', default='agents-cloud-network-test')
        p.add_argument('--operator-python', required=True)
        p.add_argument('--host-python', default='python3', help='runs parent-observe.py and the QGA runner')
        p.add_argument('--lab02-outdir', required=True, help='e.g. archive-window-2')
        if name == 'restage':
            p.add_argument('--report-copy', required=True)
        if name == 'window':
            p.add_argument('--phase2b-window', required=True)
    a = ap.parse_args(argv)
    cfg = Config(record_dir=a.record_dir, tools_dir=a.tools_dir, parent_observe=a.parent_observe, qga_runner=a.qga_runner,
                 endpoint_ssh=a.endpoint_ssh, operator_python=a.operator_python, host_python=a.host_python,
                 lab02_outdir=a.lab02_outdir, report_copy=getattr(a, 'report_copy', None),
                 phase2b_window=getattr(a, 'phase2b_window', None))
    return a.command, cfg


COMMANDS = {'precheck': cmd_precheck, 'restage': cmd_restage, 'window': cmd_window}


class Interrupted(KeyboardInterrupt):
    """SIGTERM or SIGHUP, handled like Ctrl-C."""


def _interrupt(signum, frame):
    raise Interrupted()


def main(argv: Optional[List[str]] = None, pins: Pins = PRODUCTION_PINS, layout: Layout = PRODUCTION_LAYOUT,
         transport: Optional[Transport] = None) -> int:
    os.umask(0o077)
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, _interrupt)
    command, cfg = parse_args(argv)
    tx = None
    try:
        tx = transport or Transport(cfg)
        return COMMANDS[command](cfg, pins, layout, tx)
    except Stop as stop:
        # After dispatch, only a clean endpoint pre-check refusal proves the archive did not run.
        if tx is not None and tx.archive_dispatched and stop.code != 'archive_precheck':
            say('ARCHIVE_OUTCOME_UNKNOWN: %s after dispatch. Do not rerun.' % stop.code)
            return 4
        say('STOP %s%s (archive NOT run)' % (stop.code, ' [' + stop.detail + ']' if stop.detail else ''))
        return 1
    except KeyboardInterrupt:
        # Ctrl-C, SIGTERM or SIGHUP. After dispatch the remote archive may have run, or may be running.
        if tx is not None and tx.archive_dispatched:
            say('ARCHIVE_OUTCOME_UNKNOWN: interrupted after dispatch. Do not rerun.')
            return 4
        say('STOP interrupted (archive NOT run)')
        return 1
    except Exception as error:  # fail closed on anything unexpected
        if tx is not None and tx.archive_dispatched:
            say('ARCHIVE_OUTCOME_UNKNOWN: %s after dispatch. Do not rerun.' % type(error).__name__)
            return 4
        say('STOP internal_%s [%s] (archive NOT run)' % (re.sub('[^a-z0-9_]', '', type(error).__name__.lower()), str(error)[:200]))
        return 1


if __name__ == '__main__':
    sys.exit(main())
