#!/usr/bin/env python3
"""Mac-side LW12a tool: release-N pins for the payloads, and the drill record.

docs/runbooks/control-plane-dr-drill.md, "LW12a on release N". It never
connects to any host. Python 3.9+, standard library only; run with `python3 -I`.

  lw12_dr_record.py pins [--install-tool PATH]
      Prints RECOVERY_SHA256=... and CONTROL_PLANE_SHA256=... (release N's
      bin/control-plane-recovery and bin/control-plane, read from the release-N
      install tool's RELEASE_PINS without executing it) for `compose`. Refuses
      (exit 2) while either is `<pinned at merge>` or not a SHA-256: the
      mutating payloads cannot be composed until release N is pinned.

  lw12_dr_record.py evaluate EVIDENCE_DIR --key-custody onhost|offhost
                    (--objectives FILE | --objectives-undecided)
                    [--install-tool PATH] [--markdown OUT]
      Reads the payload outputs saved under EVIDENCE_DIR (names below), checks
      the drill's pass criteria and prints one JSON summary with the RPO and RTO
      measurements. --key-custody (H-KEY) and the objectives (D-05/D-06) are
      owner decisions with no default: one of --objectives FILE (JSON
      {"rpo_s": >0, "rto_s": >0, "decided_by": "<record>"}) or
      --objectives-undecided must be given. Undecided objectives are reported as
      "not judged"; nothing is assumed.

Evidence names (each holds the payload's JSON document; the last line that
starts with "{" is used). Every file under EVIDENCE_DIR, named here or not and
in any subdirectory (the QGA runner's per-call directories), is scanned for
credential-like text:
  observe-before.json        lw12-dr-observe.sh before the window (O.1)
  scratch-provision.json     lw12-dr-scratch-pg.sh MODE=provision (P.1)
  r<N>.json                  lw12-dr-restore.sh, one per run (R.2)
  observe-after-r<N>.json    lw12-dr-observe.sh after each run (R.3): the original's
                             control plane and backup timer active, its last
                             scheduled run successful
  key-bundle-r<N>.json       offhost only: custody-side verify-key-bundle output
  cleanup-r<N>.json          lw12-dr-cleanup.sh, one per run (C.1)
  scratch-destroy.json       lw12-dr-scratch-pg.sh MODE=destroy (C.3)
  observe-final.json         lw12-dr-observe.sh after cleanup (O.3)

Exit 0: the drill passes its criteria; 1: it does not (the summary says why);
2: refused (unpinned release, a missing or malformed input).
"""
import argparse
import ast
import json
import math
from datetime import datetime
from decimal import Decimal
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
INSTALL_TOOL = HERE.parent / 'release_n_lab02_install.py'
PLACEHOLDER = '<pinned at merge>'
HEX64 = re.compile(r'^[0-9a-f]{64}$')
RUN_FILE = re.compile(r'^r([1-9])\.json$')
PROBES = ('impersonating_origin', 'wrong_execution_key', 'source_keys', 'tampered_receipt', 'missing_receipt', 'changed_receipt')
RECEIPT_REASON = 'control plane failed: restored installation receipt is missing, incomplete or does not match configuration'
KEY_REASON = ("control plane failed: restored installation keys are missing, do not match the restored metadata, "
              "or are the source installation's keys")
REQUIRED_CHECKS = {'served', 'snapshot_before_t0', 'receipt_complete_fenced', 'fresh_keys', 'verify_restore_dropped',
                   'marker_absent_in_target', 'marker_on_original_after_snapshot', 'older_data_present', 'fencing_complete',
                   'publications_restorable', 'target_stopped', 'startup_refusals_all_refused'}
RTO_PARTS = ('copy', 'unseal', 'key_bundle_check', 'verify_restore', 'provision_target', 'restore', 'startup')
# Completed fenced path in internal/cprecovery/restore.go.
RESTORE_STAGES = ('verify_backup', 'target_configuration', 'keys', 'artifacts', 'target_preflight',
                  'pg_restore', 'verify_and_fence', 'install_keys')
MIN_RUNS, MIN_ENTRIES = 3, 2
# Anything that looks like a credential, URL with credentials or key material.
SECRET = [re.compile(p) for p in (r'postgres(ql)?://', r'PRIVATE KEY', r'(?i)password', r'(?<![0-9a-f])[0-9a-f]{48}(?![0-9a-f])',
                                  r'(?i)secret_access_key|access_key_id', r'(?i)BEGIN [A-Z ]*KEY')]


class Refused(Exception):
    pass


def release_pins(tool):
    """RELEASE_PINS of the install tool, by parsing (never executing) it."""
    try:
        tree = ast.parse(Path(tool).read_text(encoding='utf-8'))
    except (OSError, SyntaxError) as e:
        raise Refused('install tool unreadable: %s' % e)
    names = {'PLACEHOLDER': PLACEHOLDER}
    pins = None
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
            if name == 'PLACEHOLDER' and isinstance(node.value, ast.Constant):
                names['PLACEHOLDER'] = node.value.value
            if name == 'RELEASE_PINS' and isinstance(node.value, ast.Dict):
                pins = {}
                for k, v in zip(node.value.keys, node.value.values):
                    if not isinstance(k, ast.Constant):
                        raise Refused('RELEASE_PINS has a computed key')
                    if isinstance(v, ast.Constant):
                        pins[k.value] = v.value
                    elif isinstance(v, ast.Name) and v.id in names:
                        pins[k.value] = names[v.id]
                    else:
                        raise Refused('RELEASE_PINS[%r] is not a literal' % k.value)
    if pins is None:
        raise Refused('RELEASE_PINS not found in %s' % tool)
    out = {}
    for key in ('bin/control-plane', 'bin/control-plane-recovery'):
        v = pins.get(key)
        if not isinstance(v, str) or not HEX64.match(v):
            raise Refused('release N %s is not pinned (%r): the mutating payloads refuse until it is' % (key, v))
        out[key] = v
    return out


def unique_fields(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError('duplicate evidence field')
    return obj


def load(path, *, custody=False):
    try:
        text = Path(path).read_text(encoding='utf-8')
    except OSError:
        raise Refused('missing evidence file %s' % path)
    # Custody files are direct, indented CLI output. Only the guest
    # runner wraps its compact result in transport diagnostics.
    payload = text
    if not custody:
        lines = [l for l in text.splitlines() if l.startswith('{')]
        if not lines:
            raise Refused('%s holds no JSON document' % path)
        payload = lines[-1]
    try:
        doc = json.loads(payload, object_pairs_hook=unique_fields)
    except ValueError:
        raise Refused('%s: invalid JSON evidence' % path)
    if not isinstance(doc, dict):
        raise Refused('%s: not a JSON object' % path)
    return doc, text


def exact_seconds(seconds):
    """Withhold a measurement if its JSON number would lose precision."""
    value = float(seconds)
    return value if Decimal(str(value)) == seconds else None


def duration_s(value):
    """Decode systemctl's RandomizedDelayUSec text at microsecond resolution."""
    # The observer emits printable property strings of at most 200 characters.
    if not isinstance(value, str) or len(value) > 200 or not value.strip():
        return None
    if value == '0':
        return 0.0
    units = {'us': 1, 'ms': 1000, 's': 10**6, 'sec': 10**6, 'min': 60*10**6, 'm': 60*10**6,
             'h': 3600*10**6, 'hr': 3600*10**6, 'd': 86400*10**6}
    total_us = 0
    for part in value.split():
        m = re.fullmatch(r'([0-9]{1,20}(?:\.[0-9]{1,6})?)([a-z]+)', part)
        if not m or m.group(2) not in units:
            return None
        us = Decimal(m.group(1)) * units[m.group(2)]
        if us != int(us):
            return None
        total_us += int(us)
        if total_us >= 2**64 - 1:  # UINT64_MAX denotes infinity.
            return None
    return exact_seconds(Decimal(total_us) / 10**6)


def schedule_interval_s(calendar):
    """Only a single daily UTC trigger has the supported fixed interval."""
    if not isinstance(calendar, str) or len(calendar) > 200:
        return None
    wrapped = re.fullmatch(r'\{ *(OnCalendar=[^;{}\r\n]+?)(?: *; *next_elapse=[^;={}\r\n]+)? *\}', calendar)
    trigger = wrapped.group(1) if wrapped else calendar
    daily = r'OnCalendar=\*-\*-\* (?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9] UTC'
    return 86400.0 if re.fullmatch(daily, trigger) else None


def backup_duration_s(status, schedule):
    """Match the successful ScheduleRun.Run sequence in internal/cprecovery/schedule.go."""
    stages = status.get('stages')
    encrypted, offsite = schedule.get('encrypted'), status.get('offsite')
    identity = schedule.get('custody_identity_configured')
    configured = schedule.get('offsite_configured')
    if not all(type(flag) is bool for flag in (encrypted, identity, configured)):
        return None
    if status.get('encrypted') is not encrypted or not isinstance(stages, list) or not isinstance(offsite, dict):
        return None
    names, total_ms = [], 0
    for stage in stages:
        ms = stage.get('duration_ms') if isinstance(stage, dict) else None
        if type(ms) is not int or not 0 <= ms < 2**63:
            return None
        names.append(stage.get('name'))
        total_ms += ms

    expected = ['configuration', 'backup', 'verify_files', 'verify_restore']
    if encrypted:
        expected.append('seal')
    expected.append('record')
    if identity:
        expected.append('key_identity')
    if configured:
        # The local backup can succeed even when a configured hook fails.
        if not encrypted or offsite.get('result') not in ('succeeded', 'failed', 'timed_out'):
            return None
        # copyAndRecheck also verifies the local seal after a hook error.
        expected.extend(('offsite', 'recheck_seal'))
    elif offsite.get('result') != 'not_configured':
        return None
    expected.append('retention')
    return exact_seconds(Decimal(total_ms) / 1000) if names == expected else None


def objectives_from(args):
    if args.objectives_undecided:
        return None
    try:
        o = json.loads(Path(args.objectives).read_text(encoding='utf-8'))
    except (OSError, ValueError):
        raise Refused('objectives file unreadable')
    if not isinstance(o, dict) or set(o) != {'rpo_s', 'rto_s', 'decided_by'}:
        raise Refused('objectives must be exactly {"rpo_s", "rto_s", "decided_by"}')
    for k in ('rpo_s', 'rto_s'):
        if isinstance(o[k], bool) or not isinstance(o[k], (int, float)) or o[k] <= 0 or (isinstance(o[k], float) and not math.isfinite(o[k])):
            raise Refused('objective %s must be a positive number of seconds' % k)
    if not isinstance(o['decided_by'], str) or not o['decided_by'].strip():
        raise Refused('objectives need decided_by (the owner decision record)')
    return o


def instant_ns(value):
    """RFC 3339, retaining the precision of PostgreSQL and Go timestamps."""
    match = re.fullmatch(r'([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})'
                         r'(?:\.([0-9]{1,9}))?(Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])', value)
    if not match:
        raise ValueError('invalid timestamp')
    stamp, fraction, zone = match.groups()
    parsed = datetime.fromisoformat(stamp + ('+00:00' if zone == 'Z' else zone))
    delta = parsed - datetime.fromisoformat('1970-01-01T00:00:00+00:00')
    return (delta.days * 86400 + delta.seconds) * 10**9 + int((fraction or '').ljust(9, '0'))


def milliseconds(value):
    if type(value) not in (int, float) or not 0 <= value < 10**12:
        raise ValueError('invalid duration')
    ms = Decimal(str(value)) * 1000
    if ms != int(ms):
        raise ValueError('sub-millisecond duration')
    return int(ms)


def verified_publications(volume, artifacts, state):
    """Match the manifest summary, fenced receipt and restored database."""
    counts = (volume.get('artifact_references'), artifacts.get('references'), artifacts.get('verified'),
              state.get('manifest_artifact_references'), state.get('restorable_publications'))
    # Match cprecovery's maxArtifactReferences and validReceiptCounts.
    if not all(type(n) is int and 0 <= n <= 100000 and n == counts[0] for n in counts):
        return False
    logical, duration = artifacts.get('logical_mib'), artifacts.get('duration_ms')
    return (all(type(n) is int and 0 <= n < 2**63 for n in (logical, duration))
            and (counts[0] != 0 or logical == 0))


def verified_bundle(bundle, result_field, manifest):
    # The pinned CLI returns the digest of the manifest it actually verified.
    keys = bundle.get('keys')
    return (bundle.get(result_field) == 'verified' and isinstance(manifest, str)
            and bundle.get('backup_manifest_sha256') == manifest and isinstance(keys, dict)
            and isinstance(keys.get('execution_signing_public_key'), str)
            and bool(keys['execution_signing_public_key'].strip())
            and isinstance(keys.get('node_ca_cert_sha256'), str)
            and HEX64.fullmatch(keys['node_ca_cert_sha256']) is not None)


def verified_refusals(probes):
    """A crash, unrelated startup error or missing probe is not a gate refusal."""
    if not isinstance(probes, dict) or set(probes) != set(PROBES):
        return False
    for name, result in probes.items():
        expected = KEY_REASON if name in ('wrong_execution_key', 'source_keys') else RECEIPT_REASON
        if (not isinstance(result, dict) or result.get('result') != 'refused'
                or type(result.get('exit')) is not int or result['exit'] != 1
                or result.get('reason') != expected):
            return False
    return True


def verified_before(entries, name, entry):
    """Match the restore to exactly one verified entry observed at O.1."""
    if not isinstance(entries, list) or not isinstance(name, str) or not re.fullmatch(r'cp-[0-9]{8}T[0-9]{6}Z', name):
        return False
    matches = [e for e in entries if isinstance(e, dict) and e.get('name') == name]
    if len(matches) != 1:
        return False
    observed = matches[0]
    digest = observed.get('manifest_sha256')
    try:
        return (observed.get('verified') is True
                and isinstance(digest, str) and HEX64.fullmatch(digest) is not None
                and entry.get('manifest_sha256') == digest
                and isinstance(observed.get('encrypted'), bool)
                and entry.get('encrypted') is observed['encrypted']
                and instant_ns(observed['snapshot_at']) == instant_ns(entry['snapshot_at']))
    except (KeyError, TypeError, ValueError):
        return False


def consistent_restore_clock(receipt, restore_ms):
    """The CLI receipt covers part of the outer restore call."""
    total = receipt.get('total_ms')
    stages = receipt.get('stages')
    # Go truncates monotonic milliseconds. Allow one millisecond at the
    # boundary with the wrapper's independently rounded wall clock.
    if type(total) is not int or not 0 <= total < 2**63 or total > restore_ms + 1:
        return False
    if not isinstance(stages, list) or len(stages) != len(RESTORE_STAGES):
        return False
    elapsed = 0
    for name, stage in zip(RESTORE_STAGES, stages):
        if not isinstance(stage, dict) or stage.get('name') != name:
            return False
        ms = stage.get('duration_ms')
        if type(ms) is not int or not 0 <= ms < 2**63:
            return False
        if name == 'artifacts':
            duration = receipt['artifacts']['duration_ms']
            if type(duration) is not int or not 0 <= duration <= ms:
                return False
        elapsed += ms
    # Non-overlapping Go stages all use the same monotonic clock.
    return elapsed <= total


def consistent_timing(run, key_custody):
    try:
        snapshot = instant_ns(run['entry_record']['snapshot_at'])
        if snapshot != instant_ns(run['receipt']['source_snapshot_at']):
            return False
        start = instant_ns(run['times_utc']['t0'])
        serving = instant_ns(run['times_utc']['t_serving'])
        durations = run['durations_s']
        rpo = milliseconds(run['rpo_s'])
        rto = milliseconds(durations['rto_total'])
        # The producer rounds each endpoint and elapsed duration separately.
        # At millisecond resolution the differences can be one tick apart.
        if not (snapshot < start < serving and rpo > 0 and rto > 0
                and abs(start - snapshot - rpo * 10**6) <= 10**6
                and abs(serving - start - rto * 10**6) <= 10**6):
            return False
        if not consistent_restore_clock(run['receipt'], milliseconds(durations['restore'])):
            return False
        parts = []
        for name in RTO_PARTS:
            value = durations[name]
            if name == 'key_bundle_check' and key_custody == 'offhost':
                if value is not None:
                    return False
            else:
                parts.append(milliseconds(value))
        # Non-overlapping steps can leave gaps. Each part and the total
        # can contribute half a millisecond of independent rounding error.
        return 2 * (sum(parts) - rto) <= len(parts) + 1
    except (KeyError, TypeError, ValueError):
        return False


def evaluate(evidence, key_custody, objectives, tool):
    pins = release_pins(tool)
    ev = Path(evidence)
    if not ev.is_dir():
        raise Refused('evidence directory missing')
    failures, texts = [], {}

    def need(cond, why):
        if not cond:
            failures.append(why)
        return bool(cond)

    def get(name, *, custody=False):
        doc, text = load(ev / name, custody=custody)
        texts[name] = text
        return doc

    before, final = get('observe-before.json'), get('observe-final.json')
    provision, destroy = get('scratch-provision.json'), get('scratch-destroy.json')
    run_files = sorted((int(RUN_FILE.match(p.name).group(1)), p.name) for p in ev.iterdir() if RUN_FILE.match(p.name))
    runs = [(n, get(name)) for n, name in run_files]
    window = before.get('run')

    def fields(value):
        return value if isinstance(value, dict) else {}

    def check_schedule(observation, when):
        units = fields(observation.get('units'))
        cp = fields(units.get('agents-cloud-control-plane.service'))
        timer = fields(units.get('agents-cloud-control-plane-backup.timer'))
        status = fields(observation.get('status'))
        healthy = need(cp.get('ActiveState') == 'active', 'original control plane not active ' + when)
        healthy &= need(timer.get('ActiveState') == 'active', 'backup timer not active ' + when)
        healthy &= need(status.get('success') is True, 'last scheduled backup did not succeed ' + when)
        duration = backup_duration_s(status, fields(observation.get('schedule')))
        healthy &= need(duration is not None, 'invalid scheduled backup stages ' + when)
        try:
            finished = instant_ns(status.get('finished_at'))
        except (ValueError, TypeError):
            failures.append('invalid status.json finished_at ' + when)
            finished = None
        return healthy and finished is not None, finished, duration

    before_ok, first_finish, backup_s = check_schedule(before, 'before the window')
    final_ok, last_finish, _ = check_schedule(final, 'after the window')
    schedule_ok = before_ok and final_ok
    if first_finish is not None and last_finish is not None:
        schedule_ok &= need(last_finish >= first_finish, 'status.json went backwards')

    schedule_ok &= need(isinstance(window, str) and re.fullmatch(r'lw12-20[0-9]{6}-[a-z0-9]{1,12}', window),
                        'observe-before has an invalid RUN')
    schedule_ok &= need(final.get('run') == window, 'observe-final has a missing or different RUN')
    schedule_ok &= need(before.get('observation') == 'complete', 'observe-before is not complete')
    schedule_ok &= need(final.get('observation') == 'complete', 'observe-final is not complete')
    schedule_ok &= need('scratch_cluster' in final and final['scratch_cluster'] is None,
                        'scratch cluster still listed or missing observation after the window')

    need(before.get('release_sha256', {}).get('control-plane') == pins['bin/control-plane']
         and before.get('release_sha256', {}).get('control-plane-recovery') == pins['bin/control-plane-recovery'],
         'installed release is not release N (observe-before)')
    need(provision.get('verdict') == 'provisioned' and provision.get('run') == window, 'scratch cluster not provisioned for this RUN')
    need((provision.get('role_attributes') or {}).get('super') is False, 'restore role is a superuser (OPS-09 needs a non-superuser)')

    per_run, entries = [], set()
    for n, r in runs:
        tag = 'r%d' % n
        rec = {'n': n, 'entry': r.get('entry'), 'verdict': r.get('verdict')}
        ok = need(r.get('run') == window and r.get('n') == n, '%s: RUN or N differs from the file name' % tag)
        ok &= need(r.get('verdict') == 'pass', '%s: verdict %r' % (tag, r.get('verdict')))
        ok &= need(r.get('key_custody') == key_custody, '%s: key custody %r, expected %r (H-KEY)' % (tag, r.get('key_custody'), key_custody))
        ok &= need(r.get('release_sha256') == {'control-plane': pins['bin/control-plane'],
                                               'control-plane-recovery': pins['bin/control-plane-recovery']},
                   '%s: binaries are not release N' % tag)
        checks = fields(r.get('checks'))
        required = REQUIRED_CHECKS | ({'key_bundle_verified'} if key_custody == 'onhost' else set())
        ok &= need(required.issubset(checks), '%s: incomplete restore checks' % tag)
        ok &= need(checks and all(v is True for v in checks.values()), '%s: a check failed: %s' % (
            tag, ','.join(sorted(k for k, v in checks.items() if v is not True)) or 'none recorded'))
        refusals = r.get('startup_refusals') or {}
        ok &= need(verified_refusals(refusals), '%s: not all six startup refusals held' % tag)
        rs = fields(r.get('restored_state'))
        ok &= need(rs.get('marker_rows_target') == 0 and rs.get('marker_after_snapshot_original') == 1,
                   '%s: marker not absent in the target or not on the original after the snapshot' % tag)
        ok &= need(rs.get('projects_missing_in_target') == 0 and (rs.get('projects_at_snapshot_original') or 0) >= 1,
                   '%s: older data missing' % tag)
        ok &= need(rs.get('nodes_not_revoked') == 0 and rs.get('unrevoked_sessions') == 0, '%s: fencing incomplete' % tag)
        receipt = fields(r.get('receipt'))
        digest = receipt.get('sha256')
        receipt_ok = need(receipt.get('mode') == 'fenced' and receipt.get('completed') is True
                          and receipt.get('keys_differ_from_source') is True and receipt.get('source_execution_key') == 'retained'
                          and isinstance(digest, str) and HEX64.fullmatch(digest),
                          '%s: receipt not a complete fenced restore with fresh keys' % tag)
        receipt_ok &= need(checks.get('receipt_bytes_match') is True and checks.get('startup_receipt_pinned') is True,
                           '%s: missing receipt comparison or startup pin' % tag)
        artifacts = fields(receipt.get('artifacts'))
        receipt_ok &= need(verified_publications(fields(r.get('volume')), artifacts, rs),
                           '%s: missing or inconsistent publication evidence' % tag)
        entry = r.get('entry_record') if isinstance(r.get('entry_record'), dict) else {}
        times = r.get('times_utc') if isinstance(r.get('times_utc'), dict) else {}
        manifest = entry.get('manifest_sha256')
        backup_ok = need(verified_before(before.get('entries'), r.get('entry'), entry),
                         '%s: expected one matching verified entry in observe-before' % tag)
        backup_ok &= need(receipt.get('backup_manifest_sha256') == manifest, '%s: receipt names another backup' % tag)
        backup_ok &= need(r.get('manifest_pin_sha256') == manifest, '%s: independent manifest pin differs' % tag)
        ok &= backup_ok and receipt_ok
        if key_custody == 'offhost':
            try:
                kb = get('key-bundle-r%d.json' % n, custody=True)
                ok &= need(verified_bundle(kb, 'key_bundle', manifest), '%s: custody-side key bundle not verified' % tag)
            except Refused as e:
                ok &= need(False, '%s: %s' % (tag, e))
        else:
            ok &= need(verified_bundle(fields(r.get('key_bundle')), 'result', manifest), '%s: key bundle not verified on host' % tag)
        try:
            c = get('cleanup-r%d.json' % n)
            receipt_ok &= need(c.get('receipt_sha256') == digest, '%s: cleanup receipt digest differs' % tag)
            ok &= receipt_ok
            ok &= need(c.get('verdict') == 'clean' and c.get('n') == n and c.get('run') == window, '%s: cleanup not clean' % tag)
        except Refused as e:
            receipt_ok = False
            ok &= need(False, '%s: %s' % (tag, e))
        try:
            oa = get('observe-after-r%d.json' % n)
            healthy, _, _ = check_schedule(oa, 'after ' + tag)
            healthy &= oa.get('observation') == 'complete' and oa.get('run') == window
            schedule_ok &= healthy
            ok &= need(healthy, '%s: the original or its backup schedule was not healthy after the run' % tag)
        except Refused as e:
            schedule_ok = False
            ok &= need(False, '%s: %s' % (tag, e))
        timing_ok = consistent_timing(r, key_custody)
        ok &= need(timing_ok, '%s: missing or inconsistent recovery timing' % tag)
        # A duration without a verified source cannot support a recovery objective.
        timing_ok &= backup_ok and receipt_ok
        d = r.get('durations_s') if timing_ok else {}
        rec.update({'pass': bool(ok), 'manifest_sha256': manifest, 'snapshot_at': entry.get('snapshot_at'),
                    't0': times.get('t0'), 't_serving': times.get('t_serving'),
                    'rpo_s': r.get('rpo_s') if timing_ok else None, 'rto_s': d.get('rto_total'), 'rto_split_s': {k: d.get(k) for k in RTO_PARTS},
                    'receipt_total_ms': receipt.get('total_ms'), 'receipt_stages': receipt.get('stages'),
                    'receipt_sha256': receipt.get('sha256'), 'volume': r.get('volume'),
                    'logical_mib': artifacts.get('logical_mib')})
        if ok and manifest:
            entries.add(manifest)
        per_run.append(rec)

    passed = [r for r in per_run if r['pass']]
    need(len(passed) >= MIN_RUNS, 'only %d passing runs; at least %d are required' % (len(passed), MIN_RUNS))
    need(len(entries) >= MIN_ENTRIES, 'passing runs used %d distinct entries; at least %d are required' % (len(entries), MIN_ENTRIES))
    need(destroy.get('verdict') == 'destroyed' and destroy.get('run') == window, 'scratch cluster not destroyed')
    for p in sorted(ev.rglob('*')):
        rel = p.relative_to(ev).as_posix()
        if p.is_file() and rel not in texts:
            try:
                texts[rel] = p.read_text(encoding='utf-8', errors='replace')
            except OSError:
                failures.append('%s: unreadable' % rel)
    for name, text in sorted(texts.items()):
        for rx in SECRET:
            if rx.search(text):
                failures.append('%s: matches the no-secrets pattern %s' % (name, rx.pattern))

    timer = fields(fields(before.get('units')).get('agents-cloud-control-plane-backup.timer'))
    interval = schedule_interval_s(timer.get('TimersCalendar'))
    delay = duration_s(timer.get('RandomizedDelayUSec'))
    worst = None
    if schedule_ok and interval is not None and delay is not None:
        # Preserve the delay down to the last microsecond at the objective boundary.
        worst = exact_seconds(Decimal(str(interval)) + Decimal(str(delay)) + Decimal(str(backup_s)))
    rpos = [r['rpo_s'] for r in passed if isinstance(r['rpo_s'], (int, float))]
    rtos = [r['rto_s'] for r in passed if isinstance(r['rto_s'], (int, float))]
    measured = {'drill_rpo_s': {'min': min(rpos), 'max': max(rpos)} if rpos else None,
                'schedule_worst_case_rpo_s': worst,
                'schedule_worst_case_rpo_basis': {'interval_s': interval, 'randomized_delay_s': delay, 'backup_duration_s': backup_s,
                                                  'calendar': timer.get('TimersCalendar')},
                'rto_s': {'min': min(rtos), 'max': max(rtos)} if rtos else None}
    if objectives is None:
        judged = {'status': 'not judged: RPO and RTO objectives are owner decisions (D-05/D-06, brief #3 and #7)'}
    elif not schedule_ok:
        judged = {'status': 'not judged: invalid backup schedule evidence'}
    elif not per_run or any(r['rto_s'] is None for r in per_run):
        judged = {'status': 'not judged: incomplete recovery timing'}
    elif failures:
        judged = {'status': 'not judged: incomplete recovery evidence'}
    else:
        judged = {'status': 'judged', 'decided_by': objectives['decided_by'], 'rpo_s': objectives['rpo_s'], 'rto_s': objectives['rto_s'],
                  'rpo_met': worst is not None and worst <= objectives['rpo_s'],
                  'rto_met': bool(rtos) and max(rtos) <= objectives['rto_s']}
    return {'tool': 'lw12_dr_record', 'version': 1, 'run': window, 'key_custody': key_custody,
            'release': pins, 'runs': per_run, 'distinct_entries': len(entries), 'measured': measured, 'objectives': judged,
            'failures': failures, 'drill': 'pass' if not failures else 'fail'}


def markdown(s):
    out = ['| Run | Entry | snapshot_at | t0 | t_serving | RPO (s) | RTO (s) | ' + ' | '.join(RTO_PARTS) + ' | Receipt total (ms) | Pass |',
           '|' + '---|' * (9 + len(RTO_PARTS))]
    for r in s['runs']:
        split = r.get('rto_split_s') or {}
        out.append('| r%d | `%s` | %s | %s | %s | %s | %s | %s | %s | %s |' % (
            r['n'], r.get('entry'), r.get('snapshot_at'), r.get('t0'), r.get('t_serving'), r.get('rpo_s'), r.get('rto_s'),
            ' | '.join(str(split.get(k)) for k in RTO_PARTS), r.get('receipt_total_ms'), 'yes' if r['pass'] else 'no'))
    m = s['measured']
    out += ['', 'Worst-case schedule RPO (s): %s (basis: %s)' % (m['schedule_worst_case_rpo_s'],
                                                                 json.dumps(m['schedule_worst_case_rpo_basis'], sort_keys=True)),
            'Objectives: %s' % s['objectives']['status'], 'Drill: %s' % s['drill']]
    out += ['- ' + f for f in s['failures']]
    return '\n'.join(out) + '\n'


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    sub = ap.add_subparsers(dest='cmd', required=True)
    p = sub.add_parser('pins')
    p.add_argument('--install-tool', default=str(INSTALL_TOOL))
    e = sub.add_parser('evaluate')
    e.add_argument('evidence')
    e.add_argument('--key-custody', choices=('onhost', 'offhost'), required=True)
    g = e.add_mutually_exclusive_group(required=True)
    g.add_argument('--objectives')
    g.add_argument('--objectives-undecided', action='store_true')
    e.add_argument('--install-tool', default=str(INSTALL_TOOL))
    e.add_argument('--markdown')
    args = ap.parse_args(argv)
    try:
        if args.cmd == 'pins':
            pins = release_pins(args.install_tool)
            print('RECOVERY_SHA256=%s' % pins['bin/control-plane-recovery'])
            print('CONTROL_PLANE_SHA256=%s' % pins['bin/control-plane'])
            return 0
        summary = evaluate(args.evidence, args.key_custody, objectives_from(args), args.install_tool)
    except Refused as e:
        print('refused: %s' % e, file=sys.stderr)
        return 2
    print(json.dumps(summary, indent=2, sort_keys=True))
    if args.markdown:
        Path(args.markdown).write_text(markdown(summary), encoding='utf-8')
    return 0 if summary['drill'] == 'pass' else 1


if __name__ == '__main__':
    sys.exit(main())
