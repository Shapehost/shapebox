#!/usr/bin/env python3
"""Release-N Android candidate and template steps (M6-S5; opt-in, never part of LW1's Linux path).

The audit's M6-S5 slice (docs/reports/m6-m7-exit-gate-audit-2026-11-30.md): an
Android candidate built with release N's guest agent and the pinned Android kernel,
and an Android artifact policy and template registered in the release-N
installation. Runbook: docs/runbooks/release-n-lab02-install-tooling.md, "Opt-in
Android steps (M6-S5)".

This is a sibling of the G-N1 tool, not a change to it. It imports that tool's
release pins (read-only) and its own Android pins below. release_n_build.py, the
install tool, its payloads, the Linux candidate and every M5 pin are unchanged.
Nothing here runs unless an operator calls it.

Subcommands, in order:
  plan-v4          Read-only: verify the disposable format 4 release
                   against the independently retained record hash, then
                   print the B.3a build commands. Runs the pinned Darwin verifier
                   by default. Select Linux amd64 explicitly with --linux-go.
  plan             Historical records only, read-only: from B.1's R/release-n-build.json, print the B.3a
                   host commands (input pins, build-android-rootfs.sh
                   --persistent-android with release N's guest agent, then
                   candidate-verify). Creates nothing.
  candidate-verify build host, read-only, root: the ten- or eleven-file candidate
                   contract of android_persistent_acceptance.validate_candidate,
                   the managed BusyBox row, release N's guest agent, and a candidate
                   other than every earlier one. Prints the pins block for the
                   Android pin PR.
  specs-v4         Offline: replay the approved Android service plan and
                   prepare three private registration specs. No dispatch.
  template-v4      Offline: repeat that review and bind a policy receipt
                   before preparing the isolated template. No dispatch.
  specs            Historical releases only, writes: a new 0700 directory with artifact-policy.json,
                   node-capacity.json and project-quota.json for the Android node and
                   project, and the vmctl commands of E.3a. Refuses while any
                   release-N or Android pin is unfilled, and unless the CP's own
                   `shapebox user nodes` listing agrees with the targets.
  template         Historical releases only, writes: android-template.json from the artifact-policy-register
                   receipt, after checking that the receipt is exactly the expected
                   policy (pool, artifacts, manifest hash). Refuses while unpinned.
  check-templates  Mac, read-only: the operator's `shapebox user templates` output lists
                   the Android template with the pinned shape, no guest network and
                   the fixed limitations block (runtime_acceptance still "pending").

The Android node and project are never lab02's Linux node or the LW project: node
capacity is one row per node and project quota one row per project (one pool), so
writing Android values to either would replace the Linux ones. `specs` takes either
--standalone-install (a separate release-N install whose CP serves only the Android
node) or both Linux targets, which must differ from the Android ones. Either form is
checked against the CP's `shapebox user nodes` listing (check_nodes). The Android node
enrolls in its own pool, ANDROID_POOL.

Python 3.9, standard library only; run with `python3 -I`. Exit 0 pass, 2 refused.
"""
import argparse
import hashlib
import json
import os
import re
import shlex
import sys
from collections import OrderedDict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))   # python3 -I leaves the script directory off sys.path
import android_managed_contract as contract  # noqa: E402
import release_n_lab02_install as install  # noqa: E402

PLACEHOLDER = install.PLACEHOLDER
Refused = install.Refused
SHA = re.compile(r'^[0-9a-f]{64}$')
IDENTIFIER = re.compile(r'^[A-Za-z0-9_-]{1,128}$')        # internal/userclient identifier
CANDIDATE_RE = re.compile(r'^candidate-[A-Za-z0-9]{6,16}$')
DAY_RE = re.compile(r'^20[0-9]{6}$')

# ---- fixed reviewed inputs (not release-specific) ------------------------------
# The builder, pinned at this file's merge: a changed builder is a new review.
BUILDER = 'scripts/lab/build-android-rootfs.sh'
BUILDER_SHA = '9373ab7baf5342fd1505f5617e29cc10973bf756f524b598b35bdc9e60beb32e'
# Its --persistent-android inputs (docs/architecture/android-persistent-startup.md and
# android-managed-checkpoints.md); the builder itself refuses any other archive.
ARCHIVE_SHA = 'caf4bce414d1cc0f9228a4fbfc29c0ddef6df483d5a2d5d0909b01d1cc1f78c8'
TEXT_IME_SHA = '4fea37d592247f66c6c34127846cb097677d2bd6344cbb1bf554040abdf107de'
BUSYBOX_SHA = 'dbac288c29ba568459550a2da9e7ae0ded6b1fc728ee9fad3044c44e62d6ac14'
KERNEL_PATH = '/var/lib/agents-cloud/artifacts/vmlinux-6.1.167-android-nft-candidate'
KERNEL_SHA = '19d685f5d909939b8ece6716b460847dff755c10bd1d70068169d4a54df56f5f'  # hostruntime.AndroidKernelSHA256
IMAGE_BASE = '/var/lib/agents-cloud/android-images'
# The builder admits only these two lab VMs (lab_identity); any other Android host
# needs a reviewed builder change first (docs/design/android-host-capacity-plan.md).
BUILD_HOSTS = ('agents-cloud-m0-01', 'agents-cloud-m0-02')
# Every Android candidate built before release N (other guest agents): never release N's.
FORBIDDEN_CANDIDATES = ('candidate-328cMHLe',)
# The managed contract's runtime shape, which the CP recognises as Android.
SHAPE = dict(contract.SHAPE)
SHAPE_SHA = contract.SHAPE_SHA

# ---- CP registration ------------------------------------------------------------
ANDROID_POOL = 'lab-android'
TEMPLATE_NAME = 'release-n-android'
CYCLES = (2, 100)
POLICY_ID = re.compile(r'^[A-Za-z0-9_-]{1,128}$')
SPEC_FILES = ('artifact-policy.json', 'node-capacity.json', 'project-quota.json')

# ---- Android pins: filled by the Android pin PR from B.3a ----------------------
ANDROID_RECORD_SHA = '5a4468875c5c97ef511b2991895f3c0a981606b9cd1983c45be8cfe8704e4d25'
ANDROID_CANDIDATE_NAME = 'candidate-1USfkXJO'
ANDROID_CANDIDATE_PINS = {
    'root.ext4': '1c955a2fd4e889035250a9bb95f1de2a690ddc5370d783d339a8cd3331e8943b',
    'data.ext4': 'cce707ca0be84db4556559a1781ca30554d058c37334399fb01f771c4746c928',
    'SHA256SUMS': '9d6601bd892520b4359da4e318da49b00b47753cd7e8d1d9100714d660e1ae22',
    'android-profile.json': 'd983ed1d34365037e5f8ee959eb6bf253f4e38956e62e85bbed7047fb70f59e3',
}
# The snapshot bootstrap initrd the node qualifies with: a SHA-256, or '' for none
# (RuntimeArtifacts.initrd is omitted). The placeholder refuses.
ANDROID_INITRD_SHA = '71b522414d1369a259860456606aee27ee91369fc67d0e4640d7d2ebe6a1ea36'
ANDROID_PIN_NAMES = ('root.ext4', 'data.ext4', 'SHA256SUMS', 'android-profile.json')


def require(condition, message):
    if not condition:
        raise Refused(message)


def sha_text(data):
    return hashlib.sha256(data).hexdigest()


def missing_android_pins():
    missing = []
    if not (isinstance(ANDROID_CANDIDATE_NAME, str) and CANDIDATE_RE.fullmatch(ANDROID_CANDIDATE_NAME)) \
            or ANDROID_CANDIDATE_NAME in FORBIDDEN_CANDIDATES:
        missing.append('ANDROID_CANDIDATE_NAME')
    if set(ANDROID_CANDIDATE_PINS) != set(ANDROID_PIN_NAMES):
        missing.append('ANDROID_CANDIDATE_PINS')
    missing.extend('ANDROID_CANDIDATE_PINS[%s]' % k for k in ANDROID_PIN_NAMES
                   if not (isinstance(ANDROID_CANDIDATE_PINS.get(k), str) and SHA.fullmatch(ANDROID_CANDIDATE_PINS.get(k))))
    if not (ANDROID_INITRD_SHA == '' or (isinstance(ANDROID_INITRD_SHA, str) and SHA.fullmatch(ANDROID_INITRD_SHA))):
        missing.append('ANDROID_INITRD_SHA')
    return missing


def require_pins():
    """As G-N1: every mutating step refuses until the release-N and Android pin PRs merge."""
    missing = install.missing_pins() + missing_android_pins()
    require(not missing, 'pins not filled (%s): %s' % (PLACEHOLDER, ','.join(missing)))


def expected_artifacts(helper=None):
    """RuntimeArtifacts in Go field order (json.Marshal), so the manifest hash is reproducible."""
    a = OrderedDict()
    if ANDROID_INITRD_SHA:
        a['initrd'] = ANDROID_INITRD_SHA
    a['architecture'] = 'amd64'
    a['helper'] = install.RELEASE_PINS['bin/node-agent'] if helper is None else helper
    a['firecracker'] = install.FIRECRACKER_PINS['firecracker-v1.16.0-x86_64']
    a['jailer'] = install.FIRECRACKER_PINS['jailer-v1.16.0-x86_64']
    a['kernel'] = KERNEL_SHA
    a['rootfs'] = ANDROID_CANDIDATE_PINS['root.ext4']
    a['data_disk'] = ANDROID_CANDIDATE_PINS['data.ext4']
    return a


def manifest_sha256(artifacts):
    return sha_text(json.dumps(artifacts, separators=(',', ':')).encode())


def cp_specs(cycles, helper=None):
    """The three specifications registered before the template (M3 D.7 form)."""
    r = contract.resources(cycles)
    policy = OrderedDict([('pool', ANDROID_POOL), ('artifacts', expected_artifacts(helper))])
    capacity = OrderedDict(list(r['runtime_capacity'].items()) + [('maintenance', False)])
    quota = OrderedDict([('pool', ANDROID_POOL)] + list(r['project_quota'].items()))
    return {'artifact-policy.json': policy, 'node-capacity.json': capacity, 'project-quota.json': quota}


def template_spec(policy_id):
    require(isinstance(policy_id, str) and POLICY_ID.fullmatch(policy_id), 'artifact policy ID malformed')
    spec = OrderedDict([('name', TEMPLATE_NAME), ('pool', ANDROID_POOL), ('artifact_policy_id', policy_id),
                        ('runtime_profile', dict(SHAPE)), ('runtime_profile_sha256', SHAPE_SHA)])
    for key in ('vcpus', 'memory_mib', 'overhead_mib', 'disk_mib', 'snapshot_mib'):
        spec[key] = SHAPE[key]
    # No network_mode: the template stays isolated_no_nic (the CP's empty default);
    # bind_profile and the observer refuse anything else for managed Android.
    return spec


def read_json(path, limit=1 << 20):
    p = Path(path)
    require(p.is_file() and not p.is_symlink(), 'not a regular file: %s' % path)
    require(p.stat().st_size <= limit, 'file too large: %s' % path)
    try:
        return json.loads(p.read_text())
    except ValueError:
        raise Refused('not JSON: %s' % path)


def write_new(path, text):
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as out:
        out.write(text)


def new_directory(path):
    p = Path(path)
    require(p.is_absolute(), 'output directory must be absolute')
    require(not os.path.lexists(str(p)), 'output directory already exists: %s (never reuse a run)' % p)
    os.mkdir(str(p), 0o700)
    return p


def dumps(value):
    return json.dumps(value, indent=2) + '\n'


# ---- plan (B.3a) ------------------------------------------------------------

def release_guest_agent(release_dir):
    """Read agent pins for an offline inventory of a previously checked release."""
    return agent_pins(read_json(Path(release_dir) / 'release-n-build.json'))


def agent_pins(record):
    files = record.get('manifest_files') if isinstance(record, dict) else None
    require(isinstance(files, dict), 'release-n-build.json has no manifest_files')
    agent, helper = files.get('bin/guest-agent'), files.get('bin/node-agent')
    require(isinstance(agent, str) and SHA.fullmatch(agent), 'release N has no bin/guest-agent pin')
    require(isinstance(helper, str) and SHA.fullmatch(helper), 'release N has no bin/node-agent pin')
    require(isinstance(record.get('version'), str) and record['version'] not in install.FORBIDDEN_RELEASE_VERSIONS,
            'release-n-build.json names a forbidden or missing version')
    return record['version'], agent, helper


def checked_release(rev, day, tools, key_mode, record_sha256, openssl=None, runner=None, linux_go=None):
    """Use B.1's selected verifier. Candidate verification needs no builder imports."""
    import subprocess
    import tarfile
    import release_n_build as build

    try:
        cfg = build.Config(Path(__file__).resolve().parents[2], rev, day, tools, key_mode,
                           openssl=openssl, linux_go=linux_go)
        record = build.check_release(cfg, runner or build.Runner(), record_sha256)
    except (build.Refused, OSError, ValueError, tarfile.TarError, subprocess.TimeoutExpired) as exc:
        raise Refused(str(exc)) from exc
    require(record['format'] == 4, 'expected a format 4 build')
    return cfg, record


def plan(release_dir, host, guest_agent, archive, text_ime):
    record = read_json(Path(release_dir) / 'release-n-build.json')
    require(not isinstance(record, dict) or record.get('format', 3) == 3,
            'use plan-v4 and the independent record digest for a format 4 release')
    return render_plan(record, host, guest_agent, archive, text_ime)


def render_plan(record, host, guest_agent, archive, text_ime):
    require(host in BUILD_HOSTS, 'build host must be one of %s (the builder refuses any other)' % ' '.join(BUILD_HOSTS))
    for name, path in (('--guest-agent', guest_agent), ('--archive', archive), ('--text-ime', text_ime)):
        p = Path(path)
        require(p.anchor == '/' and str(p) == path and '..' not in p.parts, '%s must be a canonical absolute path' % name)
    version, agent, helper = agent_pins(record)
    q = shlex.quote
    checks = [(BUILDER, BUILDER_SHA), (KERNEL_PATH, KERNEL_SHA), (guest_agent, agent), (archive, ARCHIVE_SHA),
              (text_ime, TEXT_IME_SHA), ('/usr/bin/busybox', BUSYBOX_SHA)]
    require(len(dict(checks)) == len(checks), 'build inputs require distinct paths')
    commands = ['test "$(hostname)" = %s' % q(host)]
    commands += ['test "$(sha256sum %s | cut -d" " -f1)" = %s' % (q(p), s) for p, s in checks]
    commands.append('%s --persistent-android %s %s %s %s %s' % (q(BUILDER), q(guest_agent), q(archive), ARCHIVE_SHA,
                                                                 q(text_ime), TEXT_IME_SHA))
    commands.append('python3 -I scripts/lab/release_n_android.py candidate-verify --image-dir '
                    '"${ANDROID_IMAGE_DIR:?set ANDROID_IMAGE_DIR to the new candidate directory}" '
                    '--guest-agent-sha256 %s' % agent)
    return {'step': 'B.3a', 'release_version': version, 'guest_agent_sha256': agent, 'node_agent_sha256': helper,
            'build_host': host, 'kernel': {'path': KERNEL_PATH, 'sha256': KERNEL_SHA},
            'inputs': {p: s for p, s in checks}, 'commands': commands,
            'admission': 'the builder itself requires 24 GiB free on /var/lib/agents-cloud and 6 GiB available RAM; '
                         'the candidate keeps 12 GiB (4 GiB root + 8 GiB data) plus its inputs',
            'creates_nothing': True}


# ---- candidate-verify (B.3a, build host) ------------------------------------------

def default_validator(path, agent_sha):
    import android_persistent_acceptance   # host-side import (lab_identity, boot_smoke, ...)
    return android_persistent_acceptance.validate_candidate_manifest(path, agent_sha)


def candidate_verify(image_dir, agent_sha, validator=default_validator):
    require(isinstance(agent_sha, str) and SHA.fullmatch(agent_sha), 'guest agent SHA-256 malformed')
    path = Path(image_dir)
    require(str(path.parent) == IMAGE_BASE and CANDIDATE_RE.fullmatch(path.name), 'candidate must be %s/candidate-*' % IMAGE_BASE)
    require(path.name not in FORBIDDEN_CANDIDATES, 'candidate %s predates release N' % path.name)
    try:
        rows, manifest = validator(path, agent_sha)
        require(isinstance(rows, dict) and rows.get('guest-agent') == agent_sha, 'candidate guest agent is not release N\'s')
        require(rows.get('busybox') == BUSYBOX_SHA, 'managed Android needs the pinned BusyBox row (build with --persistent-android)')
        require(rows.get('android-text-ime.apk') == TEXT_IME_SHA, 'managed text IME row differs from its pin')
        sums = sha_text(manifest)
    except (ValueError, RecursionError) as exc:
        raise Refused('Invalid candidate metadata') from exc
    except RuntimeError as exc:
        raise Refused(str(exc)) from exc
    except OSError as exc:
        raise Refused('Cannot read Android candidate') from exc
    pins = OrderedDict([('root.ext4', rows['root.ext4']), ('data.ext4', rows['data.ext4']), ('SHA256SUMS', sums),
                        ('android-profile.json', rows['android-profile.json'])])
    require(all(isinstance(v, str) and SHA.fullmatch(v) for v in pins.values()), 'candidate pins malformed')
    return {'step': 'B.3a', 'candidate': path.name, 'guest_agent_sha256': agent_sha, 'kernel_sha256': KERNEL_SHA,
            'pins': pins, 'rows': len(rows), 'qualified': False}


# ---- specs and template (E.3a, Mac) -----------------------------------------------

def distinct_targets(android_node, android_project, linux_node, linux_project, standalone):
    """Either a standalone Android install, or both Linux targets named and different."""
    for name, value in (('--android-node', android_node), ('--android-project', android_project)):
        require(isinstance(value, str) and IDENTIFIER.fullmatch(value), '%s must be a CP identifier' % name)
    if standalone is True:
        require(linux_node is None and linux_project is None,
                '--standalone-install names no Linux node or project (the CP serves only the Android node)')
        return
    require(standalone is False, 'standalone must be a boolean')
    for name, value in (('--linux-node', linux_node), ('--linux-project', linux_project)):
        require(isinstance(value, str) and IDENTIFIER.fullmatch(value),
                '%s must be a CP identifier (or give --standalone-install)' % name)
    require(android_node != linux_node, 'the Android node must not be the Linux node (one capacity row per node)')
    require(android_project != linux_project, 'the Android project must not be the LW project (one quota row per project)')


def check_nodes(listing, android_node, linux_node, standalone):
    """The target CP's own `shapebox user nodes`, so the node rules never rest on typed IDs alone.

    node-capacity-set and project-quota-set upsert one row per node and per project
    (internal/machines/store.go). The Android node must be enrolled in ANDROID_POOL.
    A standalone install's CP serves no node outside it, so it is not install A's CP
    and holds neither lab02's capacity row nor the LW project's quota. Otherwise the
    named Linux node is on this CP and outside ANDROID_POOL.
    """
    require(isinstance(listing, dict) and isinstance(listing.get('nodes'), list), 'nodes output malformed')
    require('next_after' not in listing, 'nodes output is one page: give the complete `shapebox user nodes` listing')
    pools = {}
    for node in listing['nodes']:
        require(isinstance(node, dict) and isinstance(node.get('id'), str) and isinstance(node.get('pool'), str),
                'nodes output malformed')
        require(node['id'] not in pools, 'nodes output lists node %s twice' % node['id'])
        pools[node['id']] = node['pool']
    require(pools.get(android_node) == ANDROID_POOL,
            'the Android node is not enrolled in pool %s on this CP' % ANDROID_POOL)
    if standalone:
        others = sorted(n for n, pool in pools.items() if pool != ANDROID_POOL)
        require(not others, '--standalone-install, but this CP serves nodes outside %s: %s'
                % (ANDROID_POOL, ','.join(others)))
    else:
        require(linux_node in pools, 'the Linux node is not on this CP')
        require(pools[linux_node] != ANDROID_POOL, 'the Linux node is in pool %s' % ANDROID_POOL)


def save_specs(out, specs):
    directory = new_directory(out)
    digests = {}
    for name, spec in specs.items():
        text = dumps(spec)
        write_new(directory / name, text)
        digests[name] = sha_text(text.encode())
    return directory, digests


def write_specs(out, cycles, day, android_node, android_project, linux_node=None, linux_project=None, standalone=False,
                nodes=None):
    require(type(cycles) is int and cycles in CYCLES, 'cycles must be 2 or 100 (the managed contract)')
    require(isinstance(day, str) and DAY_RE.fullmatch(day), 'DAY must be YYYYMMDD')
    distinct_targets(android_node, android_project, linux_node, linux_project, standalone)
    check_nodes(nodes, android_node, linux_node, standalone)
    require_pins()
    specs = cp_specs(cycles)
    directory, digests = save_specs(out, specs)
    q = shlex.quote
    pre = 'rn-android-%s' % day
    commands = [
        '"$V" user artifact-policy-register "${C[@]}" "${A[@]}" --request %s-policy --spec-stdin < %s > "$E/android-policy-register.json"'
        % (pre, q(str(directory / 'artifact-policy.json'))),
        '"$V" user node-capacity-set "${C[@]}" "${A[@]}" --node %s --request %s-capacity --spec-stdin < %s > "$E/android-capacity-set.json"'
        % (q(android_node), pre, q(str(directory / 'node-capacity.json'))),
        '"$V" user project-quota-set "${C[@]}" "${A[@]}" --project %s --request %s-quota --spec-stdin < %s > "$E/android-quota-set.json"'
        % (q(android_project), pre, q(str(directory / 'project-quota.json'))),
        'python3 -I scripts/lab/release_n_android.py template --day %s --policy-receipt "$E/android-policy-register.json" --out %s'
        % (day, q(str(directory / 'template'))),
    ]
    return {'step': 'E.3a', 'cycles': cycles, 'pool': ANDROID_POOL, 'directory': str(directory), 'spec_sha256': digests,
            'manifest_sha256': manifest_sha256(specs['artifact-policy.json']['artifacts']),
            'android_node': android_node, 'android_project': android_project, 'standalone_install': standalone,
            'commands': commands}


def check_policy_receipt(receipt, helper=None):
    require(isinstance(receipt, dict), 'policy receipt is not an object')
    artifacts = expected_artifacts(helper)
    require(receipt.get('pool') == ANDROID_POOL, 'policy receipt pool is not %s' % ANDROID_POOL)
    require(receipt.get('artifacts') == dict(artifacts), 'policy receipt artifacts differ from the pinned Android artifacts')
    require(receipt.get('manifest_sha256') == manifest_sha256(artifacts), 'policy receipt manifest hash differs')
    require(receipt.get('revoked_at') is None, 'policy receipt is revoked')
    return receipt.get('id')   # template_spec() refuses a malformed ID


def write_template(policy_receipt, out, day):
    require(isinstance(day, str) and DAY_RE.fullmatch(day), 'DAY must be YYYYMMDD')
    require_pins()
    policy_id = check_policy_receipt(read_json(policy_receipt))
    spec = template_spec(policy_id)
    directory = new_directory(out)
    text = dumps(spec)
    write_new(directory / 'android-template.json', text)
    return {'step': 'E.3a', 'artifact_policy_id': policy_id, 'template_sha256': sha_text(text.encode()),
            'file': str(directory / 'android-template.json'),
            'next': '"$V" user template-register "${C[@]}" "${A[@]}" --request rn-android-%s-template --spec-stdin < %s'
                    % (day, shlex.quote(str(directory / 'android-template.json')))}


def candidate_rows_v4(meta):
    """Match the two raw candidate files to the Android pin PR."""
    import android_persistent_acceptance as candidate
    import release_n_lab02_install_v4 as v4

    require(meta.name == ANDROID_CANDIDATE_NAME, 'wrong Android candidate')
    v4.private(meta, directory=True)

    def pinned_file(name):
        path = meta / name
        require(v4.private(path).st_size <= 4096, 'oversize Android metadata')
        raw = path.read_bytes()
        require(sha_text(raw) == ANDROID_CANDIDATE_PINS[name], 'changed Android ' + name)
        return raw

    rows = candidate.validate_manifest(pinned_file('SHA256SUMS'))
    candidate.validate_profile(pinned_file('android-profile.json'))
    require(rows.get('busybox') == BUSYBOX_SHA and
            all(rows[k] == ANDROID_CANDIDATE_PINS[k] for k in ('root.ext4', 'data.ext4', 'android-profile.json')),
            'candidate manifest differs from Android pins')
    return rows


def registration_v4(args, runner):
    """Derive files only from a full, independently pinned service-plan replay."""
    import subprocess
    import tarfile
    import android_persistent_acceptance as candidate
    import release_n_lab02_install_v4 as v4

    missing = missing_android_pins()
    require(not missing, 'Android pins not filled: ' + ','.join(missing))
    require(ANDROID_INITRD_SHA, 'managed Android requires a pinned initrd')
    require(SHA.fullmatch(args.replay_sha256) and SHA.fullmatch(args.approval_sha256),
            'independent approval and review digests required')
    archive, prior = args.prior_archive_sha256, args.prior_archive_review_sha256
    require((archive is None and prior is None) or
            all(value and SHA.fullmatch(value) and value != '0' * 64 for value in (archive, prior)),
            'prior archive and review SHA256 required together')
    try:
        rows = candidate_rows_v4(args.candidate_metadata)
        plan = v4.review(args, runner or v4.build.Runner())
        require('android_archive_sha256' not in plan, 'registration requires a loose disk review')
        if prior is not None:
            # Reconstruct the prior review digest from the independent loose replay.
            # Only the compressed transport pin may differ between the two passes.
            projected = dict(plan, android_archive_sha256=archive)
            del projected['review_sha256']
            require(v4.digest(v4.build.record_text(projected).encode()) == prior,
                    'loose disk review differs from prior archive review')
        require('service_plan' in plan and plan['restore'] is True and 'android' in plan,
                'complete Android service plan with restore required')
        require(plan['record_sha256'] == ANDROID_RECORD_SHA, 'Android candidate belongs to a different release record')
        require(rows['guest-agent'] == plan['guest_agent_sha256'], 'candidate guest agent differs from release')
        android = plan['android']
        require(android['candidate_manifest_sha256'] == ANDROID_CANDIDATE_PINS['SHA256SUMS'],
                'candidate manifest differs from reviewed Android build')
        require(android['guest_profile_sha256'] == sha_text(candidate.canonical(candidate.PROFILE)),
                'wrong canonical Android guest profile')
        helper = plan['node']['artifact']['sha256']
        require(isinstance(helper, str) and SHA.fullmatch(helper), 'missing reviewed node agent')
        artifacts = expected_artifacts(helper)
        require({name: item['sha256'] for name, item in plan['artifacts'].items()} ==
                {k: v for k, v in artifacts.items() if k not in ('architecture', 'helper')},
                'service plan differs from pinned Android artifacts')
        node = plan['node']['expected_node_id']
        result = dict(step='E.3a', scope='offline-android-registration', applicable=False,
                      review_sha256=plan['review_sha256'], record_sha256=plan['record_sha256'],
                      android_node=node, cycles=android['cycles'], pool=ANDROID_POOL,
                      manifest_sha256=manifest_sha256(artifacts))
        if args.command == 'specs-v4':
            require(args.android_node == node, 'target differs from reviewed Android node')
            distinct_targets(node, args.android_project, args.linux_node, args.linux_project, args.standalone_install)
            check_nodes(v4.document(args.nodes), node, args.linux_node, args.standalone_install)
            result.update(android_project=args.android_project, standalone_install=args.standalone_install)
            specs = cp_specs(android['cycles'], helper)
        else:
            policy = check_policy_receipt(v4.document(args.policy_receipt), helper)
            result['artifact_policy_id'] = policy
            specs = {'android-template.json': template_spec(policy)}
        directory, digests = save_specs(args.out, specs)
        return dict(result, directory=str(directory), spec_sha256=digests)
    except (v4.Refused, OSError, ValueError, RecursionError, RuntimeError,
            tarfile.TarError, subprocess.TimeoutExpired) as exc:
        raise Refused('format 4 registration review failed') from exc


def check_templates(templates, policy_id):
    """Operator discovery of the Android project: exactly the Android template, as pinned."""
    require(isinstance(policy_id, str) and POLICY_ID.fullmatch(policy_id), 'artifact policy ID malformed')
    require(isinstance(templates, dict) and isinstance(templates.get('templates'), list), 'templates output malformed')
    require(templates.get('can_manage') is True, 'operator discovery must report can_manage: true')
    found = [t for t in templates['templates'] if isinstance(t, dict) and isinstance(t.get('spec'), dict)
             and t['spec'].get('name') == TEMPLATE_NAME]
    require(len(found) == 1, 'expected exactly one %s template, found %d' % (TEMPLATE_NAME, len(found)))
    t = found[0]
    spec = t['spec']
    require(spec.get('artifact_policy_id') == policy_id, 'template is bound to another artifact policy')
    require(spec.get('pool') == ANDROID_POOL, 'template pool is not %s' % ANDROID_POOL)
    require(spec.get('runtime_profile') == SHAPE and spec.get('runtime_profile_sha256') == SHAPE_SHA, 'template shape differs')
    require(spec.get('network_mode', '') == '', 'managed Android must have no guest network (isolated_no_nic)')
    android = t.get('android')
    require(t.get('android_actions') is True and isinstance(android, dict), 'template lacks the Android block')
    limits = android.get('limitations')
    require(isinstance(limits, dict) and limits.get('raw_adb') is False and limits.get('adb_exposure') == 'guest_loopback_only',
            'Android limitations block differs')
    require(limits.get('runtime_acceptance') == 'pending', 'runtime_acceptance changed without the reviewed promotion path')
    return {'step': 'E.3a', 'template_id': t.get('id'), 'artifact_policy_id': policy_id,
            'runtime_acceptance': limits['runtime_acceptance']}


def main(argv=None, validator=default_validator, runner=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest='command', required=True)
    p = sub.add_parser('plan')
    p.add_argument('--release-dir', required=True, help="B.1's R (holds release-n-build.json)")
    current = sub.add_parser('plan-v4')
    current.add_argument('--rev', required=True, help='reviewed 40-hex source commit')
    current.add_argument('--day', required=True, help='B.1 build date YYYYMMDD')
    current.add_argument('--tools', required=True, help='absolute TOOLS directory from B.1')
    current.add_argument('--key-mode', required=True, help='only disposable-lab proceeds')
    current.add_argument('--record-sha256', required=True, help='independently retained B.1 record digest')
    current.add_argument('--linux-go', help='absolute trusted Go path to select the Linux amd64 verifier')
    current.add_argument('--openssl', help='absolute trusted OpenSSL path, defaults to B.1 selection')
    for planning in (p, current):
        planning.add_argument('--host', required=True, help='build VM hostname: ' + ' '.join(BUILD_HOSTS))
        planning.add_argument('--guest-agent', required=True, help="release N's bin/guest-agent on the build host")
        planning.add_argument('--archive', required=True, help='the pinned ReDroid Docker archive on the build host')
        planning.add_argument('--text-ime', required=True, help='the pinned managed text IME APK on the build host')
    p = sub.add_parser('candidate-verify')
    p.add_argument('--image-dir', required=True)
    p.add_argument('--guest-agent-sha256', required=True)
    specs = sub.add_parser('specs')
    specs.add_argument('--cycles', required=True, type=int, choices=CYCLES)
    specs.add_argument('--day', required=True)
    template = sub.add_parser('template')
    template.add_argument('--day', required=True)
    specs_v4 = sub.add_parser('specs-v4')
    template_v4 = sub.add_parser('template-v4')
    for p in (specs_v4, template_v4):
        p.add_argument('--fixture', type=Path, required=True)
        p.add_argument('--candidate-metadata', type=Path, required=True)
        p.add_argument('--approval-sha256', required=True)
        p.add_argument('--replay-sha256', required=True)
        p.add_argument('--tools', required=True)
        p.add_argument('--plan-verifier', type=Path, required=True)
        p.add_argument('--openssl')
        p.add_argument('--linux-go', help='absolute Go path selecting the Linux AMD64 B.1 verifier')
        p.add_argument('--prior-archive-sha256', help='independently retained Android runtime archive digest')
        p.add_argument('--prior-archive-review-sha256', help='full service review digest for that archive')
    for p in (specs, template, specs_v4, template_v4):
        p.add_argument('--out', required=True, help='new absolute directory')
    for p in (specs, specs_v4):
        for name in ('android-node', 'android-project'):
            p.add_argument('--' + name, required=True)
        for name in ('linux-node', 'linux-project'):
            p.add_argument('--' + name, help='the Linux node/project the same CP serves (install A); must differ')
        p.add_argument('--standalone-install', action='store_true',
                       help='the CP serves only the Android node (a separate release-N install): no Linux targets')
        p.add_argument('--nodes', type=Path, required=True, help="complete shapebox user nodes output from the same CP")
    for p in (template, template_v4):
        p.add_argument('--policy-receipt', type=Path, required=True)
    p = sub.add_parser('check-templates')
    p.add_argument('--templates', required=True, help="operator's `shapebox user templates` output for the Android project")
    p.add_argument('--policy-id', required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == 'plan':
            out = plan(args.release_dir, args.host, args.guest_agent, args.archive, args.text_ime)
        elif args.command == 'plan-v4':
            require(args.host in BUILD_HOSTS, 'build host not admitted')
            _, record = checked_release(args.rev, args.day, args.tools, args.key_mode,
                                        args.record_sha256, args.openssl, runner, linux_go=args.linux_go)
            # Derive the entire plan from the verified object, without reopening the record.
            out = render_plan(record, args.host, args.guest_agent, args.archive, args.text_ime)
            out['release'] = {'format': 4, 'rev': record['rev'], 'record_sha256': args.record_sha256,
                              'archive_sha256': record['hashes']['archive']}
        elif args.command == 'candidate-verify':
            out = candidate_verify(args.image_dir, args.guest_agent_sha256, validator)
        elif args.command in ('specs-v4', 'template-v4'):
            out = registration_v4(args, runner)
        elif args.command == 'specs':
            out = write_specs(args.out, args.cycles, args.day, args.android_node, args.android_project,
                              args.linux_node, args.linux_project, args.standalone_install, read_json(args.nodes))
        elif args.command == 'template':
            out = write_template(args.policy_receipt, args.out, args.day)
        else:
            out = check_templates(read_json(args.templates), args.policy_id)
    except Refused as error:
        print(json.dumps({'refused': str(error), 'command': args.command}), file=sys.stderr)
        return 2
    print(json.dumps(out, indent=2))
    return 0


if __name__ == '__main__':
    sys.exit(main())
