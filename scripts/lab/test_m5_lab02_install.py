"""Tests for scripts/lab/m5_lab02_install.py (M5 gap G3) and its QGA payloads.

The tool needs Python 3.11+ (hashlib.file_digest) and runs only on lab02 under
Ubuntu 24.04's python3.12 (install-tool.sh runs `python3 -I`). Run from scripts/lab:
  python3.12 -B -m unittest test_m5_lab02_install
Under the Mac's /usr/bin/python3 3.9 the tests that hash files error with
AttributeError (file_digest), as for the M3 tool; that is not a runner.

Nothing here touches the host: every path the tool writes is patched into a
temporary directory and every host command goes to a recording fake.
"""
import base64
import contextlib
import hashlib
import io
import json
import os
import re
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import m5_lab02_install as tool

LAB = Path(__file__).resolve().parent
ROOT = LAB.parents[1]
PAYLOADS = LAB / 'm5_lab02_install'
KEY = 'ssh-ed25519 ' + base64.b64encode(b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20' + bytes(range(32))).decode()
M3_TOOL_SHA = 'f18bcf15d4b5e99285828905e0e8aeb5ee35e16f96de31422f8275d7bf0188ee'
# main() refuses below Python 3.11. The module-wide patch lets the other main() tests
# run under the Mac's 3.9 too; PythonGuardTests checks the real floor.
REAL_MIN_PYTHON = tool.MIN_PYTHON
_any_python = mock.patch.object(tool, 'MIN_PYTHON', (0,))


def setUpModule():
    _any_python.start()


def tearDownModule():
    _any_python.stop()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def go(path):
    return (ROOT / path).read_text()


FILLED = {
    'RELEASE_VERSION': 'v0.0.0-lab+m5.0123abcd',
    'RELEASE_DIR_NAME': 'release-m3-0123abcd-20261120',
    'RELEASE_ARCHIVE_SHA': 'a' * 64,
    'RELEASE_MANIFEST_SHA': 'c' * 64,
    'RELEASE_COMPANION_SHA': 'd' * 64,
    'RELEASE_KEY_ID': 'e' * 64,
    'GUEST_AGENT_SHA': 'b' * 64,
    'CANDIDATE_NAME': 'candidate-AbCd1234',
    'RELEASE_PINS': {'bin/control-plane': '1' * 64, 'bin/vmctl': '2' * 64, 'bin/node-agent': '3' * 64,
                     'share/systemd/agents-cloud-control-plane.service': '4' * 64,
                     'share/sysusers.d/agents-cloud-control-plane.conf': '5' * 64},
    'CANDIDATE_PINS': {'root.ext4': '6' * 64, 'data.ext4': '7' * 64, 'build-manifest.json': '8' * 64, 'SHA256SUMS': '9' * 64},
}


@contextlib.contextmanager
def filled(**override):
    values = dict(FILLED, **override)
    with contextlib.ExitStack() as stack:
        for name, value in values.items():
            stack.enter_context(mock.patch.object(tool, name, value))
        yield values


class FakeHost:
    """Records every command; nothing touches the real host."""

    def __init__(self, responses=None, effects=None):
        self.calls = []
        self.responses = responses or {}
        self.effects = effects or {}

    def __call__(self, *args, **kwargs):
        command = [str(a) for a in args]
        self.calls.append(command)
        for prefix, effect in self.effects.items():
            if command[:len(prefix)] == list(prefix):
                effect(command)
        for prefix, out in self.responses.items():
            if command[:len(prefix)] == list(prefix):
                return mock.Mock(stdout=out, returncode=0)
        return mock.Mock(stdout='', returncode=0)

    def ran(self, name):
        return [c for c in self.calls if c[0] == name]


def shared_line(shared, fstype='xfs', options='rw,relatime', mount_id='30', source='/dev/vdb', device=None):
    """lab02's data XFS (/dev/vdb) at SHARED, as on 16 November. The device field is
    the sandbox directory's own st_dev (vdb's major:minor on lab02), which shared_fs binds."""
    if device is None:
        dev = os.stat(shared).st_dev
        device = '%d:%d' % (os.major(dev), os.minor(dev))
    return '%s 22 %s / %s %s shared:5 - %s %s rw,attr2,inode64,logbufs=8,logbsize=32k,prjquota\n' % (
        mount_id, device, shared, options, fstype, source)


@contextlib.contextmanager
def sandbox(**extra):
    """Temporary roots for every path the tool reads or writes; host identity bypassed."""
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        shared = root / 'shared'
        data = shared / 'm5-desktop-runtime'
        lab = root / 'opt-lab'
        paths = dict(STATE=root / 'state', FWD_HOME=root / 'fwd', SSHD_FRAGMENT=root / 'sshd_config.d' / '40-fwd.conf',
                     RUN_SSHD=root / 'run-sshd', ETC=root / 'etc', CP_BIN=root / 'opt' / 'bin', CP_UNIT=root / 'unit.service',
                     CA_DIR=root / 'ca', INPUT=root / 'input', INPUT_BIN=root / 'input-bin', SERVICES_ETC=root / 'services-etc',
                     SERVICES_OPT=root / 'services-opt', SHARED=shared, LINUX_IMAGES=shared / 'linux-images',
                     KERNEL=shared / 'kernel', LAB_DIR=lab, LAB_IMAGE_DIR=shared / 'lab-m5-workspace-fs',
                     LAB_IMAGE=shared / 'lab-m5-workspace-fs' / 'workspace.xfs', DATA=data, RUNTIME=data, WORKSPACE=data / 'workspace',
                     LAB_LINUX_IMAGES=data / 'linux-images', MOUNTINFO=root / 'mountinfo', SYS_BLOCK=root / 'sys-block',
                     FIRECRACKER_DIR=root / 'firecracker', ROOT_UID=os.getuid(), TRUST_ROOT=root)
        (root / 'sshd_config.d').mkdir()
        (root / 'run-sshd').mkdir()
        shared.mkdir()
        lab.mkdir()
        (root / 'mountinfo').write_text('22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw\n' + shared_line(shared))
        paths['PRIV'] = paths['ETC'] / 'private'
        paths['CP_CONFIG'] = paths['ETC'] / 'control-plane.json'
        paths['CP_PATHS'] = (paths['ETC'], paths['CP_BIN'].parent, paths['CP_UNIT'], paths['CA_DIR'])
        paths['ROUTE_PATHS'] = (paths['FWD_HOME'], paths['SSHD_FRAGMENT'])
        paths['NODE_PATHS'] = (paths['INPUT'], paths['INPUT_BIN'], paths['WORKSPACE'], paths['SERVICES_ETC'], paths['SERVICES_OPT'],
                               data / 'service-agent', data / 'service-install')
        paths['LAB_PATHS'] = (paths['LAB_IMAGE_DIR'], data)
        paths.update(extra)
        with contextlib.ExitStack() as stack:
            for name, value in paths.items():
                stack.enter_context(mock.patch.object(tool, name, value))
            stack.enter_context(mock.patch.object(tool, 'check_host'))
            stack.enter_context(mock.patch('os.fchown'))
            stack.enter_context(mock.patch('os.chown'))
            yield root


def profile_shape():
    return json.loads((tool.INPUT / 'smoke-profile.json').read_text())['runtime_profile']


def journal_lines():
    path = tool.STATE / 'journal.jsonl'
    return [json.loads(l) for l in path.read_text().splitlines()] if path.exists() else []


# ---- pins ------------------------------------------------------------------

# Release A5 (REV_S5; the runbook's REV_S5 re-freeze revision, step 6b). Every tool value is
# filled from what W1'''' B.2 fixed, the G12 REV_S5 delta (G4, reproduced cold twice and again by
# rv891 from 209328d6) and the REV_S5 helper-pair audit (HELPER_A5, HELPER_B5,
# audit_evidence_sha256; M5-H2 of 2026-12-04). W1'''' C.2 confirmed the C.2-dependent items on
# lab02 on 2026-12-04: the merged W1'''' report (#908, merge c40f31b2) records C.2 passed, the
# stage RELEASE_DIR_NAME names, and the extracted half of the GUEST_AGENT_SHA reuse check. So
# W1PPPP_C2_PENDING is empty and w1pppp_report() returns the report.
# The candidate is W1's, reused unchanged: release A5's signed bin/guest-agent is release A4's.
# Releases A (REV_S, W1 2026-11-21), A2 (REV_S2, W1' 2026-11-22), A3 (REV_S3, W1'' 2026-11-24/27)
# and A4 (REV_S4, W1''' 2026-11-27/30) stay as history: the frozen copies under
# internal/m3teardown/testdata/install-m5-20261121/, install-m5-20261122/, install-m5-20261127/
# and install-m5-20261130/ carry them for r4, each bound to its own audit at its own
# audit_evidence_sha256.
REV_S5 = '209328d6618d8d6483592f865946e9ef4307084a'
REV_T5 = '5047af9bcfbfbe3f1f7bf76b4d590d95ffdba775'
AUDIT = ROOT / 'docs/runbooks/m5-helper-pair-audit-rev-s5.md'
AUDIT_EVIDENCE_SHA = 'c5c8924c977aad36d3af4346123594a4aea7ec9be0af1c5de07abf401eeada02'
DELTA_REVIEW = ROOT / 'docs/reports/m5-rev-s5-g12-delta-2026-12-03.md'   # G12 REV_S5 delta, #891
W1PPPP_REPORT = ROOT / 'docs/reports/m5-lab02-w1pppp-2026-12-04.md'   # W1'''' C.2 passed (2026-12-04), #908 (merge c40f31b2)
W1_RESUME = ROOT / 'docs/reports/m5-lab02-w1-resume-2026-11-21.md'
HELPER_A5 = '855d0e2e5d84e1188b3a90e45e55c8c40bfb4997c7a8fc9ff6a389082f69aa17'
HELPER_B5 = 'e6b0e4ef14ba6e4082890534ae669240ceadbf245cc1709bb209f579ff20ab61'
CANDIDATE_PINS = {'root.ext4': '5b763472c8c33b758b2d78b9ae3589921b061b3d0d514c0e5c3117f86aee8521',
                  'data.ext4': '93016547743b9765a209c4634e29a80074b6d842d4a900d41fe0599d337aef17',
                  'build-manifest.json': 'c3dcc2e7dc6b6d233b189dacd0dbc317fb6df8d757db8965c3136ba3d9fc22ac',
                  'SHA256SUMS': 'bf2197b4353e147a2e6d7e5cf3c6d3f2d1109617a60aabe04f1e44b6b48cfe6a'}
# What only W1'''' C.2 confirms (step 6b's C.2-dependent items); empty: the report records C.2
# passed.
W1PPPP_C2_PENDING = ()
W1PPPP_PINS = {
    'RELEASE_VERSION': 'v0.0.0-lab+m5.209328d6',
    'RELEASE_DIR_NAME': 'release-m3-209328d6-20261204',   # DAY1'''' = 20261204; C.2's stage on lab02
    'RELEASE_ARCHIVE_SHA': '3ea160e5e9b07cb6a8b54f0d6f8a4d5279a0a0da01e15d8cf8d37d9d447c050d',
    'RELEASE_MANIFEST_SHA': '69edba3e864181387715f206bc46e3000469a13811cdea60e17a2a190e242163',
    'RELEASE_COMPANION_SHA': '3ffc35b3be2330ce44114ca032e879fbf8787db7ef94f49cbc15c38bcfc210de',   # = bin/vmctl
    'RELEASE_KEY_ID': '067de7fccf9d35550a9b436e06631a691178e7a6236f61d7625c8d283c5bf809',
    'GUEST_AGENT_SHA': '656c6a33e6c4f8d32b8c7ae075bf440659d4850066487c5fc7839f459fe7f356',   # signed and C.2-extracted halves
    'RELEASE_PINS': {'bin/control-plane': 'd376d41eefbde1c30b9e1c11f919f01223e506c25e1dbdf311826bde5851214e',
                     'bin/vmctl': '3ffc35b3be2330ce44114ca032e879fbf8787db7ef94f49cbc15c38bcfc210de',
                     'bin/node-agent': HELPER_A5,
                     'share/systemd/agents-cloud-control-plane.service': '6178afe76a9017ea54b966648e57d1e02f9507173e3bfa128251def59ae8f696',
                     'share/sysusers.d/agents-cloud-control-plane.conf': '648519acd4569dcfde2e61e528a42a86dcc79a403ded6265831bd3467e33663d'},
    'CANDIDATE_NAME': 'candidate-aXSTmFd4',
    'CANDIDATE_PINS': CANDIDATE_PINS,
}
# History: release A4 of REV_S4, as W1''' recorded it and the frozen r4 copy of W2''' carries it.
REV_S4 = '1931f0d5bb5c7caeed8efe70b5a6de0a7a27c350'
REV_T4 = '98d28e2bb9a6c6b17bcdc585218e22022bd3cdde'
REV_S4_AUDIT = ROOT / 'docs/runbooks/m5-helper-pair-audit-rev-s4.md'
REV_S4_AUDIT_SHA = '7f7d3c99f6aa1cdada67c12030caa39b1c5fdbb07a27ce8131f10ea48fae31d8'
W1PPP_REPORT = ROOT / 'docs/reports/m5-lab02-w1ppp-2026-11-27.md'   # W1''' C.2 passed (2026-11-30), #794
HELPER_A4 = 'e126d95ea07d78147ed6d1f347b725a03aa1a0a4be8fea1dc24082a5c86b0c11'
HELPER_B4 = '189d711039c541ff638be63161423bca9db87fbfbd2a5a637a9762842b49058f'
FROZEN_TOOL_A4 = ROOT / 'internal/m3teardown/testdata/install-m5-20261130/m5_lab02_install.py'
W1PPP_PINS = dict(W1PPPP_PINS, **{
    'RELEASE_VERSION': 'v0.0.0-lab+m5.1931f0d5',
    'RELEASE_DIR_NAME': 'release-m3-1931f0d5-20261127',
    'RELEASE_ARCHIVE_SHA': 'ff945d7699c94a3aad6c2bdae1725867edfa0758ba9ce7234245221ead5fb1e4',
    'RELEASE_MANIFEST_SHA': '6cb047b2b079227274d3fab3c82910a90efcda2d4fd69a0abb4c3baa6515e01e',
    'RELEASE_COMPANION_SHA': 'c511f9dc33d1da006ee65bef181e883821d18bb82c97608c749a5df9c7a17551',
    'RELEASE_KEY_ID': '0d5a31413b8fb2d278905b019e326e200a1fdd714ef250796f9bb863ebac89ee',
    'RELEASE_PINS': {'bin/control-plane': '12c01bac218033515f555b5d279c54b62c41b8672bba163bbc67f68b67219256',
                     'bin/vmctl': 'c511f9dc33d1da006ee65bef181e883821d18bb82c97608c749a5df9c7a17551',
                     'bin/node-agent': HELPER_A4,
                     'share/systemd/agents-cloud-control-plane.service': '6178afe76a9017ea54b966648e57d1e02f9507173e3bfa128251def59ae8f696',
                     'share/sysusers.d/agents-cloud-control-plane.conf': '648519acd4569dcfde2e61e528a42a86dcc79a403ded6265831bd3467e33663d'},
})
# History: release A3 of REV_S3, as W1'' recorded it and the frozen r4 copy of W2'' carries it.
REV_S3 = '3cadf7d139225b77975d1ff7a94beeb27099c567'
REV_T3 = 'a21b46a34ef76951586d71d7e8c082575ec5c583'
REV_S3_AUDIT = ROOT / 'docs/runbooks/m5-helper-pair-audit-rev-s3.md'
REV_S3_AUDIT_SHA = '9728bf92e17d259324a9bfd04d3cd5bb9e910ac2545334604444a10df3465960'
W1PP_REPORT = ROOT / 'docs/reports/m5-lab02-w1pp-2026-11-27.md'   # W1'' C.2 passed (r3), #768
HELPER_A3 = '6f5f440d0e42118dfc2aec1133aae92c6b4b8614ce205680cb56ffb7517abfa8'
HELPER_B3 = '6859487caeadd309ae51c188dafd530bf7173611079eb299fb7dd39252430c65'
FROZEN_TOOL_A3 = ROOT / 'internal/m3teardown/testdata/install-m5-20261127/m5_lab02_install.py'
W1PP_PINS = dict(W1PPP_PINS, **{
    'RELEASE_VERSION': 'v0.0.0-lab+m5.3cadf7d1',
    'RELEASE_DIR_NAME': 'release-m3-3cadf7d1-20261124',
    'RELEASE_ARCHIVE_SHA': 'bdaf753278515e18b6e2f01b2cfb2b2182fcda6e81fd9d8a1fc542c21dba2894',
    'RELEASE_MANIFEST_SHA': '05edceb2e0f1777a26229d028eda6fce3ca3dc4679d9f4434fe32364fc27d982',
    'RELEASE_COMPANION_SHA': '8a89e642212a34a53c2d17338e1f5e0c8a297a5eff9de67858ecac923d67b0b8',
    'RELEASE_KEY_ID': '7c09a3613a1bfb9abadbea53320aaee7d61f7fe7d195babcd3102a8d2d31762a',
    'RELEASE_PINS': {'bin/control-plane': '1df716aee489c20d9587e59c85d9e6f96cf174178c1974fbf8e6c6159c2d1e13',
                     'bin/vmctl': '8a89e642212a34a53c2d17338e1f5e0c8a297a5eff9de67858ecac923d67b0b8',
                     'bin/node-agent': HELPER_A3,
                     'share/systemd/agents-cloud-control-plane.service': '6178afe76a9017ea54b966648e57d1e02f9507173e3bfa128251def59ae8f696',
                     'share/sysusers.d/agents-cloud-control-plane.conf': '648519acd4569dcfde2e61e528a42a86dcc79a403ded6265831bd3467e33663d'},
})
# History: release A2 of REV_S2, as W1' recorded it and the frozen r4 copy of W2' carries it.
REV_S2 = '49a1a075f98e798b0024433520bb9ae8edbd7d59'
REV_T2 = 'a10be53ce50c90e40f20ba460055e9d5ad7d7e2a'
REV_S2_AUDIT = ROOT / 'docs/runbooks/m5-helper-pair-audit-rev-s2.md'
REV_S2_AUDIT_SHA = 'baeb765090521e3765cabb91f76c2e9bb72ffb4fa73df46b122946a0cfb853e8'
W1P_REPORT = ROOT / 'docs/reports/m5-lab02-w1p-2026-11-22.md'
HELPER_A2 = 'c0ec99dca9543d5db1d1d6f96e9e6c713aa417a1f5def5518ea27f59416de38f'
HELPER_B2 = 'cc3de14f254317a8b78717aef11a3df4afbcfd62d3bcf3d026113b152571582e'
FROZEN_TOOL_A2 = ROOT / 'internal/m3teardown/testdata/install-m5-20261122/m5_lab02_install.py'
W1P_PINS = dict(W1PP_PINS, **{
    'RELEASE_VERSION': 'v0.0.0-lab+m5.49a1a075',
    'RELEASE_DIR_NAME': 'release-m3-49a1a075-20261122',
    'RELEASE_ARCHIVE_SHA': '87a794e3002d5ae37fce47385f5c79c8a9ef9e7ecbf652f4cbc9b59c1e298c0c',
    'RELEASE_MANIFEST_SHA': '57ad24f35c65c37a2a1846b939dba0ef41477f55fd14fd41a88f9b73420b0b0d',
    'RELEASE_COMPANION_SHA': 'f911414748768bd09ec32cb5eb40e68f57689e7a216358397081fb77934826b1',
    'RELEASE_KEY_ID': '84fb6c06ed8c30c027d7bb4869c6fd01a3957d401a967ea33ae0bcef182ceca7',
    'RELEASE_PINS': {'bin/control-plane': 'beef175e029ecbe7be97f7c11f31acd123bb4e56e26bb6835e8717ea91790df2',
                     'bin/vmctl': 'f911414748768bd09ec32cb5eb40e68f57689e7a216358397081fb77934826b1',
                     'bin/node-agent': HELPER_A2,
                     'share/systemd/agents-cloud-control-plane.service': '6178afe76a9017ea54b966648e57d1e02f9507173e3bfa128251def59ae8f696',
                     'share/sysusers.d/agents-cloud-control-plane.conf': '648519acd4569dcfde2e61e528a42a86dcc79a403ded6265831bd3467e33663d'},
})
# History: release A of the first pair, as W1 recorded it and the frozen r4 copy of W2 carries it.
REV_S = '188b31a03ad5dff4b2e92017af84e300a2f1895c'
FIRST_PAIR_AUDIT = ROOT / 'docs/runbooks/m5-helper-pair-audit.md'
FIRST_PAIR_AUDIT_SHA = 'ee2eec9e8a88be2edc4a0fedc41e8ad0c711a7749255a7f4a17e4be9b583ac12'
FROZEN_TOOL = ROOT / 'internal/m3teardown/testdata/install-m5-20261121/m5_lab02_install.py'
W1_PINS = dict(W1P_PINS, **{
    'RELEASE_VERSION': 'v0.0.0-lab+m5.188b31a0',
    'RELEASE_DIR_NAME': 'release-m3-188b31a0-20261121',
    'RELEASE_ARCHIVE_SHA': '8880aa692c52094d3a00a239fe46f47a4a4acb48055ee9f2e25849d394465398',
    'RELEASE_MANIFEST_SHA': '117e9b5ea535f3c03516d5bfd6beb8fe1f6faad3b453a4c7c26727ca9488b8f0',
    'RELEASE_COMPANION_SHA': '68c46778c87143c8bafbb88ffc6477931beb5b5f4ea56eba61df21238f8f79d4',
    'RELEASE_KEY_ID': '8712ed272aaefef4118fe81b4006dfcb08576aa3e5c6730b85d4477d9bccd1e5',
    'RELEASE_PINS': {'bin/control-plane': 'bc7b83b4a2fc6769334efb6ece81a563124fbeb7787b18f42c5c325c4304ee77',
                     'bin/vmctl': '68c46778c87143c8bafbb88ffc6477931beb5b5f4ea56eba61df21238f8f79d4',
                     'bin/node-agent': 'd9784ab021194f6563b5597d3b3e303368259e714e4482d31ea629a258912a8b',   # HELPER_A
                     'share/systemd/agents-cloud-control-plane.service': '6178afe76a9017ea54b966648e57d1e02f9507173e3bfa128251def59ae8f696',
                     'share/sysusers.d/agents-cloud-control-plane.conf': '648519acd4569dcfde2e61e528a42a86dcc79a403ded6265831bd3467e33663d'},
})
# The constants block that changes between releases: from PLACEHOLDER to GUEST_AGENT_SHA.
RELEASE_BLOCK = re.compile(r"^PLACEHOLDER = '<pinned at merge>'\n.*?^GUEST_AGENT_SHA = [^\n]*\n", re.M | re.S)


def w1pppp_report():
    """The merged W1'''' report. Until it records C.2 passed and has merged (and W1PPPP_C2_PENDING is
    emptied), every test that binds its values fails here: step 6b's C.2-dependent items."""
    if W1PPPP_REPORT is None or W1PPPP_C2_PENDING or not W1PPPP_REPORT.is_file():
        raise AssertionError('W1\u2057 report pending: the W1\u2057 report (#908) has not merged into this tree; '
                             'W1PPPP_C2_PENDING names %s' % (', '.join(W1PPPP_C2_PENDING) or 'nothing'))
    return W1PPPP_REPORT


def first_pair_manifest_a():
    """Release A's signed manifest, verbatim in the first-pair audit (item 2), plus its newline."""
    lines = [l.strip() for l in FIRST_PAIR_AUDIT.read_text().splitlines()
             if l.strip().startswith('{"format":1,') and '"version":"v0.0.0-lab+m5.188b31a0"' in l]
    assert len(lines) == 1, lines
    return lines[0] + '\n'


def report_manifest(path, version):
    """A release's signed manifest, verbatim in a W1 report's appendix, plus its newline."""
    lines = [l.strip() for l in path.read_text().splitlines()
             if l.strip().startswith('{"format":1,') and '"version":"%s"' % version in l]
    assert len(lines) == 1, (path.name, version, lines)
    return lines[0] + '\n'


def frozen_release_constants(path=FROZEN_TOOL):
    """RELEASE_* and GUEST_AGENT_SHA as a frozen r4 copy of the tool assigns them."""
    names = {}
    exec(compile(RELEASE_BLOCK.search(path.read_text()).group(0), str(path), 'exec'), {}, names)
    return names


def report_cell(path, label, text=None, prefix=False):
    """The first backticked 64-hex value in the table row of `path` whose first cell is `label`
    (or, with prefix, starts with it: a label that carries a size)."""
    head = '| %s' % label if prefix else '| %s |' % label
    rows = [l for l in (path.read_text() if text is None else text).splitlines() if l.startswith(head)]
    assert len(rows) == 1, (path.name, label, rows)
    return re.search(r'`([0-9a-f]{64})`', rows[0]).group(1)


def report_cells(path, label, text=None):
    """Every cell after the first of the one table row of `path` whose first cell is `label`."""
    rows = [l for l in (path.read_text() if text is None else text).splitlines() if l.startswith('| %s |' % label)]
    assert len(rows) == 1, (path.name, label, rows)
    return [c.strip() for c in rows[0].strip().strip('|').split('|')][1:]


def report_section(path, heading):
    """The text of `path` from the line `heading` to the next heading of any level."""
    text = path.read_text()
    start = text.index('\n%s\n' % heading) + 1
    match = re.search(r'^#', text[start + len(heading):], re.M)
    return text[start:start + len(heading) + match.start()] if match else text[start:]


def release_stage_fixture(root, version='v0.0.0-lab+m5.0123abcd'):
    """A C.2 stage: extracted/ release files, dist/ signed manifest and companion, trust/ key.

    Returns (extracted, values to patch into the tool)."""
    stage = root / 'release-m3-0123abcd-20261120'
    extracted, dist, trust = stage / 'extracted', stage / 'dist', stage / 'trust'
    for directory in (extracted / 'bin', extracted / 'share/systemd', extracted / 'share/sysusers.d', dist, trust):
        directory.mkdir(parents=True)
    contents = {name: name.encode() * 3 for name in FILLED['RELEASE_PINS']}
    contents['bin/guest-agent'] = b'guest-agent'
    for name, data in contents.items():
        (extracted / name).write_bytes(data)
    der = b'0*0\x05\x06\x03+ep\x03!\x00' + bytes(range(32))     # an Ed25519 SubjectPublicKeyInfo
    (trust / 'release-signing-test.pub.pem').write_text(
        '-----BEGIN PUBLIC KEY-----\n%s\n-----END PUBLIC KEY-----\n' % base64.b64encode(der).decode())
    base = 'agents-cloud-%s-linux-amd64' % version
    (dist / (base + '.vmctl')).write_bytes(b'companion')
    manifest = {'format': 1, 'version': version, 'key_id': sha(der), 'archive': {'name': base + '.tar.gz', 'sha256': sha(b'archive')},
                'files': [{'path': name, 'sha256': sha(data), 'size': len(data), 'mode': 493} for name, data in sorted(contents.items())]}
    (dist / (base + '.manifest.json')).write_text(json.dumps(manifest) + '\n')
    values = dict(RELEASE_VERSION=version, RELEASE_ARCHIVE_SHA=sha(b'archive'), RELEASE_KEY_ID=sha(der),
                  RELEASE_MANIFEST_SHA=sha((dist / (base + '.manifest.json')).read_bytes()), RELEASE_COMPANION_SHA=sha(b'companion'),
                  GUEST_AGENT_SHA=sha(contents['bin/guest-agent']),
                  RELEASE_PINS={name: sha(contents[name]) for name in FILLED['RELEASE_PINS']})
    return extracted, values


class PinTests(unittest.TestCase):
    def test_tool_carries_release_a5_and_the_reused_candidate(self):
        # Every tool value is filled from W1'''' B.2, the G4 delta and the REV_S5 audit; C.2 only
        # confirmed RELEASE_DIR_NAME and GUEST_AGENT_SHA, it filled nothing.
        self.assertEqual(tool.missing_pins(), [])
        for name, value in W1PPPP_PINS.items():
            self.assertEqual(getattr(tool, name), value, name)
        self.assertEqual(tool.RELEASE_VERSION, 'v0.0.0-lab+m5.' + REV_S5[:8])
        self.assertEqual(tool.RELEASE_DIR_NAME, 'release-m3-%s-20261204' % REV_S5[:8])
        self.assertEqual(tool.helper_a(), HELPER_A5)
        self.assertNotEqual(tool.helper_a(), HELPER_B5)
        self.assertEqual(str(tool.candidate_dir()), '/var/lib/agents-cloud/linux-images/candidate-aXSTmFd4')
        self.assertNotIn(tool.CANDIDATE_NAME, tool.FORBIDDEN_CANDIDATES)
        # The v2 retirement policy names release A5's node-agent at its content-addressed path.
        policy = tool.retirement_policy()
        self.assertEqual(policy['historical_helper_sha256'], HELPER_A5)
        self.assertEqual(policy['historical_helper_path'], '/opt/agents-cloud-services/releases/%s/node-agent' % HELPER_A5)
        # No value of release A, A2, A3 or A4 is left in the live tool.
        live = (LAB / 'm5_lab02_install.py').read_text()
        for old in (W1_PINS, W1P_PINS, W1PP_PINS, W1PPP_PINS):
            for name in ('RELEASE_ARCHIVE_SHA', 'RELEASE_MANIFEST_SHA', 'RELEASE_COMPANION_SHA', 'RELEASE_KEY_ID'):
                self.assertNotIn(old[name], live, name)
            for name in ('bin/control-plane', 'bin/vmctl', 'bin/node-agent'):
                self.assertNotIn(old['RELEASE_PINS'][name], live, name)
        self.assertNotIn('188b31a0-', live)
        self.assertNotIn('49a1a075-', live)
        self.assertNotIn('3cadf7d1-', live)
        self.assertNotIn('1931f0d5-', live)

    def test_w1pppp_c2_has_passed(self):
        # The one gate for W1'''' C.2 (runbook step 6b): the report has merged and records C.2 passed.
        report = w1pppp_report()
        self.assertEqual(tool.missing_pins(), [])
        tool.require_pins()
        self.assertEqual(str(tool.release_dir()), '/opt/agents-cloud-lab/%s/extracted' % tool.RELEASE_DIR_NAME)
        self.assertRegex(tool.RELEASE_DIR_NAME, r'^release-m3-%s-20[0-9]{6}$' % REV_S5[:8])
        self.assertTrue(report.is_file())

    def test_release_pins_are_the_rev_s5_audit_binaries(self):
        # The REV_S5 audit document at its approved bytes (re-freeze steps 4b-5, audit_evidence_sha256).
        text = AUDIT.read_text()
        self.assertEqual(sha(AUDIT.read_bytes()), AUDIT_EVIDENCE_SHA)
        self.assertIn('| `REV_S5` | `%s`' % REV_S5, text)
        self.assertIn('| `REV_T5` | `%s`' % REV_T5, text)
        self.assertIn('- **`HELPER_A5`** = `%s` (29,383,950 bytes).' % tool.helper_a(), text)
        self.assertIn('- **`HELPER_B5`** = `%s` (29,385,160 bytes).' % HELPER_B5, text)
        for binary, name in (('control-plane', 'bin/control-plane'), ('vmctl', 'bin/vmctl')):
            self.assertEqual(report_cell(AUDIT, '`%s`' % binary, text), tool.RELEASE_PINS[name], binary)
        self.assertEqual(report_cell(AUDIT, '`guest-agent`', text), tool.GUEST_AGENT_SHA)
        # The companion is release A5's own vmctl (the same Go build).
        self.assertEqual(tool.RELEASE_COMPANION_SHA, tool.RELEASE_PINS['bin/vmctl'])
        # The G12 REV_S5 delta reproduced the same binaries (G4: two cold head builds, identical;
        # condition 1 binds W1'''' to them). Its columns: REV_S4 rebuilt, = F4?, head build 1, head build 2.
        g4 = report_section(DELTA_REVIEW, '## G4. Release binaries (reproduced) and what changed')
        for binary, want in (('control-plane', tool.RELEASE_PINS['bin/control-plane']), ('vmctl', tool.RELEASE_PINS['bin/vmctl']),
                             ('node-agent', HELPER_A5), ('guest-agent', tool.GUEST_AGENT_SHA)):
            cells = report_cells(DELTA_REVIEW, '`%s`' % binary, g4)
            self.assertEqual(cells[2:4], ['`%s`' % want, 'identical'], binary)
        self.assertIn('- **`REV_S5` = `%s`**' % REV_S5, DELTA_REVIEW.read_text())

    def test_release_pins_are_the_w1pppp_signed_manifest(self):
        # Release A5's signed manifest as the W1'''' report records it verbatim (never the audit).
        text = report_manifest(w1pppp_report(), tool.RELEASE_VERSION)
        self.assertEqual(sha(text.encode()), tool.RELEASE_MANIFEST_SHA)
        manifest = json.loads(text)
        files = {f['path']: f['sha256'] for f in manifest['files']}
        self.assertEqual(len(files), len(manifest['files']))
        self.assertEqual(manifest['version'], tool.RELEASE_VERSION)
        self.assertEqual(manifest['source_commit'], REV_S5)
        self.assertEqual(manifest['key_id'], tool.RELEASE_KEY_ID)
        self.assertEqual(manifest['archive']['sha256'], tool.RELEASE_ARCHIVE_SHA)
        self.assertEqual(manifest['archive']['name'], 'agents-cloud-%s-linux-amd64.tar.gz' % tool.RELEASE_VERSION)
        for name, value in tool.RELEASE_PINS.items():
            self.assertEqual(files[name], value, name)
        self.assertEqual(files['bin/guest-agent'], tool.GUEST_AGENT_SHA)
        self.assertEqual(tool.RELEASE_COMPANION_SHA, files['bin/vmctl'])

    def test_pins_are_the_w1pppp_reports_tables(self):
        # The W1'''' report records release A5's signed manifest (never the audit). It must be the
        # final report: C.2 passed on lab02, nothing left to fill. All labels (frozen inputs, the
        # B.2 table, the W1'''' release bindings, the C.2 table's release dir on lab02 and the
        # guest-agent reuse sentence) are those of the merged W1'''' report (#908, merge c40f31b2).
        report = w1pppp_report()
        text = report.read_text()
        flat = ' '.join(text.split())
        self.assertEqual(re.findall(r'TBD[-A-Z0-9]*', text), [], "the W1'''' report is still a draft")
        self.assertRegex(text.splitlines()[0], r'C\.2 passed')
        self.assertNotIn('not yet run', text)
        self.assertEqual(report_cells(report, '`REV_S5`', text)[0].split()[0], '`%s`' % REV_S5)
        self.assertEqual(report_cells(report, '`REV_T5`', text)[0].split()[0], '`%s`' % REV_T5)
        self.assertEqual(report_cells(report, '`VER`', text)[0], '`%s`' % tool.RELEASE_VERSION)
        day = re.fullmatch(r'`(20[0-9]{6})`.*', report_cells(report, "`DAY1\u2057` (B.2 build day, C.2's `DAY`)", text)[0]).group(1)
        self.assertEqual(tool.RELEASE_DIR_NAME, 'release-m3-%s-%s' % (REV_S5[:8], day))
        # C.2 verified and extracted release A5 there on lab02 (the C.2 table's A5 column), and its
        # extracted guest agent is the pinned one (the guest-agent reuse check).
        self.assertTrue(report_cells(report, '**release dir on lab02**', text)[0].startswith(
            '**`/opt/agents-cloud-lab/%s`**' % tool.RELEASE_DIR_NAME))
        self.assertIn("lab02's `%s/extracted/bin/guest-agent` are both `%s`" % (tool.RELEASE_DIR_NAME, tool.GUEST_AGENT_SHA), flat)
        self.assertIn('So `%s` is reused, and B.3 was not run.' % tool.CANDIDATE_NAME, flat)
        for label, value in (('**archive** (`.tar.gz`)', tool.RELEASE_ARCHIVE_SHA), ('**manifest** (', tool.RELEASE_MANIFEST_SHA),
                             ('**companion** (`.vmctl`, ', tool.RELEASE_COMPANION_SHA),
                             ("manifest **`key_id`** (= SHA-256 of the key's SPKI DER, recomputed on the Mac", tool.RELEASE_KEY_ID)):
            self.assertEqual(report_cell(report, label, text, prefix=True), value, label)
        # Every signed bin/ row of A5 equals its required (G4) value; B5 is the same release but
        # for bin/node-agent (HELPER_B5). The share/ rows are bound by the verbatim manifest.
        signed = report_section(report, '### W1\u2057 release bindings (G12 REV_S5 condition 1, audit A5.4 item 4)')
        for name in sorted(n for n in tool.RELEASE_PINS if n.startswith('bin/') and n != 'bin/node-agent') + ['bin/guest-agent']:
            want = tool.GUEST_AGENT_SHA if name == 'bin/guest-agent' else tool.RELEASE_PINS[name]
            cells = report_cells(report, '`%s`' % name, signed)
            self.assertEqual(re.search(r'`([0-9a-f]{64})`', cells[0]).group(1), want, name)
            self.assertEqual(re.search(r'`([0-9a-f]{64})`', cells[1]).group(1), want, name)
            self.assertIn(': **equal**', cells[1], name)
            self.assertEqual(cells[2], 'same: **equal to A5**', name)
        cells = report_cells(report, '`bin/node-agent`', signed)
        self.assertEqual([re.search(r'`([0-9a-f]{64})`', c).group(1) for c in cells[1:3]], [tool.helper_a(), HELPER_B5])
        self.assertIn('No signed row differs from its required value.', ' '.join(signed.split()))
        self.assertIn('manifest_cmp=0\n', text)
        self.assertIn('helper_a %s\nhelper_b %s\n' % (tool.helper_a(), HELPER_B5), text)
        # M5-H2 for the REV_S5 pair is quoted in the report, with the audit hash it approved.
        self.assertIn(AUDIT_EVIDENCE_SHA, text)

    def test_candidate_is_w1s_reused_unchanged(self):
        # The candidate embeds release A's guest agent, which releases A2, A3, A4 and A5 carry byte for byte.
        self.assertEqual(tool.GUEST_AGENT_SHA, W1_PINS['GUEST_AGENT_SHA'])
        resume = W1_RESUME.read_text()
        self.assertIn('| `CANDIDATE_NAME` | `%s` (`%s`) |' % (tool.CANDIDATE_NAME, tool.candidate_dir()), resume)
        for name, label in (('root.ext4', '`root.ext4` (artifact policy `rootfs`)'), ('data.ext4', '`data.ext4` (artifact policy `data_disk`)'),
                            ('build-manifest.json', '`build-manifest.json`'), ('SHA256SUMS', '`SHA256SUMS`')):
            self.assertEqual(report_cell(W1_RESUME, label), tool.CANDIDATE_PINS[name], name)
        self.assertEqual(report_cell(W1_RESUME, 'guest agent (embedded, `SHA256SUMS` row)'), tool.GUEST_AGENT_SHA)
        # The candidate's manifest (all keys but inputs) as minimal-verify.sh printed it.
        row = next(l for l in resume.splitlines() if l.startswith('| manifest (all keys but `inputs`) |'))
        self.assertEqual(json.loads(re.search(r'`(\{.*\})`', row).group(1)), tool.CANDIDATE_MANIFEST)

    def test_release_a4_is_history_in_the_frozen_copy(self):
        # r4's W2''' copy keeps release A4, bound to the REV_S4 audit and the W1''' report (step 6b, #799).
        frozen = frozen_release_constants(FROZEN_TOOL_A4)
        self.assertEqual(sorted(frozen), sorted([n for n in W1PPP_PINS if not n.startswith('CANDIDATE_')] + ['PLACEHOLDER']))
        for name, value in frozen.items():
            self.assertEqual(value, W1PPP_PINS.get(name, tool.PLACEHOLDER), name)
        audit = REV_S4_AUDIT.read_text()
        self.assertEqual(sha(REV_S4_AUDIT.read_bytes()), REV_S4_AUDIT_SHA)
        self.assertIn('| `REV_S4` | `%s`' % REV_S4, audit)
        self.assertIn('| `REV_T4` | `%s`' % REV_T4, audit)
        self.assertIn('- **`HELPER_A4`** = `%s` (29,199,666 bytes).' % HELPER_A4, audit)
        self.assertIn('- **`HELPER_B4`** = `%s` (29,199,300 bytes).' % HELPER_B4, audit)
        text = report_manifest(W1PPP_REPORT, frozen['RELEASE_VERSION'])
        self.assertEqual(sha(text.encode()), frozen['RELEASE_MANIFEST_SHA'])
        manifest = json.loads(text)
        files = {f['path']: f['sha256'] for f in manifest['files']}
        self.assertEqual((manifest['version'], manifest['source_commit'], manifest['key_id'], manifest['archive']['sha256']),
                         (frozen['RELEASE_VERSION'], REV_S4, frozen['RELEASE_KEY_ID'], frozen['RELEASE_ARCHIVE_SHA']))
        for name, value in frozen['RELEASE_PINS'].items():
            self.assertEqual(files[name], value, name)
        self.assertEqual(files['bin/guest-agent'], tool.GUEST_AGENT_SHA)
        report = W1PPP_REPORT.read_text()
        self.assertIn('helper_a %s\nhelper_b %s\n' % (HELPER_A4, HELPER_B4), report)
        self.assertTrue(report_cells(W1PPP_REPORT, '**release dir on lab02**', report)[0].startswith(
            '**`/opt/agents-cloud-lab/%s`**' % frozen['RELEASE_DIR_NAME']))
        # Outside the release block the live tool is the W2''' one, byte for byte (step 6b changes values only).
        live = (LAB / 'm5_lab02_install.py').read_text()
        self.assertEqual(RELEASE_BLOCK.sub('', live, count=1), RELEASE_BLOCK.sub('', FROZEN_TOOL_A4.read_text(), count=1))
        self.assertNotEqual(RELEASE_BLOCK.search(live).group(0), RELEASE_BLOCK.search(FROZEN_TOOL_A4.read_text()).group(0))

    def test_release_a3_is_history_in_the_frozen_copy(self):
        # r4's W2'' copy keeps release A3, bound to the REV_S3 audit and the W1'' report (step 6b, #623).
        frozen = frozen_release_constants(FROZEN_TOOL_A3)
        self.assertEqual(sorted(frozen), sorted([n for n in W1PP_PINS if not n.startswith('CANDIDATE_')] + ['PLACEHOLDER']))
        for name, value in frozen.items():
            self.assertEqual(value, W1PP_PINS.get(name, tool.PLACEHOLDER), name)
        audit = REV_S3_AUDIT.read_text()
        self.assertEqual(sha(REV_S3_AUDIT.read_bytes()), REV_S3_AUDIT_SHA)
        self.assertIn('| `REV_S3` | `%s`' % REV_S3, audit)
        self.assertIn('| `REV_T3` | `%s`' % REV_T3, audit)
        self.assertIn('- **`HELPER_A3`** = `%s` (29,197,403 bytes).' % HELPER_A3, audit)
        self.assertIn('- **`HELPER_B3`** = `%s` (29,197,573 bytes).' % HELPER_B3, audit)
        text = report_manifest(W1PP_REPORT, frozen['RELEASE_VERSION'])
        self.assertEqual(sha(text.encode()), frozen['RELEASE_MANIFEST_SHA'])
        manifest = json.loads(text)
        files = {f['path']: f['sha256'] for f in manifest['files']}
        self.assertEqual((manifest['version'], manifest['source_commit'], manifest['key_id'], manifest['archive']['sha256']),
                         (frozen['RELEASE_VERSION'], REV_S3, frozen['RELEASE_KEY_ID'], frozen['RELEASE_ARCHIVE_SHA']))
        for name, value in frozen['RELEASE_PINS'].items():
            self.assertEqual(files[name], value, name)
        self.assertEqual(files['bin/guest-agent'], tool.GUEST_AGENT_SHA)
        report = W1PP_REPORT.read_text()
        self.assertIn('helper_a %s\nhelper_b %s\n' % (HELPER_A3, HELPER_B3), report)
        self.assertTrue(report_cells(W1PP_REPORT, '**release dir on lab02**', report)[0].startswith(
            '**`/opt/agents-cloud-lab/%s`**' % frozen['RELEASE_DIR_NAME']))
        # Outside the release block the live tool is the W2'' one, byte for byte (step 6b changes values only).
        live = (LAB / 'm5_lab02_install.py').read_text()
        self.assertEqual(RELEASE_BLOCK.sub('', live, count=1), RELEASE_BLOCK.sub('', FROZEN_TOOL_A3.read_text(), count=1))
        self.assertNotEqual(RELEASE_BLOCK.search(live).group(0), RELEASE_BLOCK.search(FROZEN_TOOL_A3.read_text()).group(0))

    def test_release_a2_is_history_in_the_frozen_copy(self):
        # r4's W2' copy keeps release A2, bound to the REV_S2 audit and the W1' report (step 7, #567).
        frozen = frozen_release_constants(FROZEN_TOOL_A2)
        self.assertEqual(sorted(frozen), sorted([n for n in W1P_PINS if not n.startswith('CANDIDATE_')] + ['PLACEHOLDER']))
        for name, value in frozen.items():
            self.assertEqual(value, W1P_PINS.get(name, tool.PLACEHOLDER), name)
        audit = REV_S2_AUDIT.read_text()
        self.assertEqual(sha(REV_S2_AUDIT.read_bytes()), REV_S2_AUDIT_SHA)
        self.assertIn('| `REV_S2` | `%s`' % REV_S2, audit)
        self.assertIn('- **`HELPER_A2`** = `%s` (29,123,550 bytes).' % HELPER_A2, audit)
        self.assertIn('- **`HELPER_B2`** = `%s` (29,124,008 bytes).' % HELPER_B2, audit)
        text = report_manifest(W1P_REPORT, frozen['RELEASE_VERSION'])
        self.assertEqual(sha(text.encode()), frozen['RELEASE_MANIFEST_SHA'])
        manifest = json.loads(text)
        files = {f['path']: f['sha256'] for f in manifest['files']}
        self.assertEqual((manifest['version'], manifest['source_commit'], manifest['key_id'], manifest['archive']['sha256']),
                         (frozen['RELEASE_VERSION'], REV_S2, frozen['RELEASE_KEY_ID'], frozen['RELEASE_ARCHIVE_SHA']))
        for name, value in frozen['RELEASE_PINS'].items():
            self.assertEqual(files[name], value, name)
        self.assertEqual(files['bin/guest-agent'], tool.GUEST_AGENT_SHA)
        self.assertIn('helper_a %s\nhelper_b %s\n' % (HELPER_A2, HELPER_B2), W1P_REPORT.read_text())
        # Outside the release block the live tool is the W2' one, byte for byte (step 6b changes values only).
        live = (LAB / 'm5_lab02_install.py').read_text()
        self.assertEqual(RELEASE_BLOCK.sub('', live, count=1), RELEASE_BLOCK.sub('', FROZEN_TOOL_A2.read_text(), count=1))
        self.assertNotEqual(RELEASE_BLOCK.search(live).group(0), RELEASE_BLOCK.search(FROZEN_TOOL_A2.read_text()).group(0))

    def test_release_a_is_history_in_the_frozen_copy(self):
        # r4's frozen copy keeps release A, bound to the first-pair audit at its own hash.
        frozen = frozen_release_constants()
        self.assertEqual(sorted(frozen), sorted([n for n in W1_PINS if not n.startswith('CANDIDATE_')] + ['PLACEHOLDER']))
        for name, value in frozen.items():
            self.assertEqual(value, W1_PINS.get(name, tool.PLACEHOLDER), name)
        self.assertEqual(sha(FIRST_PAIR_AUDIT.read_bytes()), FIRST_PAIR_AUDIT_SHA)
        text = first_pair_manifest_a()
        self.assertEqual(sha(text.encode()), frozen['RELEASE_MANIFEST_SHA'])
        manifest = json.loads(text)
        files = {f['path']: f['sha256'] for f in manifest['files']}
        self.assertEqual((manifest['version'], manifest['source_commit'], manifest['key_id'], manifest['archive']['sha256']),
                         (frozen['RELEASE_VERSION'], REV_S, frozen['RELEASE_KEY_ID'], frozen['RELEASE_ARCHIVE_SHA']))
        for name, value in frozen['RELEASE_PINS'].items():
            self.assertEqual(files[name], value, name)
        self.assertEqual(files['bin/guest-agent'], tool.GUEST_AGENT_SHA)
        # Outside the release block the live tool is the frozen one, byte for byte (step 7 changes values only).
        live = (LAB / 'm5_lab02_install.py').read_text()
        self.assertEqual(RELEASE_BLOCK.sub('', live, count=1), RELEASE_BLOCK.sub('', FROZEN_TOOL.read_text(), count=1))
        self.assertNotEqual(RELEASE_BLOCK.search(live).group(0), RELEASE_BLOCK.search(FROZEN_TOOL.read_text()).group(0))

    def test_release_stage_identity_binds_the_signed_manifest_companion_and_key(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(tool, 'ROOT_UID', os.getuid()):
            extracted, values = release_stage_fixture(Path(directory))
            with mock.patch.object(tool, 'release_dir', return_value=extracted), filled(**values):
                tool.check_release()
            stage, base = extracted.parent, 'agents-cloud-v0.0.0-lab+m5.0123abcd-linux-amd64'
            manifest = json.loads((stage / 'dist' / (base + '.manifest.json')).read_text())
            wrong = {
                'manifest hash': (dict(values, RELEASE_MANIFEST_SHA='0' * 64), 'release stage file differs: %s.manifest.json' % base),
                'companion': (dict(values, RELEASE_COMPANION_SHA='0' * 64), 'release stage file differs: %s.vmctl' % base),
                'key id': (dict(values, RELEASE_KEY_ID='0' * 64), 'trusted release key differs'),
                'archive': (dict(values, RELEASE_ARCHIVE_SHA='0' * 64), 'signed release manifest differs from the release pins'),
                'guest agent': (dict(values, GUEST_AGENT_SHA='0' * 64), 'signed release manifest differs from the release pins'),
                'other release': (dict(values, RELEASE_VERSION='v0.0.0-lab+m5.89abcdef'), 'release stage file differs'),
            }
            for case, (patched, message) in wrong.items():
                with mock.patch.object(tool, 'release_dir', return_value=extracted), filled(**patched):
                    with self.assertRaisesRegex(tool.Refused, re.escape(message), msg=case):
                        tool.check_release()
            # A manifest whose entries disagree with an extracted file, re-pinned so only the entry differs.
            for case, change in (('entry', lambda m: m['files'][0].update(sha256='0' * 64)), ('version', lambda m: m.update(version='v0.0.0-lab+m5.89abcdef')),
                                 ('key_id', lambda m: m.update(key_id='0' * 64)), ('duplicate entry', lambda m: m['files'].append(dict(m['files'][0])))):
                changed = json.loads(json.dumps(manifest))
                change(changed)
                path = stage / 'dist' / (base + '.manifest.json')
                path.write_text(json.dumps(changed) + '\n')
                with mock.patch.object(tool, 'release_dir', return_value=extracted), filled(**dict(values, RELEASE_MANIFEST_SHA=sha(path.read_bytes()))):
                    with self.assertRaisesRegex(tool.Refused, 'signed release manifest differs', msg=case):
                        tool.check_release()
            path.write_text(json.dumps(manifest) + '\n')
            key = stage / 'trust' / 'release-signing-test.pub.pem'
            one = key.read_text()
            for case, text in (('not a key', 'not a key\n'), ('two keys', one + one)):
                key.write_text(text)
                with mock.patch.object(tool, 'release_dir', return_value=extracted), filled(**values):
                    with self.assertRaisesRegex(tool.Refused, 'not one PEM public key', msg=case):
                        tool.check_release()

    def test_pinned_release_and_candidate_refuse_other_bytes(self):
        # The real pins (no patching of any pin) against a release and a candidate whose
        # bytes are not the pinned ones: every byte-level check refuses.
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(tool, 'ROOT_UID', os.getuid()):
            extracted, _ = release_stage_fixture(Path(directory), version=tool.RELEASE_VERSION)
            with mock.patch.object(tool, 'release_dir', return_value=extracted):
                with self.assertRaisesRegex(tool.Refused, 'release file differs: bin/control-plane'):
                    tool.check_release()
        with sandbox() as root:
            candidate, pins, agent, _ = candidate_fixture(root, name=tool.CANDIDATE_NAME)
            for name in ('build-manifest.json', 'SHA256SUMS'):
                self.assertNotEqual(pins[name], tool.CANDIDATE_PINS[name])
            with self.assertRaisesRegex(tool.Refused, 'candidate file differs: build-manifest.json'):
                tool.candidate_pins()
            # Only the image pins wrong (the fixture's manifest and sums re-pinned, agent too).
            with mock.patch.object(tool, 'CANDIDATE_PINS', dict(tool.CANDIDATE_PINS, **{k: pins[k] for k in ('build-manifest.json', 'SHA256SUMS')})), \
                    mock.patch.object(tool, 'GUEST_AGENT_SHA', agent):
                with self.assertRaisesRegex(tool.Refused, 'candidate image pin differs: root.ext4'):
                    tool.candidate_pins()
            with mock.patch.object(tool, 'CANDIDATE_PINS', dict(tool.CANDIDATE_PINS, **{k: pins[k] for k in ('build-manifest.json', 'SHA256SUMS')})):
                with self.assertRaisesRegex(tool.Refused, "candidate guest agent differs from release A's agent"):
                    tool.candidate_pins()
        # One hex digit off in any pin is a different value, never a malformed one: only
        # the bytes on lab02 can refuse it, which the checks above do.
        with filled(CANDIDATE_PINS=dict(W1PPPP_PINS['CANDIDATE_PINS'], **{'root.ext4': '4' + W1PPPP_PINS['CANDIDATE_PINS']['root.ext4'][1:]})):
            self.assertEqual(tool.missing_pins(), [])

    def test_unfilled_pins_still_refuse(self):
        unfilled = {name: (dict.fromkeys(value, tool.PLACEHOLDER) if isinstance(value, dict) else tool.PLACEHOLDER)
                    for name, value in FILLED.items()}
        with filled(**unfilled):
            missing = tool.missing_pins()
            for name in ('RELEASE_VERSION', 'RELEASE_DIR_NAME', 'RELEASE_ARCHIVE_SHA', 'RELEASE_MANIFEST_SHA', 'RELEASE_COMPANION_SHA',
                         'RELEASE_KEY_ID', 'GUEST_AGENT_SHA', 'CANDIDATE_NAME'):
                self.assertIn(name, missing)
            for name in FILLED['RELEASE_PINS']:
                self.assertIn('RELEASE_PINS[%s]' % name, missing)
            for name in FILLED['CANDIDATE_PINS']:
                self.assertIn('CANDIDATE_PINS[%s]' % name, missing)
            with self.assertRaisesRegex(tool.Refused, 'pins not filled'):
                tool.require_pins()
        self.assertEqual(tool.PLACEHOLDER, '<pinned at merge>')

    def test_filled_pins_pass_and_each_malformed_value_is_named(self):
        with filled():
            self.assertEqual(tool.missing_pins(), [])
        cases = {'RELEASE_VERSION': 'v0.0.0-lab+m3.0123abcd', 'RELEASE_DIR_NAME': 'release-m3-ffffffff-20261120',
                 'RELEASE_ARCHIVE_SHA': 'A' * 64, 'GUEST_AGENT_SHA': 'b' * 63, 'CANDIDATE_NAME': 'candidate-tdhzf2wX'}
        for name, bad in cases.items():
            with filled(**{name: bad}):
                self.assertIn(name, tool.missing_pins(), name)
        with filled(RELEASE_PINS=dict(FILLED['RELEASE_PINS'], extra='0' * 64)):
            self.assertIn('RELEASE_PINS', tool.missing_pins())
        with filled(CANDIDATE_PINS=dict(FILLED['CANDIDATE_PINS'], **{'root.ext4': tool.PLACEHOLDER})):
            self.assertEqual(tool.missing_pins(), ['CANDIDATE_PINS[root.ext4]'])

    def test_every_mutating_or_reviewing_command_refuses_unfilled_pins_before_any_host_change(self):
        unfilled = {name: (dict.fromkeys(value, tool.PLACEHOLDER) if isinstance(value, dict) else tool.PLACEHOLDER)
                    for name, value in FILLED.items()}
        argvs = (['data-fs'], ['route-account', '--public-key-file', '/nonexistent'], ['cp-prepare'], ['cp-start'],
                 ['node-prepare', '--reserved-node-id', 'a' * 32, '--ticket-file', '/nonexistent'], ['plan-review'],
                 ['apply-verify', '--attempt', 'apply', '--result-file', '/nonexistent'])
        for argv in argvs:
            with sandbox():
                host = FakeHost()
                err = io.StringIO()
                with filled(**unfilled), mock.patch.object(tool, 'run', host), contextlib.redirect_stderr(err):
                    self.assertEqual(tool.main(argv), 2, argv)
                self.assertIn('pins not filled', json.loads(err.getvalue())['refused'])
                self.assertEqual(host.calls, [])
                self.assertFalse(tool.STATE.exists())
                self.assertFalse(tool.LAB_IMAGE_DIR.exists())

    def test_m3_tool_is_unchanged(self):
        self.assertEqual(sha((LAB / 'm3_lab02_install.py').read_bytes()), M3_TOOL_SHA)


# ---- capacity ----------------------------------------------------------------

class CapacityTests(unittest.TestCase):
    def independent_chain(self, capacity):
        """Re-derive each admission of the M5 chain from the cited Go formulas; return the
        first (actor, step) that refuses with the given disk limit, or None."""
        m, d, s = 512, 3072, 512
        copy = m + d + 64                      # B in the CP, the per-copy unit in the helper
        machine = d + s                        # retained machine disk (both)
        cp = [('create', 0, machine),          # admission.go: disk+snapshot
              ('E.4', machine, 3 * copy),      # checkpoint.go: disk := 3 * (mem + disk + 64)
              ('F.3', 3 * copy + machine, 0),  # checkpoint_resume.go: first resume, no disk
              ('I.4', machine + 2 * copy, copy),          # after F.5 (3B -> 2B); transition adds B
              ('K.1 suspend', machine + 3 * copy, 3 * copy),
              ('K.1 resume', machine + 6 * copy, 0)]
        helper = [('create', 0, machine),
                  ('E.4', machine, 2 * copy),     # fleet_checkpoint.go suspend: 2*(mem+disk+64)
                  ('F.3', machine + 2 * copy, copy),  # resume: + mem+disk+64
                  ('I.5', machine + 2 * copy, copy),  # after F.5 disposal; transition launch copy
                  ('K.1 suspend', machine + 3 * copy, 2 * copy),
                  ('K.1 resume', machine + 5 * copy, copy)]
        for actor, steps in (('cp', cp), ('helper', helper)):
            for name, used, add in steps:
                if used + add > capacity:
                    return actor, name
        return None

    def test_chain_peak_is_derived_and_bound_into_every_capacity(self):
        steps, peak = tool.chain_requirements()
        self.assertEqual(peak, 25472)
        self.assertEqual(peak, tool.CHAIN_DISK_MIB)
        self.assertEqual(tool.CAPACITY, {'uid_base': 200000, 'gid_base': 200000, 'vcpus': 1, 'memory_mib': 1024, 'disk_mib': 25472})
        self.assertEqual(tool.CP_NODE_CAPACITY, {'vcpus': 1, 'memory_mib': 1024, 'disk_mib': 25472, 'maintenance': False})
        self.assertEqual(tool.CP_PROJECT_QUOTA, {'pool': 'lab', 'machines': 1, 'vcpus': 1, 'memory_mib': 1024, 'disk_mib': 25472})
        self.assertEqual(tool.QUALIFICATION_RESERVE, {'vcpus': 1, 'memory_mib': 1024, 'disk_mib': 3584})
        checked = {(a, s): c for a, s, c, _ in steps}
        self.assertEqual(checked[('cp', 'E.4 suspend')], 14528)
        self.assertEqual(checked[('cp', 'I.4 transition admission')], 14528)
        self.assertEqual(checked[('cp', 'K.1 successor suspend')], 25472)
        self.assertEqual(checked[('helper', 'F.3 resume claim')], 14528)
        self.assertEqual(checked[('helper', 'I.5 transition launch')], 14528)
        self.assertEqual(checked[('helper', 'K.1 successor suspend')], 21824)
        self.assertEqual(checked[('helper', 'K.1 ordinary resume')], 25472)

    def test_independent_derivation_passes_at_the_capacity_and_refuses_one_mib_below(self):
        self.assertIsNone(self.independent_chain(tool.CHAIN_DISK_MIB))
        self.assertEqual(self.independent_chain(tool.CHAIN_DISK_MIB - 1), ('cp', 'K.1 suspend'))
        # The 19 November M3 capacity refuses the very first checkpoint.
        self.assertEqual(self.independent_chain(12288), ('cp', 'E.4'))
        # The image's default shape (1024/3072/3072) would need 31104: the chosen shape is smaller.
        self.assertEqual(tool.chain_requirements(dict(tool.SHAPE, memory_mib=1024, snapshot_mib=3072))[1], 31104)

    def test_tool_model_agrees_with_independent_derivation_for_other_shapes(self):
        for shape in (dict(tool.SHAPE), dict(tool.SHAPE, memory_mib=1024, disk_mib=4096, snapshot_mib=2048)):
            _, peak = tool.chain_requirements(shape)
            copy = shape['memory_mib'] + shape['disk_mib'] + 64
            machine = shape['disk_mib'] + shape['snapshot_mib']
            self.assertEqual(peak, machine + 6 * copy)

    def test_cited_go_formulas_are_still_the_product_formulas(self):
        self.assertIn('disk := 3 * (c.Template.MemoryMiB + c.Template.DiskMiB + 64)', go('internal/machines/checkpoint.go'))
        self.assertIn('additionalDisk = old.Template.MemoryMiB + old.Template.DiskMiB + 64', go('internal/machines/checkpoint_transition_admission.go'))
        self.assertIn('if retry {\n\t\tadditionalDisk = old.Template.MemoryMiB', go('internal/machines/checkpoint_resume.go'))
        self.assertIn('SET disk_mib=disk_mib-$2 WHERE checkpoint_id=$1 AND released_at IS NULL AND disk_mib=3*$2', go('internal/machines/checkpoint_resume_disposal.go'))
        self.assertIn('resources.DiskMiB += 2 * (c.Resources.MemoryMiB + c.Resources.DiskMiB + 64)', go('internal/hostruntime/fleet_checkpoint.go'))
        self.assertIn('resources.DiskMiB += c.Manifest.Resources.MemoryMiB + c.Manifest.Resources.DiskMiB + 64', go('internal/hostruntime/fleet_checkpoint.go'))
        self.assertIn('usage.DiskMiB += c.Manifest.Resources.MemoryMiB + c.Manifest.Resources.DiskMiB + 64', go('internal/hostruntime/checkpoint_transition_launch_linux.go'))
        self.assertIn('g.diskMiB += 2 * (c.Resources.MemoryMiB + c.Resources.DiskMiB + 64)', go('internal/hostruntime/checkpoint_projection.go'))
        self.assertIn('r.DiskMiB += shape.DiskBudgetMiB()', go('internal/hostruntime/fleet_resources.go'))
        self.assertIn('st.Bavail*uint64(st.Bsize) < uint64(diskMiB+768)<<20', go('internal/hostruntime/fleet_linux.go'))
        self.assertIn('diskMiB += f.qualification.reserve.DiskMiB', go('internal/hostruntime/qualification_lane.go'))
        self.assertIn('if capture {\n\t\tneed *= 2', go('internal/hostruntime/checkpoint_backend_linux.go'))
        self.assertIn('diskMiB <= r.Fleet.DiskMiB', go('internal/hostruntime/resource_envelope.go'))

    def test_lab_filesystem_size_covers_the_helper_free_space_check_at_the_peak(self):
        need = tool.data_fs_need_mib()
        reserve = tool.QUALIFICATION_RESERVE['disk_mib']
        self.assertEqual(need, (25472 + 3584 + 768) + (25472 + 3584 + 3072 + 1024))
        self.assertEqual(need, 4 * 3584 + 12 * 3648 + 1792 + 3072)   # 4M + 12c + 1792 + I (sizing report)
        self.assertEqual(tool.LAB_IMAGE_FILES_MIB, 3072)
        # With every reservation and a running qualification already written, the free
        # space left still satisfies fleetHostResourceCapacity at the peak.
        occupied = tool.CHAIN_DISK_MIB + reserve + tool.LAB_IMAGE_FILES_MIB + tool.STATE_MARGIN_MIB
        self.assertGreaterEqual(need - occupied, tool.CHAIN_DISK_MIB + reserve + 768)
        # checkpointSpace's doubled capture check is weaker than that at any suspend.
        self.assertLess(2 * tool.COPY_MIB, tool.CHAIN_DISK_MIB + reserve + 768)
        image = tool.lab_image_mib()
        self.assertEqual(image, 65536)
        self.assertEqual(image % 1024, 0)
        self.assertGreaterEqual(image * (100 - tool.XFS_OVERHEAD_PERCENT) / 100, need)
        self.assertEqual(tool.data_free_need_mib(), need - 3072)
        self.assertLess(tool.lab_image_mib(need - 2048), image)

    def test_lab_filesystem_leaves_the_g4_pre_claim_floor_at_f3(self):
        # PR #483 refuses the fault unless the workspace has 2 x (memory + disk + 64) + 768 MiB
        # free; fleet_capacity itself needs every reservation plus the reserve plus 768 at F.3.
        need = tool.data_fs_need_mib()
        held_after_e4 = 3584 + 2 * tool.COPY_MIB
        occupied = held_after_e4 + tool.QUALIFICATION_RESERVE['disk_mib'] + tool.LAB_IMAGE_FILES_MIB + tool.STATE_MARGIN_MIB
        free = need - occupied
        floor = 2 * tool.COPY_MIB + 768
        self.assertEqual(floor, 8064)
        self.assertGreaterEqual(free, held_after_e4 + tool.COPY_MIB + tool.QUALIFICATION_RESERVE['disk_mib'] + 768)
        self.assertGreaterEqual(free, floor)

    def test_memory_policy_fits_capacity_plus_reserve(self):
        host = tool.MEMORY_POLICY['host']
        self.assertGreaterEqual(host['runtime_budget_bytes'], (tool.CAPACITY['memory_mib'] + tool.QUALIFICATION_RESERVE['memory_mib']) << 20)
        self.assertLessEqual(sum(host.values()), 15 << 30)

    def test_shape_is_the_minimal_image_at_its_floor(self):
        # Field order is the Go Shape's JSON order (internal/runtimeprofile/shape.go), so the
        # digest is the product's runtime_profile_sha256; the desktop example uses the same form.
        desktop = json.loads(go('examples/linux-onboarding/desktop-template.json'))
        self.assertEqual(list(tool.SHAPE), list(desktop['runtime_profile']))
        self.assertEqual(sha(json.dumps(desktop['runtime_profile'], separators=(',', ':')).encode()), desktop['runtime_profile_sha256'])
        self.assertEqual(tool.SHAPE, {'version': 1, 'vcpus': 1, 'memory_mib': 512, 'overhead_mib': 512, 'disk_mib': 3072,
                                      'snapshot_mib': 512, 'pids_max': 64})
        self.assertEqual(tool.SHAPE_SHA, '0881026eb8e87a5595f6368f9b9a7d19bbda69e117e38999cdffbd4535ac44c1')
        # Only memory_mib and snapshot_mib differ from the minimal image's product shape.
        fixture = re.search(r'^SHAPE = dict\((.*)\)$', (LAB / 'linux_product_fixture.py').read_text(), re.M).group(1)
        default = {k: int(v) for k, v in (x.split('=') for x in fixture.split(','))}
        self.assertEqual({k for k in default if default[k] != tool.SHAPE[k]}, {'memory_mib', 'snapshot_mib'})
        # disk_mib is exactly root+data: validateDiskArtifactBudget refuses less.
        self.assertEqual(tool.SHAPE['disk_mib'], tool.LAB_IMAGE_FILES_MIB)
        self.assertIn('if total > p.RuntimeShape().DiskMiB<<20 {', go('internal/hostruntime/artifact_bounds.go'))
        # memory_mib is above the product floor (Shape.Valid) and below the image default.
        self.assertIn('s.MemoryMiB >= 128', go('internal/runtimeprofile/shape.go'))
        self.assertLess(tool.SHAPE['memory_mib'], default['memory_mib'])
        self.assertEqual(tool.CP_TEMPLATE['runtime_profile'], tool.SHAPE)
        self.assertEqual(tool.CP_TEMPLATE['runtime_profile_sha256'], tool.SHAPE_SHA)
        self.assertEqual(set(tool.CP_TEMPLATE) | {'artifact_policy_id'}, set(desktop))
        self.assertEqual(tool.CP_TEMPLATE['network_mode'], desktop['network_mode'])
        for key in ('vcpus', 'memory_mib', 'overhead_mib', 'disk_mib', 'snapshot_mib'):
            self.assertEqual(tool.CP_TEMPLATE[key], tool.SHAPE[key])

    def test_image_sizes_and_manifest_are_the_minimal_builders(self):
        builder = (LAB / 'build-linux-rootfs.sh').read_text()
        self.assertIn('\nbase=%s\n' % tool.LINUX_IMAGES, builder)
        self.assertEqual(str(tool.LINUX_IMAGES), '/var/lib/agents-cloud/linux-images')
        self.assertIn('truncate -s %d root.ext4' % tool.LAB_IMAGE_SIZES['root.ext4'], builder)
        self.assertIn('truncate -s %d data.ext4' % tool.LAB_IMAGE_SIZES['data.ext4'], builder)
        m = tool.CANDIDATE_MANIFEST
        self.assertIn("'root_bytes':%d,'data_bytes':%d" % (m['root_bytes'], m['data_bytes']), builder)
        self.assertIn('snapshot=%s\n' % m['snapshot_url'].rsplit('/', 1)[1], builder)
        self.assertIn('SOURCE_DATE_EPOCH=%d ' % m['source_date_epoch'], builder)
        self.assertEqual(m['base_url'], 'https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/ubuntu-base-24.04.5-base-amd64.tar.gz')
        printed = re.search(r"printf '%s\\n' '(\{\"version\":1,\"interface\".*?\})' > \"\$root/etc/agents-cloud/network-rebind-profile.json", builder)
        self.assertIsNotNone(printed)
        self.assertEqual(json.loads(printed.group(1)), {k: v for k, v in m['network_rebind_profile'].items()})
        self.assertIn("'network_rebind_profile':{'version':1,'capability':'network-rebind-v1','interface':'eth0','dns':'1.1.1.1',"
                      "'ipv6_disabled':True,'initial_rebind_sequence':0}", builder)
        # A restricted_ipv4_egress checkpoint needs that capability (desktop images lack it).
        # REV_S3 spells it as a refusal (`!evidence.NetworkRebind`); d1c44ba4 (after the
        # freeze) moved it into qualificationRebindProof/sessionRebindProof. Either
        # spelling binds the same property: no rebind evidence, no admission.
        self.assertRegex(go('internal/machines/checkpoint_network.go'),
                         r'!evidence\.NetworkRebind \|\||== nil && evidence\.NetworkRebind && evidence\.Network\.Passed\(\)')
        self.assertIn('ExecStart=/usr/local/bin/guest-agent --port=1024 --firecracker-shutdown\n', go('scripts/lab/build-desktop-rootfs.sh'))
        self.assertNotIn('network-rebind', go('scripts/lab/build-desktop-rootfs.sh'))

    def test_snapshot_floor_is_the_qualification_artifact_fit(self):
        self.assertIn('total := int64((160 + qualificationProvenanceBudgetMiB) << 20)', go('internal/hostruntime/qualification_lane.go'))
        self.assertIn('append(profileArtifacts(p), p.Firecracker)', go('internal/hostruntime/qualification_lane.go'))
        self.assertIn('const qualificationProvenanceBudgetMiB = 17', go('internal/hostruntime/qualification_provenance_files.go'))
        self.assertIn('reserve.DiskMiB == p.RuntimeShape().DiskBudgetMiB()', go('internal/hostruntime/qualification_lane.go'))
        with sandbox() as root:
            tool.FIRECRACKER_DIR.mkdir()
            room = (3584 - (160 + 17) - 3072) << 20
            sizes = {'firecracker-v1.16.0-x86_64': 7 << 20, 'jailer-v1.16.0-x86_64': 3 << 20}
            for name, size in sizes.items():
                with open(tool.FIRECRACKER_DIR / name, 'wb') as f:
                    f.truncate(size)
            kernel = room - 2 * sizes['firecracker-v1.16.0-x86_64'] - sizes['jailer-v1.16.0-x86_64']
            with open(tool.KERNEL, 'wb') as f:
                f.truncate(kernel)
            self.assertEqual(tool.qualification_fit(), (3584, 3584, True))
            with open(tool.KERNEL, 'wb') as f:
                f.truncate(kernel + 1)
            self.assertEqual(tool.qualification_fit(), (3585, 3584, False))


# ---- configuration -------------------------------------------------------------

class ConfigTests(unittest.TestCase):
    NODE = 'a' * 32

    def test_services_config_opts_into_envelope_and_v2_retirement_for_release_a(self):
        with filled():
            services = tool.services_config('3' * 64)
            self.assertIs(services['resource_envelope'], True)
            self.assertEqual(services['resource_policy'], tool.MEMORY_POLICY)
            self.assertEqual(services['resume_retirement_policy'], {
                'version': 2, 'historical_helper_sha256': '3' * 64, 'historical_provenance_sha256': '',
                'historical_helper_path': '/opt/agents-cloud-services/releases/%s/node-agent' % ('3' * 64),
                'contract': 'current-qualified-helper-before-start-v1'})
            self.assertEqual(services['runtime'], {'trust_file': '/etc/agents-cloud-input/runtime-trust.json', 'capacity': tool.CAPACITY,
                                                   'qualification_reserve': tool.QUALIFICATION_RESERVE})
            self.assertIs(services['installer']['enable_service'], False)
            self.assertTrue(services['managed_ipv4_forwarding'])
            self.assertNotIn('reboot_recovery', services)
            self.assertNotIn('publication', services)
            with self.assertRaisesRegex(tool.Refused, 'release A node-agent'):
                tool.services_config('2' * 64)
        with filled(RELEASE_PINS=dict(FILLED['RELEASE_PINS'], **{'bin/node-agent': tool.PLACEHOLDER})):
            with self.assertRaisesRegex(tool.Refused, 'node-agent pin missing'):
                tool.retirement_policy()

    def test_services_config_fields_exist_in_strict_go_config(self):
        plan = go('internal/serviceinstall/plan.go')
        with filled():
            for field in tool.services_config('3' * 64):
                self.assertIn('json:"%s' % field, plan)
            for field in tool.retirement_policy():
                self.assertIn('json:"%s"' % field, go('internal/hostruntime/checkpoint_resume_retirement_policy.go'))
        self.assertIn('return releaseRoot + "/releases/" + p.Agent.SHA256 + "/node-agent"', go('internal/serviceinstall/retirement_policy.go'))
        self.assertIn('const releaseRoot = "/opt/agents-cloud-services"', plan)
        self.assertIn('p.Contract == "%s"' % tool.RETIREMENT_CONTRACT, go('internal/hostruntime/checkpoint_resume_retirement_policy.go'))

    def test_expected_actions_are_the_installers_action_text(self):
        plan = go('internal/serviceinstall/plan.go')
        self.assertIn('"%s"' % tool.ENVELOPE_ACTION, plan)
        with filled():
            action = tool.retirement_action()
        dynamic = ['3' * 64, '/opt/agents-cloud-services/releases/%s/node-agent' % ('3' * 64), 'current-qualified-helper-before-start-v1']
        pieces = re.split('|'.join(re.escape(d) for d in dynamic), action)
        self.assertEqual(len(pieces), 4)
        line = next(l for l in plan.splitlines() if 'Write version-2 checkpoint resume retirement policy' in l)
        position = 0
        for piece in pieces:
            found = line.find(piece, position)
            self.assertGreaterEqual(found, 0, piece)
            position = found + len(piece)
        for prefix in tool.FORBIDDEN_ACTION_PREFIXES:
            self.assertIn('"' + prefix, plan)

    def test_node_config_binds_reservation_lab_state_and_relay_share(self):
        config = tool.node_config(self.NODE)
        self.assertEqual(config['expected_node_id'], self.NODE)
        self.assertEqual(config['state_directory'], '/var/lib/agents-cloud/m5-desktop-runtime/service-agent')
        self.assertEqual(config['relay_project_percent'], 50)
        for flag in ('auto_qualification', 'runtime_reconciliation', 'lifecycle_reconciliation', 'exec_reconciliation',
                     'file_reconciliation', 'terminal_relay', 'desktop_relay', 'file_stream_relay'):
            self.assertIs(config[flag], True, flag)
        source = go('internal/nodeclient/client.go')
        for field in config:
            self.assertIn('json:"%s' % field, source)

    def test_relay_project_percent_must_be_an_explicit_integer_in_the_client_range(self):
        for good in (1, 50, 100):
            with mock.patch.object(tool, 'RELAY_PROJECT_PERCENT', good):
                self.assertEqual(tool.node_config(self.NODE)['relay_project_percent'], good)
        for bad in (0, -1, 101, True, 50.0, '50', None):
            with mock.patch.object(tool, 'RELAY_PROJECT_PERCENT', bad):
                with self.assertRaisesRegex(tool.Refused, 'relay_project_percent must be an integer from 1 to 100'):
                    tool.node_config(self.NODE)

    def test_installer_data_dir_is_the_lab_mount_and_runtime_lives_on_it(self):
        self.assertEqual(tool.installer_config('3' * 64)['data_dir'], str(tool.DATA))
        source = go('internal/installer/config.go')
        for field in tool.installer_config('3' * 64):
            self.assertIn('json:"%s' % field, source)
        with filled():
            profile = tool.smoke_profile('c' * 64, 'd' * 64)
        # ValidateRuntimeWorkspace: below the data dir; FICLONE: images on the same filesystem.
        for key in ('workspace',):
            self.assertTrue(profile[key].startswith(str(tool.DATA) + '/'))
        for key in ('rootfs', 'data_disk', 'firecracker', 'jailer'):
            self.assertTrue(profile[key]['path'].startswith(str(tool.DATA) + '/'), key)
        self.assertEqual(profile['rootfs']['path'], '/var/lib/agents-cloud/m5-desktop-runtime/linux-images/candidate-AbCd1234/root.ext4')
        self.assertEqual(profile['runtime_profile'], tool.SHAPE)
        self.assertEqual(profile['runtime_profile_sha256'], tool.SHAPE_SHA)
        # The G4 fault pair (PR #483) binds this exact workspace and image.
        self.assertEqual(profile['workspace'], '/var/lib/agents-cloud/m5-desktop-runtime/workspace')
        # M5-H11 (2026-11-20): the image is on lab02's data XFS, beside DATA, in a lab-named directory.
        self.assertEqual(str(tool.LAB_IMAGE), '/var/lib/agents-cloud/lab-m5-workspace-fs/workspace.xfs')
        self.assertEqual(tool.LAB_IMAGE_DIR.parent, tool.SHARED)
        self.assertEqual(tool.DATA.parent, tool.SHARED)
        self.assertEqual(tool.SHARED_SOURCE, '/dev/vdb')
        # data-fs and preflight refuse/report both lab paths (the sandbox rebinds this tuple).
        self.assertEqual(tool.LAB_PATHS, (tool.LAB_IMAGE_DIR, tool.DATA))
        # #483's fault pair checks the loop backing file against exactly this path, and the
        # G16 admission refuses an existing image there.
        for name in ('fault-quota-set.sh', 'fault-quota-clear.sh'):
            self.assertEqual(re.findall(r'^IMAGE=(\S+)$', (LAB / 'm5_lab02' / name).read_text(), re.M), [str(tool.LAB_IMAGE)], name)
        self.assertIn(' %s; do' % tool.LAB_IMAGE, (LAB / 'm5_lab02' / 'minimal-admission.sh').read_text())
        self.assertEqual(tool.G4_PROJECT, 46104)
        self.assertEqual(profile['kernel']['path'], '/var/lib/agents-cloud/artifacts/vmlinux-6.1.155')
        self.assertTrue(profile['restricted_network'])
        self.assertIn('runtime workspace must share qualified data mount', go('internal/installer/preflight.go'))
        # The helper's generation policy (the one ObserveGenerationWithPolicy runs on every
        # validation) re-observes the installer config and refuses unless the runtime workspace
        # passes ValidateRuntimeWorkspace against qualificationProfile.Workspace, read at call
        # time, before the preflight digest. REV_S2 inlined that closure in server.go; REV_S3
        # (#587) builds it with helperPreflightObserver in policy.go. Either form binds it.
        server = go('internal/localhelper/server.go')
        self.assertEqual(server.count('ValidateRuntimeWorkspace('), 1)
        self.assertEqual(server.count('hostruntime.ObserveGenerationWithPolicy(resourceContext(ctx, c), qualificationProfile, policy)'), 1)
        inline = re.search(r'\n(\t+)policy := func\(ctx context\.Context\) \(string, error\) \{\n'
                           r'\1\tsnapshot, e := installer\.Observe\(ctx, config\)\n\1\tif e != nil \{\n\1\t\treturn "", e\n\1\t\}\n'
                           r'\1\tif e = installer\.ValidateRuntimeWorkspace\(snapshot, qualificationProfile\.Workspace\); e != nil \{\n'
                           r'\1\t\treturn "", e\n\1\t\}\n\1\treturn preflightPolicy\(config, snapshot\)\n\1\}\n', server)
        observer = re.search(r'\n(\t+)policy := helperPreflightObserver\(config, installer\.Observe, func\((\w+) installer\.Snapshot\) error \{\n'
                             r'\1\treturn installer\.ValidateRuntimeWorkspace\(\2, qualificationProfile\.Workspace\)\n\1\}\)\n', server)
        self.assertEqual([bool(inline), bool(observer)].count(True), 1)
        self.assertLess((inline or observer).end(), server.index('hostruntime.ObserveGenerationWithPolicy('))
        if observer:
            helper = go('internal/localhelper/policy.go')
            self.assertEqual(helper.count('func helperPreflightObserver('), 1)
            self.assertIn('func helperPreflightObserver(config installer.Config, observe func(context.Context, installer.Config) (installer.Snapshot, error), '
                          'workspace func(installer.Snapshot) error) hostruntime.PolicyObserver {\n'
                          '\treturn func(ctx context.Context, helperSHA256 string) (string, error) {\n'
                          '\t\tsnapshot, e := observe(ctx, config)\n\t\tif e != nil {\n\t\t\treturn "", e\n\t\t}\n'
                          '\t\tif e = workspace(snapshot); e != nil {\n\t\t\treturn "", e\n\t\t}\n'
                          '\t\treturn preflightPolicy(config, snapshot, helperSHA256)\n\t}\n}\n', helper)
        self.assertIn('No full-copy fallback', go('internal/hostruntime/storage_linux.go'))

    def test_node_state_is_where_the_g5_observation_payload_reads_it(self):
        # #487: observe-qualification.sh accepts STATE=/var/lib/agents-cloud/m5-desktop-runtime/service-agent
        # (prepended in D.8); the installer binds <data_dir>/service-agent (apply.go).
        state = str(tool.DATA / 'service-agent')
        self.assertEqual(state, '/var/lib/agents-cloud/m5-desktop-runtime/service-agent')
        self.assertEqual(tool.node_config('a' * 32)['state_directory'], state)
        self.assertEqual(tool.installer_config('3' * 64)['data_dir'], str(tool.DATA))
        self.assertIn('state := filepath.Join(p.Config.Installer.DataDir, "service-agent")', go('internal/serviceinstall/apply.go'))
        observe = (LAB / 'm5_lab02' / 'observe-qualification.sh').read_text()
        self.assertIn('  %s) S=%s ;;' % (state, state), observe)
        runbook = go('docs/runbooks/m5-lab02-installed-transition.md')
        self.assertIn('observe-qualification.sh" STATE=%s;' % state, runbook)

    def test_control_plane_config_fields_exist_in_strict_go_config(self):
        source = go('internal/config/config.go')
        for field in tool.control_plane_config():
            self.assertIn('json:"%s' % field, source)

    def test_forwarding_account_is_m5_specific_and_restricted(self):
        line = tool.authorized_key_line(KEY + ' operator@mac\n')
        self.assertTrue(line.startswith('restrict,port-forwarding,permitopen="127.0.0.1:18443",command="/usr/bin/false" ssh-ed25519 '))
        self.assertTrue(line.endswith(' m5-forward\n'))
        fragment = tool.sshd_fragment()
        self.assertIn('Match User ac-m5-forward\n', fragment)
        lowered = {l.split()[0].lower(): l.split(None, 1)[1] for l in fragment.splitlines()[2:]}
        self.assertEqual(lowered, tool.EXPECTED_FORWARD)
        for bad in ('ssh-rsa AAAAB3NzaC1yc2E=', 'from="x" ' + KEY, KEY + '\n' + KEY, ''):
            with self.assertRaises((tool.Refused, ValueError)):
                tool.authorized_key_line(bad)


# ---- plan review -----------------------------------------------------------------

def good_plan(mount_id='212'):
    with filled():
        policy = tool.retirement_policy()
        actions = ['Require pre-provisioned agents-cloud UID/GID61002 ...', 'Enable automatic qualification: ...',
                   'Opt in to owned per-boot IPv4 forwarding: ...', 'Install pinned root-private runtime trust ...',
                   'Enforce explicit node process MemoryMax and zero swap; ...', tool.ENVELOPE_ACTION, tool.retirement_action()]
        return fresh({'config': {'resource_envelope': True, 'resume_retirement_policy': policy, 'resource_policy': tool.MEMORY_POLICY,
                           'runtime': tool.runtime_config(), 'managed_ipv4_forwarding': True,
                           'installer': {'data_dir': str(tool.DATA), 'artifacts': []}},
                'forwarding': {'unit': 'x'}, 'agent': {'kind': 'node-agent', 'path': '/opt/agents-cloud-input/node-agent', 'sha256': '3' * 64},
                'automatic_qualification': True, 'runtime_trust': {'path': 'a', 'sha256': 'b'}, 'smoke_profile': {'path': 'c', 'sha256': 'd'},
                'snapshot': {'status': 'PreflightPassed', 'data_dir': str(tool.DATA), 'filesystem': 'xfs', 'mount_id': mount_id},
                'proposed_actions': actions, 'plan_sha256': 'e' * 64})


def fresh(value):
    return json.loads(json.dumps(value))


class PlanReviewTests(unittest.TestCase):
    def test_good_plan_passes(self):
        with filled():
            self.assertEqual(tool.check_plan(good_plan(), '212'), [])

    def test_each_missing_requirement_is_named(self):
        def mutate(change):
            plan = good_plan()
            change(plan)
            with filled():
                return tool.check_plan(plan, '212')
        cases = {
            'resource_envelope': lambda p: p['config'].pop('resource_envelope'),
            'resume_retirement_policy': lambda p: p['config']['resume_retirement_policy'].update(historical_helper_sha256='2' * 64),
            'runtime': lambda p: p['config']['runtime']['capacity'].update(disk_mib=12288),
            'resource_policy': lambda p: p['config'].pop('resource_policy'),
            'installer.data_dir': lambda p: p['config']['installer'].update(data_dir='/var/lib/agents-cloud'),
            'installer.enable_service': lambda p: p['config']['installer'].update(enable_service=True),
            'reboot_recovery': lambda p: p['config'].update(reboot_recovery={}),
            'publication': lambda p: p.update(publication={}),
            'agent': lambda p: p['agent'].update(sha256='2' * 64),
            'snapshot data mount': lambda p: p['snapshot'].update(mount_id='99'),
            'forwarding': lambda p: p.pop('forwarding'),
            'automatic_qualification': lambda p: p.pop('automatic_qualification'),
        }
        for name, change in cases.items():
            self.assertIn(name, mutate(change), name)

    def test_retirement_action_must_be_last_and_the_envelope_action_just_before(self):
        def actions(change):
            plan = good_plan()
            change(plan['proposed_actions'])
            with filled():
                return tool.check_plan(plan, '212')
        self.assertIn('last proposed action', actions(lambda a: a.append(a.pop(0))))
        self.assertIn('last proposed action', actions(lambda a: a.reverse()))
        self.assertIn('envelope action', actions(lambda a: a.pop(-2)))
        # Present once but not directly before the retirement action.
        moved = actions(lambda a: a.insert(0, a.pop(-2)))
        self.assertIn('envelope action', moved)
        self.assertNotIn('action counts', moved)
        self.assertNotIn('last proposed action', moved)
        self.assertIn('unexpected actions', actions(lambda a: a.insert(0, 'Install managed publication backend and ...')))
        self.assertIn('action counts', actions(lambda a: a.insert(0, tool.ENVELOPE_ACTION)))
        self.assertIn('last proposed action', actions(lambda a: a.__setitem__(-1, a[-1].replace('3' * 64, '2' * 64))))


# ---- the lab-owned data filesystem -----------------------------------------------

MiB = 1 << 20


def make_loop(device='/dev/loop7', discard='4294966784', backing=None):
    name = device.rsplit('/', 1)[1]
    (tool.SYS_BLOCK / name / 'loop').mkdir(parents=True)
    (tool.SYS_BLOCK / name / 'queue').mkdir(parents=True)
    (tool.SYS_BLOCK / name / 'loop' / 'backing_file').write_text('%s\n' % (backing or tool.LAB_IMAGE))
    (tool.SYS_BLOCK / name / 'queue' / 'discard_max_bytes').write_text(discard + '\n')


def mount_line(device='/dev/loop7', fstype='xfs', options='rw,attr2,inode64,logbufs=8,logbsize=32k,prjquota', mount_id='212'):
    return '%s 25 7:7 / %s rw,relatime shared:200 - %s %s %s\n' % (mount_id, tool.DATA, fstype, device, options)


QUOTA_ON = 'Project quota state on /var/lib/agents-cloud/m5-desktop-runtime (/dev/loop7)\n  Accounting: ON\n  Enforcement: ON\n  Inode: #131\n'
REPORT = 'Project quota on /var/lib/agents-cloud/m5-desktop-runtime (/dev/loop7)\n#0        0  0  0  00 [------]   3  0  0  00 [------]\n'
ROOT_STAT = 'fd.path = "/var/lib/agents-cloud/m5-desktop-runtime"\nfsxattr.xflags = 0x0 []\nfsxattr.projid = 0\nfsxattr.extsize = 0\n'
STATE_CMD = ('xfs_quota', '-x', '-c', 'state -p')
REPORT_CMD = ('xfs_quota', '-x', '-c', 'report -p -b -i -N -n')
XFS_INFO = 'meta-data=/dev/loop7 isize=512 agcount=4\n         =  crc=1 finobt=1, sparse=1, rmapbt=1\n         =  reflink=1 bigtime=1\n'


@contextlib.contextmanager
def lab_fs(image_bytes=MiB, sparse=False, data_mode=0o700, line=None, discard='0', backing=None, quota=QUOTA_ON, info=XFS_INFO,
           report=REPORT, root_stat=ROOT_STAT):
    """A fake but complete lab filesystem: image file, loop sysfs, mountinfo, DATA."""
    tool.LAB_IMAGE_DIR.mkdir(mode=0o700)
    with open(tool.LAB_IMAGE, 'wb') as f:
        if sparse:
            f.truncate(image_bytes)
        else:
            f.write(os.urandom(image_bytes))
    make_loop(discard=discard, backing=backing)
    tool.DATA.mkdir(mode=data_mode)
    tool.DATA.chmod(data_mode)
    tool.MOUNTINFO.write_text(tool.MOUNTINFO.read_text() + (mount_line() if line is None else line))
    host = FakeHost({STATE_CMD: quota, REPORT_CMD: report, ('xfs_info',): info, ('xfs_io',): root_stat})
    with mock.patch.object(tool, 'lab_image_mib', return_value=image_bytes // MiB), mock.patch.object(tool, 'run', host), \
            mock.patch.object(tool, 'boot_id', return_value='boot-1'):
        yield host


class DataFsVerifyTests(unittest.TestCase):
    def test_mountinfo_parser_finds_exact_mount_points_and_unescapes(self):
        text = ('1 0 8:1 / / rw - ext4 /dev/vda1 rw\n'
                '2 1 7:7 / /var/lib/agents-cloud-m5 rw,relatime - xfs /dev/loop7 rw,prjquota\n'
                '3 1 7:8 / /var/lib/agents-cloud-m5/x rw - xfs /dev/loop8 rw\n'
                '4 1 7:9 / /a\\040b rw - xfs /dev/loop9 rw\n')
        found = tool.mounts_at(Path('/var/lib/agents-cloud-m5'), text)
        self.assertEqual([(m['mount_id'], m['source'], m['fstype']) for m in found], [('2', '/dev/loop7', 'xfs')])
        self.assertIn('prjquota', found[0]['super_options'])
        self.assertEqual(tool.mounts_at(Path('/a b'), text)[0]['mount_id'], '4')
        with self.assertRaisesRegex(tool.Refused, 'malformed'):
            tool.mounts_at(Path('/x'), '1 0 8:1 / / rw ext4 /dev/vda1 rw\n')

    def test_lab_filesystem_as_created_passes(self):
        with sandbox(), lab_fs():
            out = tool.verify_data_fs('/dev/loop7', 'boot-1')
        self.assertEqual(out['loop_device'], '/dev/loop7')
        self.assertEqual(out['mount_id'], '212')

    def test_each_deviation_refuses(self):
        cases = [
            (lambda: dict(sparse=True), 'fully allocated'),
            (lambda: dict(discard='4294966784'), 'discard is not disabled'),
            (lambda: dict(backing='/var/lib/other.img'), 'not backed by the lab image'),
            (lambda: dict(line=mount_line(options='rw,attr2,inode64,pqnoenforce')), 'enforced project quota'),
            (lambda: dict(line=mount_line(options='rw,attr2,inode64')), 'enforced project quota'),
            (lambda: dict(line=mount_line(fstype='ext4')), 'not the lab XFS'),
            (lambda: dict(line=mount_line(device='/dev/loop8')), 'not the lab XFS'),
            (lambda: dict(line=mount_line() + mount_line(mount_id='213')), 'exactly one mount'),
            (lambda: dict(line=''), 'exactly one mount'),
            (lambda: dict(data_mode=0o755), 'root 0700'),
            (lambda: dict(quota=QUOTA_ON.replace('Enforcement: ON', 'Enforcement: OFF')), 'accounting/enforcement'),
            (lambda: dict(info=XFS_INFO.replace('reflink=1', 'reflink=0')), 'reflink'),
            (lambda: dict(report=REPORT + '#46104   1024  0  4096  00 [------]  1  0  0  00 [------]\n'), 'project 46104 is in use'),
            (lambda: dict(root_stat=ROOT_STAT.replace('projid = 0', 'projid = 46104')), 'root carries a project ID'),
        ]
        for build, message in cases:
            with sandbox():
                kwargs = build()
                with lab_fs(**kwargs):
                    with self.assertRaisesRegex(tool.Refused, message, msg=str(kwargs)):
                        tool.verify_data_fs('/dev/loop7', 'boot-1')

    def test_changed_boot_or_odd_device_refuses(self):
        with sandbox(), lab_fs():
            with self.assertRaisesRegex(tool.Refused, 'boot changed'):
                tool.verify_data_fs('/dev/loop7', 'boot-0')
            with self.assertRaisesRegex(tool.Refused, 'unexpected loop device'):
                tool.verify_data_fs('/dev/sda1', 'boot-1')

    def test_without_device_the_data_fs_receipt_binds_device_and_boot(self):
        with sandbox(), lab_fs():
            tool.STATE.mkdir(mode=0o700)
            (tool.STATE / 'data-fs.json').write_text(json.dumps({'loop_device': '/dev/loop7', 'image': str(tool.LAB_IMAGE), 'boot_id': 'boot-1'}))
            (tool.STATE / 'data-fs.json').chmod(0o400)
            self.assertEqual(tool.verify_data_fs()['loop_device'], '/dev/loop7')
            with mock.patch.object(tool, 'boot_id', return_value='boot-2'):
                with self.assertRaisesRegex(tool.Refused, 'boot changed'):
                    tool.verify_data_fs()


def candidate_fixture(root, manifest=None, name=None):
    """A pinned source candidate under LINUX_IMAGES; returns the pins to patch."""
    candidate = tool.LINUX_IMAGES / (name or FILLED['CANDIDATE_NAME'])
    candidate.mkdir(parents=True, mode=0o700)
    files = {'root.ext4': b'root' * 1000, 'data.ext4': b'data' * 500, 'guest-agent': b'agent'}
    for name, data in files.items():
        (candidate / name).write_bytes(data)
    if manifest is None:
        manifest = dict(tool.CANDIDATE_MANIFEST, inputs={'guest-agent': sha(b'agent')})
    manifest = json.dumps(manifest).encode()
    (candidate / 'build-manifest.json').write_bytes(manifest)
    sums = ''.join('%s  %s\n' % (sha(data), name) for name, data in files.items()).encode()
    (candidate / 'SHA256SUMS').write_bytes(sums)
    pins = {'root.ext4': sha(files['root.ext4']), 'data.ext4': sha(files['data.ext4']), 'build-manifest.json': sha(manifest), 'SHA256SUMS': sha(sums)}
    return candidate, pins, sha(b'agent'), {'root.ext4': len(files['root.ext4']), 'data.ext4': len(files['data.ext4'])}


class DataFsCreateTests(unittest.TestCase):
    def env(self, root, host, pins, agent, sizes, free=1 << 30):
        stack = contextlib.ExitStack()
        stack.enter_context(filled(CANDIDATE_PINS=pins, GUEST_AGENT_SHA=agent))
        stack.enter_context(mock.patch.object(tool, 'LAB_IMAGE_SIZES', sizes))
        stack.enter_context(mock.patch.object(tool, 'lab_image_mib', return_value=1))
        stack.enter_context(mock.patch.object(tool, 'run', host))
        stack.enter_context(mock.patch.object(tool, 'boot_id', return_value='boot-1'))
        stack.enter_context(mock.patch('shutil.which', return_value='/usr/sbin/tool'))
        stack.enter_context(mock.patch('os.statvfs', return_value=mock.Mock(f_bavail=free, f_frsize=4096)))
        stack.enter_context(mock.patch('os.posix_fallocate', create=True, side_effect=lambda fd, off, n: os.pwrite(fd, b'\1' * n, off)))
        return stack

    def host(self, order):
        def losetup(_):
            order.append(('losetup', [l['kind'] for l in journal_lines()][-1]))
            make_loop()

        def mount(command):
            order.append(('mount', journal_lines()[-1]['kind']))
            tool.MOUNTINFO.write_text(tool.MOUNTINFO.read_text() + mount_line())

        def mkfs(_):
            order.append(('mkfs', journal_lines()[-1]['kind']))
        return FakeHost({('losetup',): '/dev/loop7\n', STATE_CMD: QUOTA_ON, REPORT_CMD: REPORT, ('xfs_info',): XFS_INFO, ('xfs_io',): ROOT_STAT},
                        {('losetup',): losetup, ('mount',): mount, ('mkfs.xfs',): mkfs})

    def test_success_journals_each_change_before_it_and_copies_pinned_images(self):
        with sandbox() as root, mock.patch.object(tool, '_journal', {'command': 'data-fs'}):
            candidate, pins, agent, sizes = candidate_fixture(root)
            order = []
            host = self.host(order)
            with self.env(root, host, pins, agent, sizes), contextlib.redirect_stdout(io.StringIO()):
                out = tool.data_fs(mock.Mock())
            self.assertEqual(order, [('mkfs', 'mkfs'), ('losetup', 'loop'), ('mount', 'mount')])
            kinds = [(l['kind'], Path(l['target']).name) for l in journal_lines()]
            self.assertEqual(kinds[:9], [('directory', 'state'), ('directory', 'lab-m5-workspace-fs'), ('file', 'workspace.xfs'),
                                         ('mkfs', 'workspace.xfs'), ('loop', 'workspace.xfs'), ('loop-device', 'loop7'),
                                         ('sysfs', 'discard_max_bytes'), ('directory', 'm5-desktop-runtime'), ('mount', 'm5-desktop-runtime')])
            # The install sets no project ID or quota of its own (G4 owns project 46104).
            self.assertEqual([c for c in host.calls if c[0] == 'xfs_quota' and 'limit' in ' '.join(c)], [])
            self.assertEqual([c for c in host.calls if c[0] == 'xfs_io' and ('chproj' in ' '.join(c) or 'chattr' in ' '.join(c))], [])
            self.assertEqual(out['workspace'], str(tool.WORKSPACE))
            mkfs = host.ran('mkfs.xfs')[0]
            self.assertEqual(mkfs[1:7], ['-q', '-K', '-m', 'reflink=1,crc=1', '-L', 'ac-m5-ws'])
            self.assertEqual(host.ran('mount')[0], ['mount', '-t', 'xfs', '-o', 'prjquota', '/dev/loop7', str(tool.DATA)])
            self.assertEqual((tool.SYS_BLOCK / 'loop7' / 'queue' / 'discard_max_bytes').read_text().strip(), '0')
            for name in ('root.ext4', 'data.ext4'):
                copy = tool.LAB_LINUX_IMAGES / FILLED['CANDIDATE_NAME'] / name
                self.assertEqual(sha(copy.read_bytes()), pins[name])
                self.assertEqual(copy.stat().st_mode & 0o777, 0o400)
            self.assertFalse(out['persistent'])
            self.assertEqual(out['loop_device'], '/dev/loop7')
            self.assertEqual(out['boot_id'], 'boot-1')
            self.assertEqual((tool.STATE / 'data-fs.json').stat().st_mode & 0o777, 0o400)
            info = os.lstat(tool.LAB_IMAGE_DIR)       # on the shared data XFS: root 0700, the image only
            self.assertEqual((stat.S_IMODE(info.st_mode), info.st_uid), (0o700, tool.ROOT_UID))
            self.assertEqual(os.listdir(tool.LAB_IMAGE_DIR), ['workspace.xfs'])
            dev = tool.SHARED.stat().st_dev
            self.assertEqual(out['image_filesystem'], {'mount_point': str(tool.SHARED), 'mount_id': '30', 'device': '%d:%d' % (os.major(dev), os.minor(dev)),
                                                       'source': '/dev/vdb', 'fstype': 'xfs'})
            self.assertEqual(out['data_xfs_free_bytes_before'], (1 << 30) * 4096)

    def assert_no_change(self, host, root):
        self.assertEqual(host.calls, [])
        self.assertFalse(tool.LAB_IMAGE_DIR.exists())
        self.assertFalse(tool.DATA.exists())
        self.assertFalse(tool.STATE.exists())

    def test_refusals_before_any_host_change(self):
        cases = {
            'existing image directory': lambda: tool.LAB_IMAGE_DIR.mkdir(),
            'existing mount point': lambda: tool.DATA.mkdir(),
            'existing mount': lambda: tool.MOUNTINFO.write_text(tool.MOUNTINFO.read_text() + mount_line()),
        }
        for name, prepare in cases.items():
            with sandbox() as root, mock.patch.object(tool, '_journal', {'command': 'data-fs'}):
                _, pins, agent, sizes = candidate_fixture(root)
                prepare()
                host = FakeHost()
                with self.env(root, host, pins, agent, sizes):
                    with self.assertRaisesRegex(tool.Refused, 'already exist', msg=name):
                        tool.data_fs(mock.Mock())
                self.assertEqual(host.calls, [])
                self.assertFalse(tool.STATE.exists())

    def test_small_shared_filesystem_missing_tool_or_candidate_refuse_before_any_change(self):
        with sandbox() as root, mock.patch.object(tool, '_journal', {'command': 'data-fs'}):
            _, pins, agent, sizes = candidate_fixture(root)
            host = FakeHost()
            with self.env(root, host, pins, agent, sizes, free=1):
                with self.assertRaisesRegex(tool.Refused, 'the data XFS lacks the lab image plus its floor'):
                    tool.data_fs(mock.Mock())
            self.assert_no_change(host, root)
        with sandbox() as root, mock.patch.object(tool, '_journal', {'command': 'data-fs'}):
            _, pins, agent, sizes = candidate_fixture(root)
            host = FakeHost()
            with self.env(root, host, pins, agent, sizes), mock.patch('shutil.which', side_effect=lambda n: None if n == 'xfs_quota' else '/x'):
                with self.assertRaisesRegex(tool.Refused, 'missing tool: xfs_quota'):
                    tool.data_fs(mock.Mock())
            self.assert_no_change(host, root)
        for broken in ('agent', 'row'):
            with sandbox() as root, mock.patch.object(tool, '_journal', {'command': 'data-fs'}):
                candidate, pins, agent, sizes = candidate_fixture(root)
                if broken == 'row':
                    (candidate / 'guest-agent').write_bytes(b'other')
                host = FakeHost()
                with self.env(root, host, pins, 'f' * 64 if broken == 'agent' else agent, sizes):
                    with self.assertRaisesRegex(tool.Refused, "release A's agent" if broken == 'agent' else 'candidate input changed'):
                        tool.data_fs(mock.Mock())
                self.assert_no_change(host, root)

    def test_lab_filesystem_smaller_than_the_chain_need_stops_before_the_copies(self):
        with sandbox() as root, mock.patch.object(tool, '_journal', {'command': 'data-fs'}):
            _, pins, agent, sizes = candidate_fixture(root)
            host = self.host([])
            small = lambda path: mock.Mock(f_bavail=1 if Path(path) == tool.DATA else 1 << 30, f_frsize=4096)
            with self.env(root, host, pins, agent, sizes), mock.patch('os.statvfs', side_effect=small), \
                    mock.patch.object(tool, 'candidate_pins', return_value=(pins['root.ext4'], pins['data.ext4'], pins['build-manifest.json'])):
                with self.assertRaisesRegex(tool.Refused, 'smaller than the chain needs'):
                    tool.data_fs(mock.Mock())
            self.assertFalse(tool.LAB_LINUX_IMAGES.exists())
            self.assertFalse((tool.STATE / 'data-fs.json').exists())

    def test_lab_image_copies_must_be_exact_root_0400_single_link_files(self):
        def build():
            pins = {'root.ext4': sha(b'r' * 8), 'data.ext4': sha(b'd' * 4)}
            lab = tool.LAB_LINUX_IMAGES / FILLED['CANDIDATE_NAME']
            lab.mkdir(parents=True, mode=0o700)
            tool.LAB_LINUX_IMAGES.chmod(0o700)
            for name, data in (('root.ext4', b'r' * 8), ('data.ext4', b'd' * 4)):
                (lab / name).write_bytes(data)
                (lab / name).chmod(0o400)
            return lab, dict(FILLED['CANDIDATE_PINS'], **pins)
        sizes = {'root.ext4': 8, 'data.ext4': 4}
        cases = {
            'ok': lambda lab: None,
            'mode': lambda lab: (lab / 'root.ext4').chmod(0o444),
            'link': lambda lab: os.link(lab / 'data.ext4', tool.DATA / 'extra-link'),
            'extra': lambda lab: (lab / 'other').write_bytes(b''),
            'size': lambda lab: ((lab / 'data.ext4').chmod(0o600), (lab / 'data.ext4').write_bytes(b'd' * 5), (lab / 'data.ext4').chmod(0o400)),
            'directory': lambda lab: lab.chmod(0o755),
        }
        for name, change in cases.items():
            with sandbox():
                lab, pins = build()
                change(lab)
                # sha() instead of hashlib.file_digest keeps this test runnable under 3.9.
                with filled(CANDIDATE_PINS=pins), mock.patch.object(tool, 'LAB_IMAGE_SIZES', sizes), \
                        mock.patch.object(tool, 'digest', side_effect=lambda path: sha(Path(path).read_bytes())):
                    if name == 'ok':
                        self.assertEqual(tool.lab_candidate_pins(), (pins['root.ext4'], pins['data.ext4']))
                        continue
                    with self.assertRaises(tool.Refused, msg=name):
                        tool.lab_candidate_pins()

    def test_label_fits_xfs_and_a_long_label_refuses_before_any_change(self):
        # xfsprogs 6.6 (and 6.13): "Invalid value ac-m5-workspace for -L option (maximum 12 characters)".
        self.assertEqual(tool.XFS_LABEL_MAX, 12)
        self.assertLessEqual(len(tool.FS_LABEL.encode()), 12)
        for bad in ('ac-m5-workspace', '', 'ac m5'):
            with sandbox() as root, mock.patch.object(tool, '_journal', {'command': 'data-fs'}), mock.patch.object(tool, 'FS_LABEL', bad):
                _, pins, agent, sizes = candidate_fixture(root)
                host = FakeHost()
                with self.env(root, host, pins, agent, sizes):
                    with self.assertRaisesRegex(tool.Refused, 'label must be 1 to 12 bytes', msg=bad):
                        tool.data_fs(mock.Mock())
                self.assert_no_change(host, root)

    def test_unprotected_ancestors_of_the_mount_point_or_image_refuse_before_any_change(self):
        # The installer refuses a data_dir below a group/other-writable, foreign or linked
        # ancestor (rootPath, safePath); data-fs refuses before the image instead.
        cases = {
            'writable shared': lambda root: tool.SHARED.chmod(0o775),
            'writable shared parent': lambda root: tool.LAB_DIR.parent.chmod(0o777),
            'foreign shared': None,
            'linked shared': 'link',
        }
        for name, prepare in cases.items():
            with sandbox() as root, mock.patch.object(tool, '_journal', {'command': 'data-fs'}):
                _, pins, agent, sizes = candidate_fixture(root)
                patches = contextlib.ExitStack()
                if prepare is None:
                    patches.enter_context(mock.patch.object(tool, 'ROOT_UID', os.getuid() + 1))
                    patches.enter_context(mock.patch.object(tool, 'candidate_pins'))
                elif prepare == 'link':
                    real = root / 'real-shared'
                    tool.SHARED.rename(real)
                    tool.SHARED.symlink_to(real)
                else:
                    prepare(root)
                host = FakeHost()
                with patches, self.env(root, host, pins, agent, sizes):
                    with self.assertRaisesRegex(tool.Refused, 'protected root directory', msg=name):
                        tool.data_fs(mock.Mock())
                tool.LAB_DIR.parent.chmod(0o700)
                self.assert_no_change(host, root)

    def test_image_only_on_the_data_xfs_and_free_space_measured_there(self):
        # M5-H11: the image goes on lab02's data XFS, never on the root filesystem; each
        # deviation of that mount refuses before any change.
        cases = {
            'no mount at SHARED': ('', 'must carry exactly one mount'),
            'mounted twice': (None, 'must carry exactly one mount'),
            'ext4': ('ext4', "is not lab02's data XFS"),
            'read-only': ('ro', "is not lab02's data XFS"),
            # Another XFS (not the 16 November data disk).
            'other source': ('vdc', r"is not lab02's data XFS \(/dev/vdb\) mounted rw"),
            # The listed mount is hidden (a mount over an ancestor): SHARED resolves to
            # another device, so statvfs would measure the wrong filesystem.
            'hidden mount': ('hidden', 'does not resolve to its data XFS mount'),
        }
        for name, (change, message) in cases.items():
            with sandbox() as root, mock.patch.object(tool, '_journal', {'command': 'data-fs'}):
                _, pins, agent, sizes = candidate_fixture(root)
                base = '22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw\n'
                line = {'': '', None: shared_line(tool.SHARED) + shared_line(tool.SHARED, mount_id='31'),
                        'ext4': shared_line(tool.SHARED, fstype='ext4'),
                        'ro': shared_line(tool.SHARED, options='ro,relatime'),
                        'vdc': shared_line(tool.SHARED, source='/dev/vdc'),
                        'hidden': shared_line(tool.SHARED, device='252:99')}[change]
                tool.MOUNTINFO.write_text(base + line)
                host = FakeHost()
                with self.env(root, host, pins, agent, sizes):
                    with self.assertRaisesRegex(tool.Refused, message, msg=name):
                        tool.data_fs(mock.Mock())
                self.assert_no_change(host, root)
        need = (1 + tool.HOST_FREE_FLOOR_MIB) << 20      # env() makes the image 1 MiB
        for where, amount, passes in ((lambda: tool.SHARED, need, True), (lambda: tool.SHARED, need - 4096, False),
                                      (lambda: tool.LAB_DIR, 1 << 50, False)):
            with sandbox() as root, mock.patch.object(tool, '_journal', {'command': 'data-fs'}):
                _, pins, agent, sizes = candidate_fixture(root)
                host = FakeHost()
                statvfs = lambda path: mock.Mock(f_bavail=amount // 4096 if Path(path) == where() else 0, f_frsize=4096)
                with self.env(root, host, pins, agent, sizes), mock.patch('os.statvfs', side_effect=statvfs), \
                        mock.patch.object(tool, 'candidate_pins', side_effect=tool.Refused('reached candidate_pins')):
                    with self.assertRaises(tool.Refused) as caught:
                        tool.data_fs(mock.Mock())
                self.assertEqual(str(caught.exception) == 'reached candidate_pins', passes, (amount, str(caught.exception)))
                self.assert_no_change(host, root)

    def test_image_directory_off_the_data_xfs_refuses_before_the_image(self):
        # The created image directory must be on SHARED's device (no mount appeared
        # there between the checks and mkdir); otherwise only the journalled directory
        # exists and nothing is allocated.
        with sandbox() as root, mock.patch.object(tool, '_journal', {'command': 'data-fs'}):
            _, pins, agent, sizes = candidate_fixture(root)
            host = FakeHost()
            real_stat = os.stat

            def stat_(path, *a, **k):
                info = real_stat(path, *a, **k)
                if Path(path) == tool.LAB_IMAGE_DIR:
                    return mock.Mock(st_dev=info.st_dev + 1, st_mode=info.st_mode, st_uid=info.st_uid)
                return info
            with self.env(root, host, pins, agent, sizes), mock.patch('os.stat', side_effect=stat_):
                with self.assertRaisesRegex(tool.Refused, 'the image directory is not on the data XFS'):
                    tool.data_fs(mock.Mock())
            self.assertEqual(host.calls, [])
            self.assertEqual([(l['kind'], Path(l['target']).name) for l in journal_lines()][-1], ('directory', 'lab-m5-workspace-fs'))
            self.assertEqual(os.listdir(tool.LAB_IMAGE_DIR), [])
            self.assertFalse(tool.DATA.exists())

    def test_preflight_measures_the_data_xfs(self):
        def run(mountinfo, free_blocks):
            with sandbox():
                if mountinfo is not None:
                    tool.MOUNTINFO.write_text(mountinfo)
                host = FakeHost({('ss',): ''})
                real_read = Path.read_text

                def read_text(self, *a, **k):
                    if str(self) == '/proc/meminfo':
                        return 'MemAvailable: 12000000 kB\n'
                    if str(self) in ('/proc/sys/kernel/random/boot_id', '/proc/sys/net/ipv4/ip_forward'):
                        return '0\n'
                    return real_read(self, *a, **k)
                statvfs = lambda path: mock.Mock(f_bavail=free_blocks if Path(path) == tool.SHARED else 1 << 40, f_frsize=4096)
                with mock.patch.object(tool, 'run', host), mock.patch.object(Path, 'read_text', read_text), \
                        mock.patch.object(Path, 'iterdir', return_value=iter([])), mock.patch('os.statvfs', side_effect=statvfs), \
                        contextlib.redirect_stdout(io.StringIO()):
                    return tool.preflight(mock.Mock())
        need_blocks = ((65536 + 16384) << 20) // 4096          # 81,920 MiB on the data XFS
        out = run(None, need_blocks)
        self.assertTrue(out['lab_image_fits'])
        self.assertEqual(out['data_xfs_free_bytes'], need_blocks * 4096)
        self.assertEqual(out['image_filesystem']['source'], '/dev/vdb')
        self.assertTrue(out['lab_image_path'].endswith('/shared/lab-m5-workspace-fs/workspace.xfs'), out['lab_image_path'])
        self.assertEqual(out['host_free_floor_bytes'], 16384 << 20)
        self.assertNotIn('host_free_bytes', out)
        self.assertFalse(run(None, need_blocks - 1)['lab_image_fits'])
        # The 20 November survey: 89,058 MiB free fits with about 7 GiB to spare.
        self.assertTrue(run(None, (89058 << 20) // 4096)['lab_image_fits'])
        out = run('22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw\n', 1 << 40)
        self.assertFalse(out['lab_image_fits'])
        self.assertIsNone(out['data_xfs_free_bytes'])
        self.assertIn('must carry exactly one mount', out['image_filesystem']['refused'])
        # Listed but unreachable (a mount over /var/lib hides it and has no such
        # directory): reported as a refusal, not a crash.
        real_stat = os.stat

        def hidden(path, *a, **k):
            if Path(path) == tool.SHARED:
                raise FileNotFoundError(path)
            return real_stat(path, *a, **k)
        with mock.patch('os.stat', side_effect=hidden):
            out = run(None, 1 << 40)
        self.assertFalse(out['lab_image_fits'])
        self.assertIn('does not resolve to its data XFS mount', out['image_filesystem']['refused'])

    def test_protected_ancestors_walk_to_the_trust_root(self):
        with sandbox() as root:
            tool.protected_ancestors(tool.DATA)
            tool.protected_ancestors(tool.LAB_IMAGE_DIR)
            root.chmod(0o770)
            with self.assertRaisesRegex(tool.Refused, 'protected root directory'):
                tool.protected_ancestors(tool.DATA)
            root.chmod(0o700)
        self.assertEqual(tool.TRUST_ROOT, Path('/'))

    def test_forbidden_or_unpinned_candidate_name_refuses(self):
        with filled(CANDIDATE_NAME='candidate-tdhzf2wX'):
            self.assertIn('CANDIDATE_NAME', tool.missing_pins())
        with sandbox() as root, filled():
            with self.assertRaisesRegex(tool.Refused, 'invalid candidate path'):
                tool.candidate_pins(tool.LINUX_IMAGES / 'candidate-Other123')
        for name in ('candidate-tdhzf2wX', 'candidate-YtRcg9uJ', 'candidate-I8YA49M5'):
            with filled(CANDIDATE_NAME=name):
                self.assertIn('CANDIDATE_NAME', tool.missing_pins(), name)

    def test_candidate_manifest_must_be_the_minimal_network_rebind_build(self):
        good = dict(tool.CANDIDATE_MANIFEST, inputs={})
        cases = {
            'desktop': {'qualified': False, 'template': 'linux-desktop', 'root_bytes': 4 << 30, 'data_bytes': 1 << 30, 'inputs': {}},
            'template key': dict(good, template='linux-desktop'),
            'preview build': dict(good, preview_ports=[8080]),
            'plain build': {k: v for k, v in good.items() if k != 'network_rebind_profile'},
            'other rebind profile': dict(good, network_rebind_profile=dict(good['network_rebind_profile'], dns='8.8.8.8')),
            'desktop sizes': dict(good, root_bytes=4 << 30),
            'qualified': dict(good, qualified=True),
            'cache build': dict(good, snapshot_acquisition={'mode': 'verified-local-file-repository'}),
            'no inputs': {k: v for k, v in good.items() if k != 'inputs'},
            'other snapshot': dict(good, snapshot_url='https://snapshot.ubuntu.com/ubuntu/20261112T000000Z'),
        }
        for name, manifest in cases.items():
            with sandbox() as root:
                candidate, pins, agent, _ = candidate_fixture(root, manifest)
                with filled(CANDIDATE_PINS=pins, GUEST_AGENT_SHA=agent):
                    with self.assertRaisesRegex(tool.Refused, 'minimal network-rebind manifest differs', msg=name):
                        tool.candidate_pins()
        with sandbox() as root:
            candidate, pins, agent, _ = candidate_fixture(root)
            with filled(CANDIDATE_PINS=pins, GUEST_AGENT_SHA=agent):
                self.assertEqual(tool.candidate_pins(), (pins['root.ext4'], pins['data.ext4'], pins['build-manifest.json']))


# ---- node-prepare ---------------------------------------------------------------

class NodePrepareTests(unittest.TestCase):
    NODE = 'a' * 32

    def args(self, root, mode=0o600):
        ticket = root / 'upload-ticket'
        ticket.write_bytes(b'secret-ticket')
        ticket.chmod(mode)
        return mock.Mock(reserved_node_id=self.NODE, ticket_file=str(ticket))

    def ready(self):
        tool.STATE.mkdir(mode=0o700)
        (tool.STATE / 'cp-start.json').write_text('{}')
        (tool.STATE / 'data-fs.json').write_text('{"loop_device": "/dev/loop7"}')

    def env(self, host, fs_error=None, lab_error=None, free_ok=True):
        stack = contextlib.ExitStack()
        stack.enter_context(filled())
        stack.enter_context(mock.patch.object(tool, 'run', host))
        stack.enter_context(mock.patch.object(tool, 'account', return_value=None))
        stack.enter_context(mock.patch.object(tool, 'uid_used', return_value=False))
        stack.enter_context(mock.patch.object(tool, 'gid_used', return_value=False))
        stack.enter_context(mock.patch.object(tool, 'verify_data_fs', side_effect=fs_error, return_value={'loop_device': '/dev/loop7', 'mount_id': '212'}))
        stack.enter_context(mock.patch.object(tool, 'data_free_ok', return_value=free_ok))
        stack.enter_context(mock.patch.object(tool, 'lab_candidate_pins', side_effect=lab_error, return_value=('1' * 64, '2' * 64)))
        return stack

    def test_refusals_before_account_creation(self):
        cases = [
            (dict(fs_error=tool.Refused('DATA is not mounted rw with enforced project quota')), 'enforced project quota'),
            (dict(lab_error=tool.Refused('lab image differs: root.ext4')), 'lab image differs'),
            (dict(free_ok=False), 'lacks the chain disk budget'),
        ]
        for kwargs, message in cases:
            with sandbox() as root:
                self.ready()
                host = FakeHost({('systemctl', 'show'): 'not-found\n'})
                with self.env(host, **kwargs):
                    with self.assertRaisesRegex(tool.Refused, message):
                        tool.node_prepare(self.args(root))
                self.assertEqual(host.ran('groupadd') + host.ran('useradd'), [])
                self.assertTrue((root / 'upload-ticket').exists())
                self.assertFalse(tool.INPUT.exists())

    def test_bad_reservation_unstarted_cp_existing_paths_and_bad_ticket_refuse(self):
        with sandbox() as root:
            host = FakeHost()
            with self.env(host):
                with self.assertRaisesRegex(tool.Refused, 'control plane is not started'):
                    tool.node_prepare(self.args(root))
                with self.assertRaisesRegex(tool.Refused, '32 lowercase hex'):
                    tool.node_prepare(mock.Mock(reserved_node_id='A' * 32, ticket_file='x'))
            self.assertEqual(host.calls, [])
        with sandbox() as root:
            self.ready()
            tool.INPUT.mkdir()
            host = FakeHost()
            with self.env(host):
                with self.assertRaisesRegex(tool.Refused, 'node installation paths already exist'):
                    tool.node_prepare(self.args(root))
            self.assertEqual(host.calls, [])
        with sandbox() as root:
            self.ready()
            host = FakeHost({('systemctl', 'show'): 'not-found\n'})
            with self.env(host):
                with self.assertRaisesRegex(tool.Refused, 'ticket file must be a root 0600'):
                    tool.node_prepare(self.args(root, mode=0o644))
            self.assertEqual(host.ran('groupadd') + host.ran('useradd'), [])

    def test_invalid_relay_share_refuses_before_any_change(self):
        with sandbox() as root:
            self.ready()
            host = FakeHost()
            with self.env(host), mock.patch.object(tool, 'RELAY_PROJECT_PERCENT', 0):
                with self.assertRaisesRegex(tool.Refused, 'relay_project_percent'):
                    tool.node_prepare(self.args(root))
            self.assertEqual(host.calls, [])
            self.assertTrue((root / 'upload-ticket').exists())

    @contextlib.contextmanager
    def installable(self, root):
        """Every node-prepare input present and pinned; yields (host, agent)."""
        release = root / 'release'
        (release / 'bin').mkdir(parents=True)
        (release / 'bin/node-agent').write_bytes(b'node-agent')
        tool.FIRECRACKER_DIR.mkdir()
        fc_pins = {}
        for name in tool.FIRECRACKER_PINS:
            (tool.FIRECRACKER_DIR / name).write_bytes(name.encode())
            fc_pins[name] = sha(name.encode())
        tool.KERNEL.write_bytes(b'kernel')
        tool.ETC.mkdir()
        (tool.ETC / 'server-ca.pem').write_text('server-ca')
        (tool.ETC / 'node-ca.pem').write_text('node-ca')
        tool.DATA.mkdir(mode=0o700)
        (tool.DATA / 'linux-images').mkdir()
        user = mock.Mock(pw_uid=tool.NODE_UID, pw_gid=tool.NODE_UID, pw_dir='/nonexistent', pw_shell='/usr/sbin/nologin')
        host = FakeHost({('systemctl', 'show'): 'not-found\n'})
        agent = sha(b'node-agent')
        with contextlib.ExitStack() as stack:
            stack.enter_context(self.env(host))
            for patch in (mock.patch.object(tool, 'RELEASE_PINS', dict(FILLED['RELEASE_PINS'], **{'bin/node-agent': agent})),
                          mock.patch.object(tool, 'account', side_effect=[None, user]), mock.patch.object(tool, 'check_release'),
                          mock.patch.object(tool, 'release_dir', return_value=release), mock.patch.object(tool, 'FIRECRACKER_PINS', fc_pins),
                          mock.patch.object(tool, 'KERNEL_SHA', sha(b'kernel')),
                          mock.patch.object(tool, 'execution_public_key', return_value='public-key'),
                          mock.patch('grp.getgrall', return_value=[]), contextlib.redirect_stdout(io.StringIO())):
                stack.enter_context(patch)
            yield host, agent

    def test_reserve_too_small_for_the_qualification_artifacts_refuses_before_any_change(self):
        with sandbox() as root, mock.patch.object(tool, '_journal', {'command': 'node-prepare'}):
            self.ready()
            with self.installable(root) as (host, _), mock.patch.object(tool, 'qualification_fit', return_value=(3585, 3584, False)):
                with self.assertRaisesRegex(tool.Refused, r'qualification artifacts \(3585 MiB\) exceed the reserve disk \(3584 MiB\)'):
                    tool.node_prepare(self.args(root))
            self.assertEqual(host.ran('groupadd') + host.ran('useradd'), [])
            self.assertTrue((root / 'upload-ticket').exists())
            self.assertFalse(tool.INPUT.exists())

    def test_success_writes_envelope_policy_and_chain_capacity_and_receipt_records_them(self):
        with sandbox() as root, mock.patch.object(tool, '_journal', {'command': 'node-prepare'}):
            self.ready()
            with self.installable(root) as (host, agent):
                out = tool.node_prepare(self.args(root))
                expected_policy = tool.retirement_policy()
            services = json.loads((tool.INPUT / 'services.json').read_text())
            self.assertIs(services['resource_envelope'], True)
            self.assertEqual(services['resume_retirement_policy'], expected_policy)
            self.assertEqual(expected_policy['historical_helper_sha256'], agent)
            self.assertEqual(services['runtime']['capacity']['disk_mib'], 25472)
            self.assertEqual(services['runtime']['qualification_reserve'], {'vcpus': 1, 'memory_mib': 1024, 'disk_mib': 3584})
            self.assertEqual(profile_shape(), tool.SHAPE)
            self.assertEqual(services['installer']['data_dir'], str(tool.DATA))
            profile = json.loads((tool.INPUT / 'smoke-profile.json').read_text())
            self.assertEqual(profile['workspace'], str(tool.WORKSPACE))
            self.assertEqual(profile['rootfs'], {'path': str(tool.LAB_LINUX_IMAGES / FILLED['CANDIDATE_NAME'] / 'root.ext4'), 'sha256': '1' * 64})
            self.assertTrue(tool.WORKSPACE.is_dir())
            receipt = json.loads((tool.STATE / 'node-prepare.json').read_text())
            self.assertEqual(receipt['resume_retirement_policy'], expected_policy)
            self.assertIs(receipt['resource_envelope'], True)
            self.assertEqual(receipt['cp_node_capacity'], tool.CP_NODE_CAPACITY)
            self.assertEqual(receipt['cp_project_quota'], tool.CP_PROJECT_QUOTA)
            self.assertEqual(receipt['chain_peak_mib'], 25472)
            self.assertEqual(receipt['cp_template'], tool.CP_TEMPLATE)
            self.assertEqual(receipt['qualification_fit_mib']['reserve'], 3584)
            self.assertEqual(receipt['relay_project_percent'], 50)
            self.assertEqual(receipt['inputs']['services.json'], sha((tool.INPUT / 'services.json').read_bytes()))
            self.assertEqual(out['receipt_sha256'], sha((tool.STATE / 'node-prepare.json').read_bytes()))
            self.assertNotIn('secret-ticket', json.dumps(receipt))
            self.assertNotIn('secret-ticket', (tool.STATE / 'journal.jsonl').read_text())
            self.assertFalse((root / 'upload-ticket').exists())
            self.assertEqual([c[0] for c in host.calls if c[0] in ('groupadd', 'useradd')], ['groupadd', 'useradd'])


# ---- apply verification -----------------------------------------------------------

class ApplyVerifyTests(unittest.TestCase):
    PINS = dict(FILLED['RELEASE_PINS'], **{'bin/node-agent': sha(b'node-agent'), 'bin/vmctl': sha(b'vmctl')})

    def setup_files(self, root, attempt='apply', vmctl=b'vmctl', agent_bytes=b'node-agent', **change):
        with filled(RELEASE_PINS=self.PINS):
            policy = tool.retirement_policy()
        plan = good_plan()
        tool.INPUT.mkdir()
        (tool.INPUT / 'service-plan.json').write_text(json.dumps(plan))
        result = {'status': 'SplitServicesRunning', 'plan_sha256': plan['plan_sha256'], 'journal_path': str(tool.DATA / 'service-install'),
                  'node': {'active_state': 'active'}, 'helper': {'active_state': 'active'}, 'replayed': attempt == 'replay',
                  'resume_retirement_policy': fresh(policy)}
        complete = {'version': 1, 'plan_sha256': plan['plan_sha256'], 'files': [], 'resume_retirement_policy': fresh(policy)}
        helper = fresh({'socket_path': '/run/agents-cloud-helper/helper.sock', 'runtime_capacity': tool.CAPACITY,
                        'qualification_reserve': tool.QUALIFICATION_RESERVE, 'resource_policy': tool.MEMORY_POLICY,
                        'resume_retirement_policy': policy})
        for target, value in (('result', result), ('complete', complete), ('helper', helper)):
            if target in change:
                change[target](value)
        (tool.DATA / 'service-install').mkdir(parents=True)
        for path, value in ((root / 'apply-result.json', result), (tool.DATA / 'service-install' / 'complete.json', complete),
                            (tool.SERVICES_ETC / 'helper.json', helper)):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(value))
            path.chmod(0o600)
        agent = Path(policy['historical_helper_path'])
        agent.parent.mkdir(parents=True)
        agent.write_bytes(agent_bytes)
        tool.CP_BIN.mkdir(parents=True)
        (tool.CP_BIN / 'vmctl').write_bytes(vmctl)
        return root / 'apply-result.json'

    def verify(self, root, attempt='apply', vmctl=b'vmctl', agent_bytes=b'node-agent', **change):
        result = self.setup_files(root, attempt, vmctl, agent_bytes, **change)
        with filled(RELEASE_PINS=self.PINS), mock.patch.object(tool, 'verify_data_fs', return_value={'mount_id': '212'}), \
                contextlib.redirect_stdout(io.StringIO()):
            return tool.apply_verify(mock.Mock(attempt=attempt, result_file=str(result)))

    def test_apply_and_replay_pass_with_the_same_policy_everywhere(self):
        for attempt in ('apply', 'replay'):
            with sandbox() as root:
                out = self.verify(root, attempt)
                self.assertEqual(out['apply_verify'], 'pass')
                self.assertIs(out['replayed'], attempt == 'replay')
                self.assertEqual(out['resume_retirement_policy']['historical_helper_sha256'], sha(b'node-agent'))

    def test_each_difference_refuses(self):
        cases = [
            (dict(result=lambda v: v.update(replayed=True)), 'result.replayed'),
            (dict(result=lambda v: v.pop('resume_retirement_policy')), 'result.resume_retirement_policy'),
            (dict(complete=lambda v: v.pop('resume_retirement_policy')), 'complete.resume_retirement_policy'),
            (dict(complete=lambda v: v['resume_retirement_policy'].update(historical_helper_sha256='0' * 64)), 'complete.resume_retirement_policy'),
            (dict(helper=lambda v: v.pop('resume_retirement_policy')), 'helper.resume_retirement_policy'),
            (dict(helper=lambda v: v.pop('resource_policy')), 'helper.resource_policy'),
            (dict(result=lambda v: v.update(status='Incomplete')), 'result.status'),
            (dict(result=lambda v: v.update(plan_sha256='0' * 64)), 'result.plan_sha256'),
            (dict(result=lambda v: v['helper'].update(active_state='failed')), 'result services active'),
            (dict(complete=lambda v: v.update(plan_sha256='0' * 64)), 'complete.plan_sha256'),
            (dict(helper=lambda v: v['runtime_capacity'].update(disk_mib=12288)), 'helper capacity'),
        ]
        for kwargs, message in cases:
            with sandbox() as root:
                with self.assertRaisesRegex(tool.Refused, re.escape(message)):
                    self.verify(root, **kwargs)
        with sandbox() as root:
            with self.assertRaisesRegex(tool.Refused, 'installed vmctl is not release A'):
                self.verify(root, vmctl=b'other-release-vmctl')
        with sandbox() as root:
            # The retirement policy's helper path must hold release A's node-agent.
            with self.assertRaisesRegex(tool.Refused, 'installed node-agent'):
                self.verify(root, agent_bytes=b'other-node-agent')
        with sandbox() as root:
            with self.assertRaisesRegex(tool.Refused, 'result.replayed'):
                self.verify(root, attempt='replay', result=lambda v: v.update(replayed=False))
        self.assertEqual(tool.CAPACITY['disk_mib'], 25472)

    def test_result_file_must_be_root_0600(self):
        with sandbox() as root:
            result = self.setup_files(root)
            result.chmod(0o644)
            with filled(RELEASE_PINS=self.PINS), mock.patch.object(tool, 'verify_data_fs', return_value={}):
                with self.assertRaisesRegex(tool.Refused, 'protections differ'):
                    tool.apply_verify(mock.Mock(attempt='apply', result_file=str(result)))


# ---- journal, main and host helpers ---------------------------------------------------

class JournalTests(unittest.TestCase):
    def test_changes_are_journalled_before_they_happen(self):
        with sandbox() as root, mock.patch.object(tool, '_journal', {'command': 'cp-prepare'}):
            target = root / 'new-dir'
            tool.mkdir(target, 0o700)
            tool.write(target / 'f', 'secret-value', 0o600)
            lines = journal_lines()
            self.assertEqual([(l['kind'], l['target']) for l in lines],
                             [('directory', str(tool.STATE)), ('directory', str(target)), ('file', str(target / 'f'))])
            self.assertNotIn('secret-value', (tool.STATE / 'journal.jsonl').read_text())

    def test_copy_streaming_refuses_changed_source_and_removes_nothing_else(self):
        with sandbox() as root, mock.patch.object(tool, '_journal', {'command': 'data-fs'}):
            source = root / 'src'
            source.write_bytes(b'abc' * 100000)
            tool.copy_streaming(source, root / 'ok', sha(b'abc' * 100000), 0o400, chunk=4096)
            self.assertEqual((root / 'ok').read_bytes(), b'abc' * 100000)
            with self.assertRaisesRegex(tool.Refused, 'copied input differs'):
                tool.copy_streaming(source, root / 'bad', '0' * 64, 0o400)
            self.assertEqual([l['kind'] for l in journal_lines()], ['directory', 'file', 'file'])

    def test_read_only_commands_do_not_journal(self):
        self.assertEqual(set(tool.READ_ONLY), {'preflight', 'plan-review', 'apply-verify'})
        with sandbox() as root, mock.patch.object(tool, 'run', FakeHost()), filled(), \
                mock.patch.object(tool, 'verify_data_fs', side_effect=tool.Refused('x')), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(tool.main(['plan-review']), 2)
            self.assertFalse(tool.STATE.exists())

    def test_refusal_and_failure_exit_codes(self):
        with mock.patch.object(tool, 'check_host', side_effect=tool.Refused('unexpected VM UUID')), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(tool.main(['preflight']), 2)
        err = io.StringIO()
        with mock.patch.object(tool, 'check_host', side_effect=OSError('boom')), contextlib.redirect_stderr(err):
            self.assertEqual(tool.main(['data-fs']), 3)
        self.assertEqual(json.loads(err.getvalue())['failed'], 'OSError')
        self.assertIsNone(tool._journal['command'])

    def test_python_older_than_3_11_refuses_before_anything(self):
        # hashlib.file_digest is 3.11+; route-account would otherwise fail at its receipt,
        # after the account, keys and sshd fragment exist.
        self.assertEqual(REAL_MIN_PYTHON, (3, 11))
        for argv in (['preflight'], ['data-fs'], ['route-account', '--public-key-file', '/x']):
            host = FakeHost()
            err = io.StringIO()
            with mock.patch.object(tool, 'MIN_PYTHON', REAL_MIN_PYTHON), mock.patch.object(tool.sys, 'version_info', (3, 9, 6, 'final', 0)), \
                    mock.patch.object(tool, 'check_host') as check, mock.patch.object(tool, 'run', host), contextlib.redirect_stderr(err):
                self.assertEqual(tool.main(argv), 2, argv)
            self.assertIn('Python 3.11 or later required', json.loads(err.getvalue())['refused'])
            check.assert_not_called()
            self.assertEqual(host.calls, [])
        with mock.patch.object(tool, 'MIN_PYTHON', REAL_MIN_PYTHON), mock.patch.object(tool.sys, 'version_info', (3, 11, 0, 'final', 0)), \
                mock.patch.object(tool, 'check_host', side_effect=tool.Refused('unexpected VM UUID')) as check, contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(tool.main(['preflight']), 2)
        check.assert_called_once()

    def test_free_form_options_are_rejected(self):
        for argv in (['node-prepare', '--reserved-node-id', 'a' * 32, '--ticket-file', '/x', '--candidate', '/y'],
                     ['data-fs', '--size', '1'], ['cp-prepare', '--release-dir', '/x'],
                     ['apply-verify', '--attempt', 'again', '--result-file', '/x'], ['plan-review', '--plan', '/x']):
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                tool.main(argv)

    def test_preflight_reports_pins_sizes_and_lab_paths_without_changes(self):
        with sandbox() as root:
            host = FakeHost({('ss',): ''})
            meminfo = 'MemTotal: 16000000 kB\nMemAvailable: 12000000 kB\n'
            real_read = Path.read_text

            def read_text(self, *a, **k):
                if str(self) == '/proc/meminfo':
                    return meminfo
                if str(self) in ('/proc/sys/kernel/random/boot_id', '/proc/sys/net/ipv4/ip_forward'):
                    return '0\n'
                return real_read(self, *a, **k)
            with mock.patch.object(tool, 'run', host), mock.patch.object(Path, 'read_text', read_text), \
                    mock.patch.object(Path, 'iterdir', return_value=iter([])), \
                    mock.patch('os.statvfs', return_value=mock.Mock(f_bavail=1, f_frsize=4096)), contextlib.redirect_stdout(io.StringIO()):
                out = tool.preflight(mock.Mock())
            self.assertEqual(out['pins_missing'], [])
            self.assertFalse(out['lab_image_fits'])
            self.assertEqual(out['lab_image_bytes'], 65536 << 20)
            self.assertEqual(out['chain_peak_mib'], 25472)
            self.assertEqual(out['shape_sha256'], tool.SHAPE_SHA)
            self.assertIsNone(out['qualification_fit_mib'])   # no kernel or Firecracker in the sandbox
            self.assertEqual(out['data_mounts'], [])
            self.assertFalse(tool.STATE.exists())


# ---- QGA payloads -----------------------------------------------------------------

H8 = '0123abcd'
VALID = {
    'install-stage.sh': {'TOOL8': H8, 'DAY': '20261120', 'WHAT': 'dir'},
    'install-seal.sh': {'TOOL8': H8, 'DAY': '20261120', 'TOOL_SHA': H8 + 'c' * 56},
    'install-tool.sh': {'TOOL8': H8, 'DAY': '20261120', 'TOOL_SHA': H8 + 'c' * 56, 'STEP': 'data-fs'},
    'node-plan.sh': {'VMCTL_SHA': 'a' * 64, 'TOOL8': H8, 'DAY': '20261120', 'TOOL_SHA': H8 + 'c' * 56},
    'node-apply.sh': {'VMCTL_SHA': 'a' * 64, 'PLAN_SHA': 'b' * 64, 'ATTEMPT': 'apply', 'TOOL8': H8, 'DAY': '20261120', 'TOOL_SHA': H8 + 'c' * 56},
}


def compose(name, values):
    header = ''.join('%s=%s\n' % item for item in values.items())
    return subprocess.run(['/bin/bash', '-c', header + (PAYLOADS / name).read_text()], capture_output=True, text=True, timeout=30,
                          env={'PATH': '/usr/bin:/bin'})


@unittest.skipIf(os.geteuid() == 0, 'payload refusal tests expect a non-root runner')
class PayloadTests(unittest.TestCase):
    def test_payload_set_and_syntax(self):
        self.assertEqual(sorted(p.name for p in PAYLOADS.iterdir()), sorted(VALID))
        for name in VALID:
            result = subprocess.run(['/bin/bash', '-n', str(PAYLOADS / name)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, name + result.stderr)

    def test_missing_or_malformed_values_refuse_and_valid_values_reach_the_root_check(self):
        for name, values in VALID.items():
            result = compose(name, values)
            self.assertEqual((result.returncode, result.stdout.strip()), (2, 'refused: run as root'), name)
            for key in values:
                missing = compose(name, {k: v for k, v in values.items() if k != key})
                self.assertEqual(missing.returncode, 2, (name, key))
                self.assertIn(key, missing.stdout, (name, key))
                bad = compose(name, dict(values, **{key: 'x;rm -rf /'}))
                self.assertEqual(bad.returncode, 2, (name, key))
                self.assertIn('refused:', bad.stdout)

    def test_tool_sha_must_start_with_tool8(self):
        for name in ('install-seal.sh', 'install-tool.sh', 'node-plan.sh', 'node-apply.sh'):
            result = compose(name, dict(VALID[name], TOOL_SHA='f' * 64))
            self.assertIn('TOOL_SHA must start with TOOL8', result.stdout, name)

    def test_payloads_bind_the_m5_tool_directory_and_steps(self):
        for name in VALID:
            text = (PAYLOADS / name).read_text()
            self.assertIn('S=/opt/agents-cloud-lab/m5-install-$TOOL8-$DAY', text, name)
            self.assertIn('agents-cloud-m0-02', text)
            self.assertIn('cb9d447f-5fc1-4e42-9358-4db0d7925d83', text)
            self.assertNotIn('m3_lab02_install.py', text)
        tool_sh = (PAYLOADS / 'install-tool.sh').read_text()
        steps = re.search(r'case "\$\{STEP-\}" in ([a-z|-]+)\)', tool_sh).group(1).split('|')
        self.assertEqual(steps, ['preflight', 'data-fs', 'route-account', 'cp-prepare', 'cp-start', 'node-prepare'])
        self.assertIn('python3 -I "$T" "$STEP" "$@"', tool_sh)
        self.assertIn('python3 -I "$T" plan-review', (PAYLOADS / 'node-plan.sh').read_text())
        apply = (PAYLOADS / 'node-apply.sh').read_text()
        self.assertIn('python3 -I "$T" apply-verify --attempt "$ATTEMPT" --result-file "$R"', apply)
        self.assertIn('sha256sum -c --strict', apply)
        for name in ('install-tool.sh', 'node-plan.sh', 'node-apply.sh'):
            self.assertIn('echo "$TOOL_SHA  $T" | sha256sum -c --strict -', (PAYLOADS / name).read_text(), name)
        # The reviewed vmctl and plan are checked in the same payload, before the installer runs.
        check = 'printf \'%s\\n\' "$VMCTL_SHA  $V" "$PLAN_SHA  $P" | sha256sum -c --strict - || refuse'
        self.assertEqual(apply.count(check), 1)
        self.assertLess(apply.index(check), apply.index('"$V" node service-apply'))
        plan = (PAYLOADS / 'node-plan.sh').read_text()
        check = 'echo "$VMCTL_SHA  $V" | sha256sum -c --strict - || refuse'
        self.assertEqual(plan.count(check), 1)
        self.assertLess(plan.index(check), plan.index('"$V" node install --preflight'))


if __name__ == '__main__':
    unittest.main()
