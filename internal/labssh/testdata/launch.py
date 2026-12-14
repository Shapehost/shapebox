"""Compose SSH staging with the actual isolated guest inventory checks."""
import hashlib
import json
from pathlib import Path
import shutil
import sys

sys.path.insert(0, '/fixture/scripts/lab')
from test_checkpoint_network_two_cycle_launcher import NetworkBundleTests

# Derived independently from the fixed synthetic byte vector, never from
# the received file. The delivered kernel is an inert, required bundle input.
KERNEL = 'be9c0b0032fcef16088973d39bcfa8d96aa842dbc052529d901934e1dac54cd3'


def review(case, trial, stage, acknowledged):
    source = stage / 'kernel'
    if trial == 'lost acknowledgment':
        # A complete matching destination cannot resolve a failed SSH exit.
        # Stop here. Neither a launch nor a retry is inferred from its hash.
        case.assertFalse(acknowledged)
        with source.open('rb') as stream:
            case.assertEqual(hashlib.file_digest(stream, 'sha256').hexdigest(), KERNEL)
        case.assertFalse(case.marker.exists())
        return

    root = case.prepare('bundle')
    files = json.loads((root / 'source-sha256.json').read_bytes())
    files['inputs/kernel'] = KERNEL
    case.write_manifest(root, files)
    target = root / 'inputs/kernel'
    target.parent.mkdir(mode=0o700)
    if source.exists():
        shutil.copyfile(source, target)
    if trial == 'changed input':
        with target.open('r+b') as delivered:
            delivered.write(b'X')
    if trial == 'stale harness':
        # The transfer succeeded, but an older cleanup harness remained.
        # The import marker must remain absent even for a valid Python file.
        (root / 'scripts/lab/managed_forwarding_reboot.py').write_text('# old cleanup\n')

    if acknowledged:
        case.assertIn(trial, ('changed input', 'stale harness', 'retry'))
        case.launch(root, success=trial == 'retry', imported=trial == 'retry')
    else:
        # Independent negative control: even if an operator bypassed the
        # transport result, guest verification must refuse these bundles.
        case.assertIn(trial, ('interrupt', 'existing'))
        case.launch(root)


case = NetworkBundleTests()
try:
    case.setUp()
    review(case, sys.argv[1], Path(sys.argv[2]), sys.argv[3] == 'acknowledged')
finally:
    case.doCleanups()
case.assertFalse(case.base.exists())
