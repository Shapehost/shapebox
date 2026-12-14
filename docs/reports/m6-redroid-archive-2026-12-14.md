# ReDroid archive provenance, 14 December 2026

**The original acquisition was on lab01.** At `572d0746b`, no copy of
the 2,097,311,744-byte archive was found by name or size in the local
project outputs, application data, caches or temporary worktrees checked.
Lab01 remains off. During that search no lab disk was accessed and no image was loaded.

## Where to look in retained evidence

The [M0 record](evidence/m0-android/candidate-inputs.json) is byte-identical
to the one in `f16f4b437`. Its two recorded script digests match that
revision. The acquisition script required the original lab01 hostname.
The [current producer](../../scripts/lab/acquire-redroid.sh) changed the
host checks while retaining the registry and archive steps.

| Evidence | Path relative to the original build host's `/var/lib/agents-cloud` |
| --- | --- |
| [Original acquisition](../architecture/android-persistent-startup.md#inputs-for-roots-separate-candidate-verification) | `android-imports/redroid14-xdD3tSBc/redroid14.tar` |
| Producer comparison | `registry-manifest.json` and `acquire-script.sh` beside that archive |
| Skopeo version, if retained | `skopeo-version.txt` beside that archive |
| Possible second copy in the [M0 image build](../architecture/android-kernel-candidate.md#pipeline-and-resource-limits) | `android-images/candidate-S9a2cuv2/redroid.tar` |

These are historical locations. The builder copied the input into its
candidate directory before staging a copy on the guest data disk.
The [smoke harness](../../scripts/lab/android_smoke.py) removes the
guest's import file after loading it. A bootable imported image therefore
cannot establish that the original archive remains available.

## Recheck without a lab

From a checkout with the original history, compare the producer scripts
without running either one. Both matched on 14 December. The repository
pin check passed with an empty `checked_outputs` object and all eight
producer checker tests passed.

The historical and current ReDroid scripts both hash to
`622de7f6c3e41deb0c6960936de3101d7750d2a0e7d6b46d1fe8c670fa6c3cc6`
from the worker dispatch line after host checks through the end of the file.
The checker now rejects changes to worker dispatch, compressed layer size,
target architecture, archive tag and expected diff-ID count. All five edits
previously passed with unchanged digest assignments. This comparison
leaves host admission, installed tool versions and archive bytes unverified.

```sh
python3 -IB - <<'PY'
import hashlib, json, pathlib, subprocess
source = 'f16f4b437f4394e11e895a782c2e63662211d2b9'
record = json.loads(pathlib.Path('docs/reports/evidence/m0-android/candidate-inputs.json').read_text())
for script, section, label in [
    ('acquire-redroid.sh', 'acquisition_sha256sums', 'acquire-script.sh'),
    ('build-android-rootfs.sh', 'rootfs_sha256sums', 'build-script.sh'),
]:
    data = subprocess.check_output(['git', 'show', source + ':scripts/lab/' + script])
    line = hashlib.sha256(data).hexdigest() + '  ' + label
    if line not in record[section].splitlines():
        raise SystemExit('mismatch: ' + script)
    print(script, 'matched')
    if script == 'acquire-redroid.sh':
        marker = b'\nif [[ ${1:-} != --worker ]]; then\n'
        for name, raw in [('M0', data), ('checkout', pathlib.Path('scripts/lab', script).read_bytes())]:
            print(name, hashlib.sha256(raw[raw.index(marker) + 1:]).hexdigest())
PY
python3 -IB scripts/lab/android_producer_check.py --pins-only
python3 -IB scripts/lab/test_android_producer_check.py
```

## Acceptance boundary

If an authorized copy of the producer directory becomes available, run
the [offline producer check](../runbooks/release-n-lab02-install-tooling.md#check-the-android-kernel-and-redroid-outputs-offline).
If only a builder copy survives, supply its actual path to the
[input inventory](../runbooks/release-n-lab02-install-tooling.md#inventory-android-inputs-before-booking-hardware)
and record the missing producer evidence separately.

In either case require SHA-256
`caf4bce414d1cc0f9228a4fbfc29c0ddef6df483d5a2d5d0909b01d1cc1f78c8`
over the complete Docker archive. The pinned registry manifest and loaded
image ID describe different bytes. The M0 receipt omits the Skopeo
version, so exact serialization from a fresh acquisition remains unproven.
A new acquisition requires an admitted builder. No candidate pin,
template, host approval or installed M6 result follows from this review.

## Later recovery

The [offline recovery](m6-android-plan-2026-12-14.md#recovered-inputs-for-5319f8aec)
confirmed the complete original artifact digest. The owner authorized
only the two build inputs. Producer metadata remains unverified.
