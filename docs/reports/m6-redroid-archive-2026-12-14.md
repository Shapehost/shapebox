# ReDroid archive provenance, 14 December 2026

## Recovered copy verified offline

A later check of a private copy recovered from lab01 matched the
[M0 receipt](evidence/m0-android/candidate-inputs.json) and release-N pin.
The [sanitized result](evidence/m6-redroid-2026-12-14/docker-archive.json)
contains the measured Docker archive, configuration and layer digests.
Verification read the copy locally with Python 3.9 and 3.12. Both produced
identical results. The verifier did not contact the lab, extract files,
load an image or run Android.

| Bytes checked | Size in bytes | SHA-256 |
| --- | ---: | --- |
| Complete Docker archive | 2,097,311,744 | `caf4bce414d1cc0f9228a4fbfc29c0ddef6df483d5a2d5d0909b01d1cc1f78c8` |
| Linux amd64 image configuration | 507 | `639792975c26fa2920562c5b8dfbb808405f4a6ecce8fb65005e07b484d4d392` |
| Single uncompressed layer | 2,097,304,576 | `1510cf8b3200b6e4812e52d1acf556fdf6030d07c4f49b4882d7ebe9cbbf730f` |

M0 recorded the first two hashes. The layer digest comes from hashing
the raw layer bytes and matches the configuration's only `rootfs.diff_ids`
entry and the Docker manifest's layer filename. The manifest references
the expected configuration and tag `docker.io/library/redroid-m0:14-pinned`.
The [checker](../../scripts/lab/android_archive_check.py) accepts this
specific seven-entry Docker archive layout. It reads one MiB at a time,
limits metadata to 16 KiB per entry and checks the legacy link as text
without following it.

From a trusted checkout, point `REDROID_ARCHIVE` at a protected regular
file with no concurrent writers. Exit 0 requires all checks to pass.

```sh
python3 -IB scripts/lab/android_archive_check.py --archive "$REDROID_ARCHIVE"
python3 -IB scripts/lab/test_android_archive_check.py
```

This check establishes the content of the retained copy. The registry
manifest and compressed registry layer are separate inputs. Their bytes
were outside this check. Matching the archive cannot establish the chain
of custody or reproduce Skopeo's original serialization from a fresh pull.
The [producer directory checks](../runbooks/release-n-lab02-install-tooling.md#check-the-android-kernel-and-redroid-outputs-offline),
host admission and installed Android gates remain separate.

## Registry metadata recheck

On 14 December a separate HTTPS metadata request for the pinned manifest
of `docker.io/redroid/redroid` returned 505 bytes. SHA-256 over the raw
response matched M0's `11d58a64bfbde2253d1cce81bff409ff58174980222d1bada232d9ef59181191`.
The OCI manifest names the same 507-byte configuration measured above.
Its one gzip layer descriptor lists 873,334,931 bytes and digest
`sha256:86b52fe148613a2f8ff3696f7b23eec65409ebe64c1dfdfe0438357695c594ad`.
The request fetched metadata only. The compressed blob was neither
downloaded nor independently hashed.

The Ubuntu base checksum list still named the builder's pinned 24.04.5
AMD64 archive. Docker's public signing key matched the pinned SHA-256
and its Noble AMD64 package index still listed Docker CE and CLI
`5:29.9.3-1~ubuntu.24.04~noble` and containerd.io
`2.4.2-3~ubuntu.24.04~noble`. The admitted guest must verify the
signatures and installability during the build.

## Earlier search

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
