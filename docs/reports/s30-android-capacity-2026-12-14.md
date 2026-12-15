# Android fixture capacity checks, 14 December 2026

The [single-machine API fixture](../../scripts/lab/android_api_fixture.py)
previously inspected the parent directory twice. In a synthetic test with
sufficient space on that filesystem and one byte too little in the runtime
workspace, preparation reached candidate validation. It also accepted a
duplicate memory reading, bytes labelled as KiB by the parser, and
floating-point or boolean quota values equal to the expected integers.

Both the API fixture and the [managed fixture](../../scripts/lab/android_managed_fixture.py)
check the runs filesystem before allocation. They measure the runtime
workspace before validating the candidate and again immediately before
binding the profile. A shortfall in any resource stops preparation. Both
fixtures retain the final reading alongside the contract.

| Fixture | CPUs in affinity mask | Available memory | Filesystem free |
| --- | ---: | ---: | ---: |
| Single-machine API | 4 | 14.5 GiB | 76 GiB |
| Managed 2 or 100 cycles | 6 | 20.5 GiB | 196.375 GiB |

These are unchanged minimums. In candidate provenance, read
`resource_observation.free_bytes`, `available_memory_bytes` and `vcpus`.
For each field, `resource_headroom` gives the measured amount minus its
minimum in bytes or CPU count. A zero value means the threshold was met
exactly. Quota and reserve fields describe configuration. Confirm the
installed limits and dependencies separately.

The [tests](../../scripts/lab/test_android_capacity_observation.py) supplied
synthetic disk, memory and CPU readings. After an initial pass, reducing
the workspace free space by one byte, available memory by one KiB or
affinity by one CPU stopped all three modes before candidate validation.
Exact thresholds and positive margins survived in the output.

## Capacity changes during candidate validation

Checking the 4 GiB root and 8 GiB data images takes time. Previously,
nine synthetic cases allowed binding after a resource fell below its
minimum during validation (three resources across three modes). Six
more recorded stale headroom when the final reading still met or exceeded
the minimum. The new tests confirm that shortfalls prevent both profile
binding and writing `profile.json`. Successful runs report the final
headroom, including zero at the exact threshold.

Python 3.9.6 passed 61 Android tests and 31 release tests.

```sh
cd scripts/lab
python3 -m unittest discover -p 'test_android*.py'
python3 -m unittest test_release_n_android
```

No live capacity was measured or reserved. Filesystem readings inside
a VM cannot establish physical space for sparse disk growth. L15 remains
held for separate host and guest qualification under the
[managed contract](../architecture/android-managed-checkpoints.md).

## Input paths before admission on 15 December

The [shared path check](../../scripts/lab/android_managed_contract.py)
now rejects repeated input names, the filesystem root, NUL, non-string
values and the double leading slash that Linux treats as a single slash.
Before the change both fixture loaders and the profile binder accepted
ambiguous names in the synthetic tests. A follow-up rejected unpaired
Unicode surrogates that could map to another UTF-8 name on Linux.

At `c01bed181`, all 96 Android tests and 39 release Android tests passed
on each of Python 3.9, 3.11, 3.12 and 3.13. These checks cover path
spellings only. They cannot establish inode identity, physical storage
capacity or installed readiness. Preserve old bundle pins. Compute new
fixture digests for a future candidate. Android installation stays on hold.

## Cold drill admission on 15 December

The [cold adapter](../../scripts/lab/android_persistent_acceptance.py) now
samples the runs filesystem, memory and CPU affinity before taking locks and
again after pin and image verification. The synthetic main-path tests reached
directory creation on the old adapter with one CPU, a one-byte shortfall on
the runs filesystem or a one-KiB memory shortfall after image verification.
The revised adapter refuses these cases and malformed or duplicate memory
readings at either sample. Exact thresholds reach the allocation boundary.

All 98 Android tests and 39 release Android tests passed on Python 3.12.
The ten cold adapter tests also passed on Python 3.9, 3.11 and 3.13.
The tests intercepted allocation and used no lab or guest. Installed cold
reopen and physical capacity remain unverified by this change.
