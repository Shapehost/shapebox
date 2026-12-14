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
