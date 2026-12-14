# Firecracker snapshot interruption, 14 December 2026

**S0(a) and S0(b) passed on lab02.** This is a single direct KVM run
for [CKP-105](../security/findings-register.md#ckp-105). Keep
`checkpoint_suspend_abort` disabled. Repeat the test in the S4 window
before enabling a lab abort and re-pin after any Firecracker change.

## Inputs

The [test](../../internal/hostruntime/firecracker_api_serialization_linux_test.go)
came from `5c2bfd537db82e5d2554375c400da01ce4756824`, built with
Go 1.27.3 for Linux amd64 with CGO disabled. The original JSON digest
below predates the evidence note in its `proven` field. Both the coordinator
and the isolated service verified all five files.

| Input | SHA-256 |
| --- | --- |
| hostruntime.test | `5cdf8ce7a238a8ea7c7739e3ccd5ca28b4ab9d663d7d9d0cff5ac6968b974b1f` |
| firecracker-api-serialization.json | `d2d763b969f96463c27098fcf12a52371c8cf2ac57be83b89df3bf6a8eaeb42c` |
| Firecracker v1.16.0 | `9b15fcdc63f95262c40c9eacfb510fca4353b567dd7624086f759982158efa61` |
| vmlinux 6.1.155 | `e20e46d0c36c55c0d1014eb20576171b3f3d922260d9f792017aeff53af3d4f2` |
| [Minimal root](desktop-rebuild-2026-12-14.md) BH6fBgkb, read-only copy | `2adf1851c23723c3d39c4d7429ae4bedc9381e819d55304b3d27a4d45112f533` |

## Observation

The first idle check refused staging. The next preflight passed. One
transient service on Linux 6.8.0-155-generic ran as a dynamic unprivileged
user with KVM access, a private network with only loopback, a 6 GiB memory
limit, no swap and a private 3 GiB tmpfs. The test used one vCPU and
1 GiB guest RAM. No memory left the host. The test harness warned about
the writable tmpfs parent, noexec mount and unset HOME. The selected test
executes the pinned binary from a read-only bind and uses temporary
storage for data. No full package run is claimed.

```text
./hostruntime.test -test.v -test.count=1 -test.timeout=320s -test.run '^TestFirecrackerInspectWaitsForCutSnapshot$'
=== RUN   TestFirecrackerInspectWaitsForCutSnapshot
--- PASS: TestFirecrackerInspectWaitsForCutSnapshot (5.11s)
PASS
TEMP_REMOVED
```

The client requested a 1 ms deadline after Pause. The request returned
an error before the completion line appeared. The test does not measure
the cut time or classify that error. By the time Inspect answered Paused
on a fresh connection the completion line was present. The full 1 GiB
memory file and nonempty state file retained their sizes and modification
times through the one-second recheck. Both resumes, after the interrupted
request and after a completed snapshot, reported Running with the original
process ID and start time.

This does not establish guest application continuity or a 30-second
grant overrun. [S0(c) and installed S1–S5](m5-transaction-review-2026-12-14.md#remaining-proof)
still require separate fault work. The local Unix socket regression at
`1bb1fd7a7` also passed 20 race-enabled repetitions for a lost response
without replay. That fixture does not run a VMM.

## Lab return

The service deactivated successfully. The temporary directory was empty
and removed. Cleanup initially stopped on the empty bind destination.
After checking ownership and absence of a mount, the coordinator removed
that directory, rechecked all five input hashes and removed only the test
copies. The cgroup, service and processes were gone. All four builds had
exited zero. No user, database client or KVM holder remained. The first
shutdown check also matched the guest root device by label. Restricting
the builder check to service units resolved that false match.

Lab02 started at 07:59 UTC and returned to `shut off (shutdown)` by
08:12 UTC via the guest agent. No installation or archive removal occurred.
The four image candidates and build records remain. Lab01 stayed off
with autostart disabled. The fully allocated CI guest retained runtime
ID 1. Parent and inventory matched twice after shutdown. The last check
showed 124,268,150,784 bytes free and 70,254,592,000 after active growth.
The all-disk verdict remained negative. The authorized exception excludes
only lab01 growth. The shared gate and its backup reopened after the
08:12:40 UTC capacity check.

The [drift comparison](../../scripts/lab/parent_drift.py) returned 1 for
the reference and 35 further observations from 07:28:42 to 08:12:38 UTC.
Six samples added packagekit.service before startup and one added
NetworkManager-dispatcher.service at 07:59:40. Both cleared without
intervention. Containers and normalized firewall data matched throughout
the samples. The final observation matched the reference except for time.
