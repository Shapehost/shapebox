# Heartbeat spacing during slow qualification

**A successful qualification can leave a heartbeat gap longer than two
minutes.** On 15 December, two separate Linux ARM64 containers ran the
[agent timing test](../../cmd/node-agent/heartbeat_timing_linux_test.go)
at `51595f446` (same test files published at `894998f33`) against their own loopback mTLS fixtures. The 40-second
generation observation finished inside the
[45-second helper budget](../generation-measurement.md#heartbeat-timing).
The second heartbeat still arrived 4.030 seconds past the
[inventory freshness threshold](../../migrations/0008_qualification_retirement.sql).

| Scripted observation | First heartbeat to smoke reply | Reply to next probe | Probe elapsed | Heartbeat spacing | Margin to 120 s |
| --- | ---: | ---: | ---: | ---: | ---: |
| 28 s | 83.091 s | 1.014 s | 28.033 s | 112.141 s | +7.859 s |
| 40 s | 83.008 s | 1.010 s | 40.008 s | 124.030 s | −4.030 s |

The [test server](../../cmd/node-agent/qualification_recovery_test.go)
timed receipt of sequences 1 and 2 using the process monotonic clock.
Spacing includes transport and journal work. Each run recorded one
challenge, one accepted smoke and two successful generation probes.
Both stopped cleanly on SIGTERM. A test pass means the measurement
completed. The margin is calculated from request receipt times. There
was no database, policy decision, placement, or observed Ready state.

The unchanged [agent loop](../../cmd/node-agent/main.go) used its normal
30-second target interval. A scripted helper supplied immediate preflight
success and a first generation. Its 83-second smoke delay approximates
the [fourth Paris rehearsal](r8-fresh-install-drill-2026-12-14-fourth.md).
The next probe used the duration in the table. The test exercised
initial qualification with a synthetic AMD64 generation. A renewal can
follow the same serialized path. Actual helper contention, provenance
binding, certificate rotation, lifecycle reconciliation and guest
execution were outside the measurement.

## Reproduction

Build the test executable at the selected revision with Go 1.27.3.

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go test -c -o agent.test ./cmd/node-agent
```

In separate disposable Linux ARM64 containers, set
`SHAPEBOX_TEST_HEARTBEAT_TIMING` to `28s` and `40s` respectively.
Run `./agent.test -test.v -test.timeout=175s -test.run '^TestSerializedHeartbeatTiming$'`.
The observed runs used Alpine 3, a one-CPU limit, 256 MiB memory limit,
loopback only, no capabilities, read-only root and private writable tmpfs.
An initial bind mount attempt failed before either test started. Copying
the executable over stdin into a private executable tmpfs removed the
mount dependency. The containers were removed after exit. Linux ARM64
vet and the existing delay, accepted retry and retained failure agent
tests passed separately.

## Implications for installed qualification

Keep the existing freshness threshold and full generation checks.
Measure sequence gaps across a real renewal under workload before
accepting the candidate. A short gap at idle does not bound the gap
after a slow smoke. Even removing the one-second pause would have left
the longer case over budget.

A second heartbeat during smoke requires design work. The
[helper](../../internal/localhelper/server.go) shares one admission slot
between smoke and generation requests. A busy reply can lead to a
heartbeat without generation, which [invalidates the previous
qualification](../../internal/enrollment/store.go). Any scheduling change
should preserve ordered sequences and fresh evidence and test helper
contention, generation changes, cancellation and revocation.

## Renewal with work before the receipt

The two initial experiments used the 83-second receipt interval as the
entire helper delay. The [smoke entry point](../../internal/hostruntime/policy.go)
first validates the profile, including both source disks. The
[journal](../../internal/hostruntime/journal.go) then observes the host
generation before recording the intent that supplies `Receipt.StartedAt`.
The [qualification lane](../../internal/hostruntime/qualification_provenance.go)
can also perform checks outside the receipt interval.

The `renewal` mode of the [timing test](../../cmd/node-agent/heartbeat_timing_linux_test.go)
gives the first accepted qualification an artificial 75-second lifetime.
The test server reports the previous qualification as current at heartbeat
2. The normal renewal lead then triggers a distinct challenge. The test
delays the helper for 29 seconds before starting its 83-second receipt.
It delays the next generation observation by another 20 seconds. The
29 and 20 seconds are assumptions informed by the earlier aggregate
timings. No individual request was timed that way on the Paris host.

The test server accepts synthetic receipts and does not enforce freshness
or real qualification expiry. The test measures spacing between requests
2 and 3. It omits actual disk reads, helper contention, provenance,
reconciliation and execution grants. Only an installed workload can
establish whether readiness survives a renewal.

On an isolated Linux host with loopback and an empty private temporary
directory, run each case in its own test process.

```sh
for timing in 28s 40s renewal; do
  SHAPEBOX_TEST_HEARTBEAT_TIMING="$timing" go test -race -v -count=1 \
    -timeout=230s -run '^TestSerializedHeartbeatTiming$' ./cmd/node-agent
done
```

With the agent at `5a56c6901`, the renewal gap was **133.113 seconds**,
13.113 seconds over the inventory limit. The helper spent 29.030 seconds
before the receipt and 83.005 seconds inside it. The next probe began
1.022 seconds after the smoke reply and took 20.026 seconds. Two
challenges, two accepted smokes and three generation probes completed.
The two earlier controls measured 112.088 and 124.065 seconds respectively.

All three processes passed with Go 1.27.3 race instrumentation in one
network-disabled Linux ARM64 container with three CPUs, private tmpfs
and no capabilities. The accepted delay, accepted retry and retained
failure tests passed three times each. Linux ARM64 and AMD64 vet passed.
The container was removed. These results show that a successful probe
well within its own deadline can still follow an expired heartbeat.

## Pending renewal at the control plane

The [PostgreSQL regression](../../internal/enrollment/renewal_delay_integration_test.go)
at `780f4dc8e` simulated a 133-second gap with an expired prior
qualification and a pending challenge still within its lifetime.
The control plane refused the pending result while the heartbeat was
stale. A fresh heartbeat with the same generation allowed acceptance.
An intervening heartbeat without a generation invalidated the pending
challenge even after the original digest returned. In that case the
test required a new challenge in a higher epoch. Both paths checked
replay and exactly two qualification acceptance events, initial and recovered.

The regression passed three times with Go race instrumentation and
disposable PostgreSQL 16.16. It shifted fixture timestamps without
waiting 133 seconds. It does not show uninterrupted readiness or identify
the cause of the Paris shutdown. The separate [R8 reboot check](../runbooks/r8-fresh-install-drill.md#offline-reboot-review)
checks sampled evidence only. All five synthetic reviewer tests passed
with Python 3.9, 3.11, 3.12 and 3.13 at `fe9edf8fa`.

## Accounting for time outside the receipt

The [Paris workload](r8-fresh-install-drill-2026-12-15.md#renewal-under-load)
renewed with 2.596 seconds of validity remaining. The initial receipt
covered 54.476 seconds, but issuance to acceptance took 64.658 seconds.
The original schedule added 45 seconds to the receipt alone. That left
out preparation and reporting time.

The [node schedule](../../internal/nodeclient/qualification.go) now takes
the longer of two durations. Receipt start and finish come from the node.
Challenge issuance and acceptance come from the control plane. Each
difference uses a single clock. The same 45-second allowance covers a
30-second heartbeat interval and 15 seconds of additional work. The
lead stays between one and three minutes. A slow replay may therefore
trigger earlier work on the next cycle. The server still determines
acceptance, freshness and expiry.

For those initial measurements the lead changes from 99.476 to 109.658
seconds. That is a scheduling threshold. The next eligible heartbeat
determines when the request actually starts. No improvement in installed
renewal margin has been measured yet. The change does not prevent a long
serialized smoke from delaying the next heartbeat.

The duration tests passed five times with Go race instrumentation.
Five isolated Linux ARM64 runs also covered persisted restart, including
a 54-second receipt, 65-second issuance-to-acceptance interval and 105
seconds until expiry. The test required renewal with unchanged validity.

The Linux ARM64 history test at `2a63bba0c` passed 1,150 simulated
cycles at a 720-second interval, covering the 180-second maximum lead.
The historical 867.5-second control also passed. Both tests include
restarts, generation changes and a refusal interval. This verifies
retention under simulated time, independent of installed uptime.

## Offline paired disk staging on 15 December

The fifth Paris installation exceeded the first heartbeat limit by
14.929 ms. [PR #1162](https://github.com/Shapehost/shapebox/pull/1162)
changed disposable staging and added timing observations. The subsequent
[installed run](r8-fresh-install-drill-2026-12-15-sixth.md#heartbeat-evidence)
observed 73.203439 seconds between the first two heartbeats. The machine
also remained running through a distinct accepted qualification.

At `f68727809`, the [Linux fixture](../../internal/hostruntime/smoke_xfs_linux_test.go)
passed in a disposable two-CPU, 2 GiB ARM64 VM with no network or shared
folders. Rocky Linux 9.7 ran kernel `5.14.0-611.5.1.el9_7.aarch64` with
XFS reflink enabled. The test binary SHA-256 was
`55f562e2f7911549dbb059ad18e1f80917eb839f98c155cc45e092a6947331ee`.

- With each incorrect disk hash in turn, staging failed before initrd copy.
- With correct hashes, the kernel, initrd and two 8192-byte synthetic
  disks matched the source digests. All four were regular files with
  mode 0600, UID and GID 65534 and one link.
- Both disks used the real clone ioctl. Each accepted a two-byte write
  at offset 4095 and retained the change on reopen. Both sources kept
  their original hashes. The empty parent was removed, the guest shut
  down and the temporary VM files were deleted.

To reproduce, build the test with Go 1.27.3 for Linux ARM64 and provide
it on read-only media to an isolated disposable VM. Verify its digest
against the local build before executing it as root. The parent must be
new and private on reflink-enabled XFS with trusted ancestors.

```sh
mkdir -m 700 /root/payload
SHAPEBOX_SMOKE_XFS_PARENT=/root/payload ./check -test.count=1 -test.run '^TestSmokeBootXFS$' -test.v -test.timeout=45s
rmdir /root/payload
```

Require passes for root, data and writable. A skip supplies no evidence.
These small files cannot establish bootability, persistent disk behaviour,
installed performance or heartbeat acceptance.

## Candidate extraction

On `9545c0926`, the initial emulated Linux AMD64 verification succeeded
but extraction reported an invalid release artifact. Three fresh isolated
containers then verified and extracted the same signed input with matching
results. A native Linux ARM64 verifier built from the same source agreed
on all 17 files. The first extraction failure remains unexplained. This
is separate from the [prior process crash](r8-fresh-install-drill-2026-12-15-fifth.md#candidate).

### Isolating the emulated failure

The [opt-in replay](../../internal/release/drill_replay_test.go) at
`85531efd3` used the retained disposable archive, signature, manifest and
public test key. It checks the verified and extracted receipts, file
creation and sync counts, final parent sync and each extracted file's
length and SHA-256. It never executes a payload. Supply an absolute,
private directory containing `release-signing-test.pub.pem` and the
`build-a` release files for `v0.0.0-drill.1`.

```sh
SHAPEBOX_TEST_DRILL_ARTIFACTS=/absolute/private/directory \
  go test -count=5 -failfast -v -run '^TestDrillExtractionReplay$' ./internal/release
```

Ten native Linux ARM64 replays passed. The first emulated Linux AMD64
replay stopped with a Go allocator invariant failure in the flate reader
during extraction. Both binaries used Go 1.27.3 with CGO disabled in
network-isolated containers with one Go scheduler thread and asynchronous
preemption disabled. The ARM64 Linux VM used QEMU for x86-64 execution.

A separate program using only the Go standard library reopened the
same gzip file, streamed at most 512 MiB through SHA-256 and printed the
byte count and digest per iteration. All ten native Linux ARM64 reads
and the first four emulated reads returned 120018432 bytes and matched
the system gzip digest
`a79d22be49fde0ef521f050b4e784e2776925b79484037c75ae3a7d59ccb2740`.
The emulated program then faulted while formatting output. That failure
requires no Shapebox code. It does not explain the earlier validation
error or establish a specific QEMU or Go defect. Retain the failure and
require independent native verification before relying on these bytes.
