# Snapshot recovery in Chromium and the CLI

At `913860358`, three clean runs of the
[seeded browser fixture](../../internal/httpapi/snapshot_recovery_browser_integration_test.go)
passed in 4.84, 4.82 and 4.72 seconds with the Go race detector. Each run
used a new disposable PostgreSQL 16.16 cluster, the matching CLI and
Chromium 151.0.7922.34 on macOS ARM64. Each receipt confirmed completion,
schema removal and credential cleanup. The temporary server, browser,
private CLI state, screenshots and database were removed.

The [driver](../../scripts/lab/snapshot_recovery_browser.mjs) checked the
recovery catalog at desktop and mobile widths, compared CLI and API
results, retried an accepted cancellation after a lost response, exercised
stale deletion and cancellation and checked project and membership changes.
The recovery catalog included the [new verification checks](x11-snapshot-verification-2026-12-14.md).
No guest started or data moved off host.

The first run put CLI state under the macOS `/tmp` symlink. Login
failed. Using a private path without a symlink resolved that step.
After switching from a browser-wide TLS exception to the fixture public
key, the old cancellation interceptor still used a separate HTTP client.
That client rejected the fixture certificate. The driver now drops the
original Chromium response after receiving an HTTP success status from
the exact cancellation endpoint. It compares the retried body with the
original body. Requests to other origins are blocked. Eight Node tests
passed, including a refusal, incorrect method or URL, transport failure
and inability to drop a response.

See the [validation procedure](../snapshot-recovery-validation.md).
The test public key is local to the fixture. Public browser trust,
physical mobile behavior and off-host durability remain unqualified.

## Source, disk size and retention

At `8f67a37c2` the dashboard and CLI connected each publication to
its source snapshot and explained the separate remote charge. The
[driver](../../scripts/lab/snapshot_recovery_browser.mjs) checks the
confirmation text before accepting a stale local deletion or cancellation.
The initial focused tests failed on the missing source and warning.

At `5c2bfd537db82e5d2554375c400da01ce4756824` both interfaces also
identified the source machine and distinguished captured disk sizes
from current reservations. In the seeded recovery catalog the deleted
snapshot's root and data disks each held 134,217,728 logical bytes.
The local reservation was zero. Its publication still reserved 256 MiB
remotely. These values describe a fixture, not a provider invoice.
Unavailable or invalid manifest sizes display as unavailable.

The [combined dashboard run](s39-dashboard-suite-2026-12-14.md) passed
all four scenarios on both revisions using macOS ARM64, Go 1.27.3,
a race-enabled HTTP test binary, a separately built CLI, headless
Chromium and disposable PostgreSQL 16.16. Both runs reported schema and
credential cleanup. Each independent database check found zero extra
schemas before shutdown. The driver checked the desktop fields, mobile
width at 390 pixels, CLI output and the API response. It repeated
the lost-reply and stale-action checks. No guest or provider ran.

### Task acceptance

The final revision passed the following additional tests twice with
race detection, no skips and isolated PostgreSQL 16.16 clusters.
The 26 executions in the first command include state eligibility and
the running-machine and unconfirmed-shutdown refusals. The second
command passed 12 executions including HTTP project isolation,
restore backend and quota refusal, and rollback during an abort/start
race. These backend cases were exercised separately from Chromium.

```sh
go test -p 1 -race -v -count=2 -tags integration \
  -run '^Test(SnapshotRecovery.*|SnapshotPortabilityNoLiveCaptureAfterRestart|SnapshotRejectsUnconfirmedShutdown|PublicationRetentionTombstoneGraceCollectionAndUploadFence|PublicationTombstoneExcludedFromRecoveryArtifacts)$' \
  ./internal/machines
go test -p 1 -race -v -count=2 -tags integration \
  -run '^Test(SnapshotRecovery(HTTPProjectIsolation|BrowserSeedContracts|BrowserPrivateHandoff)|PublicationRestore(AdmissionRejectsInvalidSourcesAndQuota|AbortOldStartWinnerPreservesNormalCleanup|AbortTransactionRollbackAndStartRace))$' \
  ./internal/machines ./internal/httpapi
```

Independent review confirmed the M4-05 UI and CLI scope against the
[manual deletion policy](../operator/publications.md#beta-retention-policy)
and [collection follow-ups](m4-collection-followups-2026-11-17.md).
Live snapshots stay disabled until drain, consistency and thaw recovery
are qualified. The [14 December scope decision](../design/snapshot-portability.md#capture-and-restore-boundaries) resolves SNP-25.
Installed collection and independent-host recovery remain open.

## Historical durability and local availability

At `803b55dcc523c46323c09dc1a93c5ffe43b4950a`, the browser driver checked
both a ready snapshot and a deleted one against the API. Chromium
displayed the following fields on desktop and at 390 pixels wide.
The CLI printed the corresponding values on each snapshot's own line.

| Snapshot | Consistency | Historical durability | Local available |
| --- | --- | --- | --- |
| Ready | offline | local_ready | Yes |
| Deleted | offline | local_ready | No |

The ten driver tests passed. The same combined dashboard procedure passed
all four scenarios, including cleanup. The disposable PostgreSQL cluster
had zero extra schemas before shutdown. Only the test driver changed
after the tracker update. The product code matches the locally staged
`5c2bfd537` release.

The [installed R8 readbacks](r8-fresh-install-drill-2026-12-13.md#restore-profile)
were separate. On rechecking both receipts, all 16 recorded expected
and fork digests agreed. Both forks had distinct boot IDs and both sources
remained stopped. Both manifests recorded `offline` and `local_ready`.
Both receipts match the driver at `ed9fa6ba6` with SHA-256
`2f18ea66e5c6389315e3ef91696e60bc40f96ddfb949fb1e38f750fc35509884`. This covers the sampled writes on one earlier installation.
It does not establish a general guarantee for every completed write.

## Readback identity checks

The updated [driver](../../scripts/lab/m3_05_snapshot_readback.py)
compares the manifest against the observed stop before it requests a
restore. It checks project, snapshot, machine, source generation, node
and stop operation, then verifies that the fork runs on that node and
the stopped source retains its identity. The December receipts predate
these checks. The [runbook](../runbooks/m3-05-offline-snapshot-readback.md#pins)
requires new pins after merge. Installed persistence on the selected
release remains open.

All 18 local driver tests and three pin checks passed. The simulated
installation received no restore request after a mismatched manifest
stop operation or generation. A fork on another node received no guest
readback request. Neither retained R8 receipt was changed.

## Separate M3-05 persistence evidence

For the selected release, review the original private `result.json` from the
[installed Linux workflow](../runbooks/m3-persistent-workflow-preparation.md)
using its version 2 configuration and persistent browser worker. Supply
the digest recorded when preserving that file, the independently approved
runner, CLI and browser executable digests, the assigned project and template,
the machine ID from the create response and the planned package and version.
Use lowercase hex for digests and IDs. Keep this command and its inputs on
the private review host.

```sh
python3 -I -B -W error scripts/lab/m3_05_persistence_review.py \
  "$result_sha256" "$runner_sha256" "$vmctl_sha256" "$browser_executor_sha256" \
  "$project_id" "$template_id" "$machine_id" "$package" "$package_version" \
  < "$private_workflow_dir/result.json"
```

The [reviewer](../../scripts/lab/m3_05_persistence_review.py) accepts up to
1 MiB in the original runner format. It compares the install outcome,
lifecycle and command order, browser receipts and cleanup flags. Reconnect
must keep the same guest boot ID. Stop and start must advance the generation
by one and produce a different boot ID. All three observations must agree on
the installed package version, marker verification and file digest.

The runner records its comparisons. The reviewer cannot reconstruct the
guest reads, authenticate the deployment or independently hash the downloads
from this report. Keep the original artifacts for separate review. A pass
provides no snapshot, host cleanup or installed release credit. The
[offline tests](../../scripts/lab/test_m3_05_persistence_review.py) use
simulated commands and browser responses. Installed persistence remains open.

On 25 December, 46 local browser fixture, persistence review and workflow
tests passed. The live validator rejected boolean and floating-point
generations. The offline reviewer rejected a receipt with an extra failure
field in each of the initial, cold restart and deleted phases, even when
the test recomputed the report digest.
