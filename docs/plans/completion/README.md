# Shapebox completion plan

**27 December 2026 · Execution continues.** The installed disk test
passed [100 cycles and cleanup](../../reports/release-n-lw8-disk-2026-12-13.md#terminal-verification),
closing CKP-30 and CKP-31. The [other 20 installed roles](assignments.csv)
remain held. No release gate has closed. The next installation on lab02 cannot
proceed while [32 retained markers](../../reports/release-n-profile-sequence-2026-12-13.md#post-l08d-marker-check)
lack the original evidence needed for safe teardown. Preserve the archives
and keep lab01 off. The [four-owner inventory review](../../reports/joint-inventory-2026-12-16.md#four-owners-in-one-review)
passed three times in a disposable fixture. It grants no permission to
remove retained records. On 16 December [lab02 returned to its original off state](../../reports/desktop-rebuild-2026-12-16.md#lab-handback).
The CI guest remained running and the gate reopened. The separate [Paris installation](../../reports/r8-fresh-install-drill-2026-12-14.md)
confirmed the helper fix in #1069. Qualification failed at `ipv6-deny`.
The enrolled node was revoked and the R8 guests were removed.
A separate guest passed native AMD64 Compose. The rental and its
temporary SSH key were removed. A [second Paris installation](../../reports/r8-fresh-install-drill-2026-12-14-second.md)
on `ce6daa1ff` reproduced the failure. The completed measurement did
not verify denial. The node was revoked and the second rental and key
were removed. A [third Paris installation](../../reports/r8-fresh-install-drill-2026-12-14-third.md)
at `d59f16339` verified IPv6 denial but failed source disk verification.
Teardown and revocation passed. A separate [Android builder](../../reports/android-builder-2026-12-14.md)
verified both candidate disks for `5319f8aec`. The two guests, rented
server and temporary key were removed. A [fourth Paris rehearsal](../../reports/r8-fresh-install-drill-2026-12-14-fourth.md)
on `52ecfca9c` passed two smoke runs. The heartbeat expired before
workload registration. Teardown, revocation and server removal passed
after a helper shutdown error. [Pending renewal recovery](../../reports/heartbeat-spacing-2026-12-15.md#pending-renewal-at-the-control-plane)
passed in a local database fixture. The [15 December Paris installation](../../reports/r8-fresh-install-drill-2026-12-15.md)
ran a persistent machine through one qualification renewal. Only 2.596
seconds remained before expiry. Stop stayed pending after VMM exit.
That attempt did not verify deletion or reboot. The guest, server and key were removed.
The [next installation](../../reports/r8-fresh-install-drill-2026-12-15-second.md)
on `fd7cd103d` failed before VMM launch. Explicit stop and deletion
cleared the failed create. Teardown, revocation and removal of the
guest, server and key passed. Neither run verified a running stop.
A [third installation](../../reports/r8-fresh-install-drill-2026-12-15-third.md)
at `208a27134` stopped before enrollment during guest image preparation.
Three Ubuntu indexes returned 503 on follow-up checks. All three
matched the pinned contents on the workstation at 10:41 UTC. The guest,
server and temporary key were removed. Check [snapshot availability](../../runbooks/r8-fresh-install-drill.md#inputs-to-prepare-before-the-window)
before another rental.
The [fourth installation](../../reports/r8-fresh-install-drill-2026-12-15-fourth.md)
at `24b2f59b5` passed image preparation and enrollment. The observer
missed heartbeat sequence 4 before registration. The reviewer refused
the incomplete series. No workload started. Teardown, revocation and
guest, server and key removal passed.
A later preflight at `bd25d670c` verified the build, public sources
and all three snapshot indexes. A provider quota prevented allocation.
Independent inventory checks confirmed no server or temporary key
remained. This adds no installed evidence.
The [fifth installation](../../reports/r8-fresh-install-drill-2026-12-15-fifth.md)
at `c6b5bf1e0` captured the next heartbeat, 14.929 milliseconds over
the two-minute limit. Step 6 refused registration. Cleanup passed.
[Paired disk staging](../../reports/heartbeat-spacing-2026-12-15.md#offline-paired-disk-staging-on-15-december)
passed on isolated ARM64 XFS. The [sixth installation](../../reports/r8-fresh-install-drill-2026-12-15-sixth.md)
on `9545c0926` measured 73.203439 seconds between the first two heartbeats.
The workload renewed qualification, stopped and was deleted. Automatic
node recovery, teardown, reinstall and revocation passed. The guest,
server and key were removed. The separate [native AMD64 Compose check](../../reports/r8-fresh-install-drill-2026-12-15-sixth.md#native-compose-evidence) passed on the same source. The shared Linux window ended at 16:36 UTC
on 15 December. On 16 December [four Linux builds](../../reports/desktop-rebuild-2026-12-16.md)
passed verification at `099cfea86`. Both minimal and desktop disk pairs
matched across builds. Six desktop metadata files differed, so the full
comparison failed. By 09:54 UTC lab02 was off again. All 98 capacity
readings met the 100 GiB free and 30 GiB projected limits.
No installed role was released.

The [Amsterdam inventory attempt](../../reports/lw18-provider-check-2026-12-15.md#amsterdam-order-and-cleanup)
stopped when the provider rejected the second NVMe server for lack of
stock. The first server and both temporary SSH keys were removed.
Independent host qualification remains open.

The [15 December Android rebuild](../../reports/android-builder-2026-12-15.md)
verified both disks with the guest agent from `eb0a239a3`. Both filesystems
passed offline checks. The disposable guest, Paris server and temporary
SSH key were removed. A [separate Paris qualification preflight](../../reports/android-qualification-2026-12-15.md)
verified all six artifact hashes and stopped on staging time before
enrollment. The second server and key were also removed. Managed Android
has not booted in either drill. The [16 December guest build](execution.md#guest-build-comparison-on-16-december-2026)
changed the agent after [mount verification fixes](execution.md#mount-and-android-evidence-on-16-december-2026).
The earlier pair contains `3ef8ab89…`. The diagnostic build at `70acc5126`
produced `5214cae0…`. [Metadata replay](execution.md#release-and-qualification-checks-on-16-december-2026)
rejected pairing the old disk hashes with the agent from `7b0977342`.

The [16 December replacement attempt](../../reports/android-builder-2026-12-16.md)
matched all ten inputs and reproduced the initrd for `099cfea86`.
Two provider installation attempts on the same host failed before SSH.
After cleanup, a [different Paris builder](../../reports/android-builder-2026-12-16.md#replacement-disk-verification)
verified the replacement disk pair, the 14 transferred files and the
embedded B.1 agent. The temporary server and key were removed.

For M0-10, derive and verify the staged initrd from the selected release's
`guest-bootstrap`. During an authorized installation, [compare the qualifying
node's effective initrd](../../runbooks/android-qualification-review.md)
with that digest before registration. Keep the two disk generations separate.
[Readback of the retained 15 December image](../../reports/android-builder-2026-12-15.md#readback-against-the-updated-guest)
confirmed the old agent and rejected the current one. The [26 December Amsterdam drill](../../reports/android-qualification-2026-12-26.md)
matched the replacement initrd in a current Linux smoke receipt. The
node was revoked and cleanup passed. The [new disk build](../../reports/android-builder-2026-12-26.md#viewer-measurement-scope) passed offline readback. Its driver predates the per-swipe viewer measurements. All 100 installed Android cycles remain outstanding.

The [29 December installed pilot](../../reports/android-qualification-amd-2026-12-29.md#managed-pilot)
passed independent Linux smoke review and registered the isolated template.
Cold readiness stopped at storage. The driver deleted its one machine and
released its reservation. The [first isolated build](../../reports/android-first-boot-2026-12-30.md#observations)
reached ready. A [second build](../../reports/android-first-boot-2026-12-30.md#second-build-and-input-checks)
failed during readiness. A [fresh boot](../../reports/android-first-boot-2026-12-30.md#fresh-input-recheck)
reached ready but failed its text check. A
[31 December build](../../reports/android-builder-2026-12-31.md#isolated-input-result)
passed the isolated input checks, including both rotations and a stale
epoch refusal. No managed cycle completed. M6-01 and M0-10 remain open.

The [16 December release rehearsal](../../reports/offline-release-2e0940f22-2026-12-16.md)
matched two builds and both network inventories. The full inventory
had 117,053 bytes to spare. Native Linux verification of this candidate
remains outstanding.

## Local verification on 26 December

The [G0 and G4 review](../../reports/g0-g4-review-2026-12-26.md)
at `62fe6a5cc` recommends holding both gates. Of 17 tasks reviewed,
three retain bounded passes. The two gates have 43 actionable findings
among 117 assignments. The current register controls their disposition.

The [G1 through G3 review](../../reports/g1-g3-review-2026-12-26.md)
and [G5 through G7 review](../../reports/g5-g7-review-2026-12-26.md)
complete the source review of all 50 tasks and 702 finding assignments.
Seven tasks retain bounded passes. All eight gates remain open.

The [Android cycle review](../../reports/m0-10-checkpoint-identity-2026-12-14.md#left-swipe-and-interrupted-dwell-on-26-december)
now checks the tapped button during both left swipes and retains the
cycle number on an interrupted dwell. The [network witness reader](../../reports/s29-network-cycle-evidence-2026-12-14.md#witness-profile-on-26-december)
checks the configured exchange size and the time and ledger evidence.
The [two-host summary](../../reports/g0-decision-inputs-2026-12-16.md#selected-attempts-on-26-december)
distinguishes an earlier completed campaign from the latest attempt.
Installed runs and the four M0-12 decisions remain outstanding.

The [private upgrade and fork tests](execution.md#private-launch-and-fork-admission-on-27-december)
separate completion reports from receipt verification and HTTP admission
from booting a restored guest. Both installed checks remain open.

The [combined checks at `0e3667a78`](execution.md#combined-local-checks-on-26-december)
covered Android fork isolation and literal text submission, pending node
reports after a database outage and the operation IDs recorded for
checkpoint recovery. The installed Android run needs new durable APKs.
The browser test leaves delivery to a focused field open.

The [source loss and pointer tests](execution.md#source-loss-and-pointer-timing-on-26-december)
covered fresh restore admission after each terminal fault and a desktop
update that began before the pointer write. The fixtures supply neither
independent host evidence nor installed latency measurements.

## Local verification through 25 December

The [terminal reconnect test](../../reports/s18-early-reconnect-2026-12-14.md#uncertain-open-after-a-busy-reconnect-on-25-december)
recovered the same session after a busy reconnect and an uncertain open.
Hosted Linux checks covered [inventory review under DATA](../../design/teardown-inventory-issuer.md#comparison-at-the-apply-boundary)
and [upgrade file comparison](../../design/upgrade-report.md#file-review-of-a-completed-attempt).
Installed verification remains open.

The [two-installation fixture](execution.md#two-disclosures-under-one-data-lock-on-25-december)
checked both enrolled disclosures during one locked review. Independent
[Linux AMD64 builds](execution.md#independent-linux-amd64-payload-builds-on-25-december)
matched for the tested CI merge. Production signing and installed
verification remain open.

The [ordinary pre-apply fixture](execution.md#ordinary-pre-apply-observations-on-25-december)
required fresh replies under an existing exclusive DATA lock. It refused
administrator and custody changes during signing. Independent custody
for the retained lab installations is still missing.

The [hosted inventory and stop checks](execution.md#stop-retry-and-assignment-history-on-25-december)
covered changed installation records and retry after a lost commit
acknowledgement. The [archive and restore jobs](execution.md#native-archive-and-approval-reload-on-25-december)
checked a separate 18-file CI build and both customer approval restore
paths. The [integrated Linux run](execution.md#integrated-hosted-fixtures-on-25-december)
also exercised the customer preview operator under separate accounts.
The [native repeat build and issuer restart](execution.md#hosted-release-repeat-and-issuer-restart-on-25-december)
matched four CI outputs across two empty build caches and checked both
command generations after signing. Installed verification remains open.

Two [fresh issuer processes](execution.md#assignment-anchor-recovery-on-25-december)
reopened the same approved export using a separately pinned anchor.
S04 still needs independent provisioning and installed verification.

S08 Linux fixtures passed [candidate stop and restoration](https://github.com/Shapehost/shapebox/actions/runs/51826256147/job/160224424789)
on `9a5333ef7` and [unverified node startup receipts](https://github.com/Shapehost/shapebox/actions/runs/51826880914/job/160226434684)
on `c0495d331`. The [rollback failure writer](https://github.com/Shapehost/shapebox/actions/runs/51827455158/job/160228271277)
passed on `cfebc25eb`. The [Linux job on ac6898664](https://github.com/Shapehost/shapebox/actions/runs/51828567376/job/160231820388)
passed the expanded manager failure and retained receipt tests.
[Legacy source selection](execution.md#legacy-source-selection-on-25-december)
still needs independent release evidence. Linux CI passed the
[68 journal interruption cases](execution.md#journal-writer-process-death-on-25-december).
The [restored generation review](execution.md#restored-generation-review-on-25-december)
awaits hosted verification.

The [authenticated operator flow](execution.md#s08-authenticated-operator-integration-on-26-december)
passed five local PostgreSQL cases. The [independent observation channel](execution.md#s08-independent-observation-channel-on-26-december)
extended this to six with a mismatched registration. The restart
observations are still fixtures. The [Linux observation service](execution.md#s08-linux-restart-observation-service-on-26-december)
requires separate provisioning and an installed rehearsal. The
[readiness exchange](execution.md#s08-observer-readiness-on-26-december)
brought the local PostgreSQL flow to eight cases. The
[operator command](execution.md#s08-operator-command-on-26-december)
also completed both successful exchanges in separate processes.
[Login pairing](execution.md#s08-login-pairing-on-26-december) uses
one HTTPS handler throughout. The
[private observation stream](execution.md#s08-supervisor-connection-on-26-december)
also refused confirmation on disconnect after a rollback heartbeat.
The [compiled control plane](execution.md#s08-compiled-control-plane-on-26-december)
accepted a node heartbeat through mutual TLS in all three socket cases.
The [fleet startup change](execution.md#s08-fleet-startup-on-26-december)
moves delegated cgroup preparation under the host-wide identity lock.
The [installer handoff](execution.md#s08-stopped-fleet-handoff-on-26-december)
claims that lock during file replacement and restoration.
[Running holder checks](execution.md#s08-running-fleet-holder-on-26-december)
bind the lock to the source, candidate and restored helper processes.
The [installer](execution.md#s08-installer-supervisor-lifetime-on-26-december)
checks its launcher's lifetime through cleanup. A
[local rehearsal](execution.md#s08-supervisor-launcher-on-26-december)
exercises the compiled launcher without changing a service. The
[rollback observer](execution.md#s08-rollback-fleet-observation-on-26-december)
compares the restored helper with a live sample taken before shutdown.
The [installed preflight](execution.md#s08-supervisor-image-continuity-on-26-december)
also checks the launcher executable through cleanup.
[Upgrade dispatch](execution.md#s08-service-job-conflicts-on-26-december)
refuses to replace a conflicting systemd job. The
[helper admission checks](execution.md#s08-helper-admission-on-26-december)
keep the installer claim until the starting process has been identified.
The [Linux handoff](execution.md#systemd-job-verification-and-release-relocation-on-26-december)
passed the live systemd job check and forced contention. The
[stopped resource review](execution.md#s08-cgroup-identity-between-reviews-on-26-december)
now compares cgroup identities across separate checks of the same start.
Installed service exclusion and interruption evidence remain open.

The [integrated checks](execution.md#integrated-recovery-checks-on-24-december)
covered customer publication, active relay shutdown, snapshot recovery
and publication retention. Installed recovery and public preview traffic
remain open.

The [23 December checks](execution.md#local-verification-on-23-december-2026)
covered installation-specific review, idle deadlines and customer preview
startup. S08 still needs installed service ownership and recovery evidence.
The [independent client](../../design/independent-client-review.md#inventory-replay-and-sign-out-on-23-december-2026)
verified replay, pagination and sign-out on loopback. X13 still requires a
standalone installation, upgrade and recovery. The [preview checks](execution.md#customer-preview-integration-on-22-december-2026)
leave L17 public DNS, TLS and installed traffic unverified.

[Snapshot recovery](execution.md#snapshot-recovery-on-23-december-2026) now
shows why a cancellation may be waiting. [Nine publication handoffs](../../reports/s22-publication-slot-2026-12-14.md#release-replay-after-another-project-acquires-the-slot)
preserved the waiting project's reservation during release replay.
S22 still requires installed queue progress and interruption evidence.

## Coordination review on 17 December

At `8f536adac` all 50 [milestone IDs](milestones.csv) matched the tracker.
Seven tasks were marked done. No gate decision changed. Of 72
[assignments](assignments.csv), 42 were verified within their stated
scope, 28 held and two blocked. The installed disk campaign remains the
only completed installed role. Keep all 32 retained archives intact.

| Proposed severity | Open | Needs lab evidence | Exception proposed |
| --- | ---: | ---: | ---: |
| Blocker | 5 | 4 | 0 |
| High | 29 | 11 | 0 |
| Medium | 59 | 29 | 1 |
| Low | 28 | 6 | 0 |
| Total | 121 | 50 | 1 |

The [register](../../security/findings-register.md#summary) counts SEC-03
separately as an accepted beta risk for disk publications only. It remains
a blocker for wider release. The other nine blocker rows still require
action or installed evidence.

### Next assignments

1. **S04** must verify independently retained [issuer and custody evidence](../../design/teardown-freshness.md#signed-custody-checks-on-17-december-2026)
   and a separate two-admin review for each installation. Bind the plan to
   the exact signed export, installation and workspace history. Before apply,
   hold the original verified DATA lock while the control plane rechecks both
   administrators and confirms the history is unchanged. Unassigned history
   still blocks teardown. The [custodian retained the digest](../../design/teardown-freshness.md#custodian-digest-after-publisher-exit-on-17-december-2026)
   across publisher exit and issuer restarts. The fixture supervisor still
   supplied initial trust, enrollment and current scope. The [qualification restart](../../design/teardown-freshness.md#qualification-restart-on-17-december-2026)
   now runs under the [service account](../../design/teardown-freshness.md#service-account-restart-on-17-december-2026)
   with private state and a recorded grant. Replacing the reviewed identity
   file blocks reuse of the plan. A [fresh locked review](../../design/teardown-freshness.md#fresh-review-of-the-saved-identity-on-17-december-2026)
   covered the service-written file in a disposable installation.
   [Restarting both processes](../../design/teardown-freshness.md#joint-issuer-and-custodian-restart-on-17-december-2026)
   preserved the locked comparison while the supervisor held the signing
   key and selector digest. The [local journal check](../../design/teardown-freshness.md#rebuilding-local-history-on-17-december-2026)
   reconstructs the owner list under the original installation lock.
   [Cold successor recovery](../../design/teardown-freshness.md#cold-successor-custody-across-process-exit)
   survived a signer exit after commit. The publisher fixture checks
   [detached assignment history](../../design/teardown-freshness.md#detached-assignment-history-on-25-december)
   across witness signing. A [fresh witness process](../../design/teardown-freshness.md#witness-process-restart-on-25-december)
   answers issuer and publisher challenges across the export. A separate
   digest rejects a [restored witness directory](../../design/teardown-freshness.md#restoring-a-witness-directory-on-25-december)
   before signing. The [retained digests](../../design/teardown-freshness.md#retaining-witness-digests-after-writer-exit)
   survive writer exit. The witness [reserves each challenge](../../design/teardown-freshness.md#reserving-witness-challenges-across-restarts)
   before signing across both phases. The [private stream](../../design/teardown-freshness.md#private-assignment-witness-stream)
   separates the request from digest delivery. [Hosted checks](execution.md#assignment-custody-and-issuer-purposes-on-25-december)
   passed with [separate Linux accounts](../../design/teardown-freshness.md#separate-linux-witness-accounts).
   [Restarted issuers](../../design/teardown-freshness.md#ordinary-issuer-restart-for-both-purposes)
   rejected signatures for the opposite purpose in local PostgreSQL tests.
   Both SQL issuer fixtures use [private witness streams](../../design/teardown-freshness.md#private-streams-across-sql-issuer-restart).
   A [separate process](../../design/teardown-freshness.md#detached-witness-signing-across-sql-issuer-restart)
   now signs each challenge in the standalone restart tests. The
   [ordinary and mixed comparisons](../../design/teardown-freshness.md#detached-signing-for-ordinary-and-mixed-inventory-comparisons)
   use the same process boundary on Unix. The
   [paired comparisons](../../design/teardown-freshness.md#paired-comparison-witnesses-on-26-december)
   use separate enrollment witnesses for each plan read position and
   the service in both cold scenarios. Independent
   retention and direct review on an installed host remain open.
   The [session checks](execution.md#s04-approval-sessions-on-26-december)
   recheck both administrators in the disclosure transaction. The
   [HTTPS fixture](execution.md#s04-https-approvals-on-26-december)
   exercises both logins with test keys. The [operator command](../../operator/node-teardown-plan.md#submitting-one-inventory-approval)
   submits one detached approval. [Separate reconstruction](execution.md#s04-operator-submission-on-26-december)
   checked both histories. Installed custody remains open.
2. **S08** must establish exclusive service ownership and installed
   interruption and rollback evidence. The [forward observations](../../design/upgrade-interruption-review.md#forward-observations-on-17-december-2026)
   and [backup checks](../../design/upgrade-interruption-review.md#reading-backup-and-live-files-on-17-december-2026)
   used disposable fixtures. The [freezer controller](../../design/upgrade-interruption-review.md#forward-freezer-control-on-17-december-2026)
   used simulated files. The [stopped rollback comparison](../../design/upgrade-interruption-review.md#stopped-services-during-rollback-review-on-17-december-2026)
   used synthetic unit and cgroup observations. The [final comparison](../../design/upgrade-interruption-review.md#final-rollback-comparison-on-17-december-2026)
   also rejected late file and service changes. [Linux host checks](../../design/upgrade-interruption-review.md#linux-host-observations-on-17-december-2026)
   covered real system units, absent Shapebox cgroups and a separate
   refusal without systemd. Full generation measurement requires the
   running node after startup. The [candidate recovery tests](execution.md#candidate-generation-failure-on-25-december)
   leave the node stopped. The [signed history tests](execution.md#signed-rollback-history-on-25-december)
   check continuity after a simulated restart. The [inventory proposal](execution.md#rollback-inventory-proposal-on-25-december)
   passed a [signing review](execution.md#rollback-inventory-witness-on-25-december)
   with fixture keys. The [receipt writer](execution.md#rollback-evidence-capture-on-25-december)
   compares the original observations with a separate retained record.
   A [second observer](execution.md#separate-restart-observation-on-25-december)
   reads the journal and samples the live services independently.
   [Observation storage](execution.md#rollback-observation-storage-on-25-december)
   preserved the exact fixture record across writer exit.
   [Conditional promotion](execution.md#conditional-rollback-promotion-on-25-december)
   and [archive reopen](execution.md#signed-inventory-archive-on-25-december)
   passed in disposable storage. The [reopened witness](execution.md#reopened-inventory-challenges-on-25-december)
   requires an independently retained current digest. The [first report
   review](execution.md#stored-issuer-review-on-25-december) holds the
   digest lock across both witnesses. [Terminal retirement](execution.md#terminal-retirement-after-rollback-on-25-december)
   replays the prior rollback and the later completion. [Lost reply
   recovery](execution.md#rollback-promotion-recovery-on-25-december)
   needs independent confirmation of the current digest. The
   [operator exchange](execution.md#s08-operator-exchange-26-december)
   and [control-plane review](execution.md#s08-independent-control-plane-review-26-december)
   passed separate fixture checks. The [modern rollback proposal](execution.md#s08-modern-rollback-proposals-26-december)
   requires both retained observations. The [operator connections](execution.md#s08-operator-connections-on-26-december)
   passed loopback checks with independent digest storage. The
   [compiled operator](execution.md#s08-operator-witness-readback-on-26-december)
   confirmed a restored heartbeat against a disposable control plane.
   [Custody timing](execution.md#s08-custody-listener-timing-on-26-december)
   and [candidate recovery](execution.md#s08-resource-continuity-during-candidate-recovery-on-26-december)
   cover separate failure paths. Installed custody, exclusive service
   control and candidate-specific failure proof remain open.
   Verify source node restart and an independent heartbeat on an installed
   host before claiming successful rollback.
3. **M0-10** needs an independent managed run with fresh qualification,
   registration and the reviewed probe APK. Verify two cycles before the
   100-cycle campaign. The [composition review](../../reports/android-qualification-2026-12-26.md#composition-review-for-the-next-two-cycles)
   reproduced the historical agents and found changed binaries in the
   current source. The [Linux build rehearsal](execution.md#linux-release-rehearsal-on-26-december)
   [passed on a hosted runner](../../reports/android-qualification-2026-12-26.md#linux-release-and-plan-replay).
   The [guest export](../../reports/android-qualification-2026-12-26.md#linux-guest-export-and-restore-readback)
   verified the agent and bootstrap. The [26 December builder](../../reports/android-builder-2026-12-26.md)
   retained both candidate disks and six staged files after independent
   readback. Keep the driver paired with the matching control plane.
   The Amsterdam receipt cannot be reused. A later matched build is
   needed for per-swipe graphics measurements.

The release owner still needs to establish offline signing custody and
independent verification. The [G0 decisions](../../reports/g0-decision-inputs-2026-12-16.md)
need installed measurements before approval. The existing two-host time
limit cannot supply the uninterrupted 72-hour soak required for OPS-01.

## Capability status

[Local verification on 16 December](execution.md#local-verification-on-16-december)
covers guarded membership changes, retained audit review, Android upload
recovery and the ordinary teardown planner. Later checks covered a
[second audit cutoff](execution.md#audit-retention-rehearsal-on-16-december-2026),
[stop requests](execution.md#stop-and-deletion-evidence-on-16-december-2026)
and [release extraction and cached restores](execution.md#local-release-and-restore-evidence-on-16-december-2026).
The [16 December release and qualification checks](execution.md#release-and-qualification-checks-on-16-december-2026)
verified the diagnostic archive, rejected a stale Android disk pairing
and tested signing key mismatches. The [integrated restore tests](execution.md#integrated-restore-checks-on-16-december-2026)
covered interrupted reads in both manifest formats. The [Android cleanup
review](execution.md#mount-observations-and-android-cleanup-on-16-december-2026)
records the limits of the simulated runs.
The [scheduled recovery rehearsal](../../reports/scheduled-fenced-2026-12-16.md)
verified nine local TLS startups after source database removal.
A [later run](../../reports/scheduled-fenced-2026-12-16.md#replacement-enrollment-after-recovery)
verified replacement enrollment and authenticated heartbeats.
The [Android input check](execution.md#upgrade-recovery-and-android-inputs-on-16-december)
matched ten hashes. The [replacement qualification package](../../reports/android-builder-2026-12-16.md#offline-qualification-package)
passed offline review. The
[stream checks](execution.md#scheduled-restore-and-transfer-checks-on-16-december)
covered file retries and shared login budgets. Installed acceptance
remains open.
The [recovery worksheet](recovery-objectives.md) separates five
local restore measurements from the outstanding scheduled backup,
retention and recovery decisions. The shared lab remains off
limits pending a new window. The 32 archive markers are still protected.

The [native ARM64 browser run](../../reports/s10-compose-arm64-2026-12-15.md)
at `9ef971478` passed setup, session invalidation, certificate renewal
and restart persistence. The development stack had no node or guest.

The [15 December acceptance table](execution.md#local-acceptance-checks-on-15-december)
links follow-up tests to their remaining requirements. In the
[milestone ledger](milestones.csv), the candidate column identifies
the original evidence. Later checks carry their own revisions in the
last column. No single installed build has passed this combined scope.

| Area | Verified scope | Outstanding acceptance |
| --- | --- | --- |
| Installation | [AMD64 Compose](../../reports/s10-amd64-compose-2026-12-14.md) and [ARM64 Compose](../../reports/s10-browser-compose-2026-12-14.md) passed browser setup, dashboard-only renewal, recreation and session persistence. [Both disk pairs](../../reports/desktop-rebuild-2026-12-16.md) reproduced byte for byte for `099cfea86`. Six desktop metadata files differed. | Verify the selected release and both templates together in an installed workflow. Check interrupted shutdown recovery. |
| Sign-in and previews | [Local sign-in and mobile recovery](../../reports/s39-dashboard-suite-2026-12-14.md) passed with synthetic accounts. [OIDC process restart](../../reports/oidc-process-restart-2026-12-15.md) passed with a test provider. [Local preview TLS](../../reports/s21-preview-root-rotation-2026-12-14.md) covered overlapping roots. The [customer command rehearsal](../../design/customer-preview-domains.md#command-rehearsal-on-22-december-2026) verified route isolation and shutdown on loopback. | Each deployment chooses its own login, dashboard and preview settings. Public previews need a separate browser site and trusted TLS. Provider MFA is unverified. |
| Machine lifecycle | [Installed create, renewal, stop, deletion and reboot](../../reports/r8-fresh-install-drill-2026-12-15-sixth.md) passed for one Linux guest. [Competing placement retries](../../reports/placement-2026-12-16.md) preserved one admission in disposable PostgreSQL. [CLI watch survived a control-plane restart](../../reports/s42-machine-replay-2026-12-14.md#local-control-plane-restart-and-cli-precision) with a synthetic operation. [Reboot checks](../../reports/reboot-readiness-2026-12-13.md) include cross-boot restart refusal. | [Installed launch cancellation and serial evidence](../../reports/m2-lifecycle-review-2026-12-14.md), physical cleanup and a qualified second host. |
| Desktop, terminal and files | [Desktop retry timing](../../reports/s20-desktop-busy-2026-12-14.md), [browser lifecycle](../../reports/s20-browser-lifecycle-2026-12-14.md), [PR 1188 packages](../../reports/memory-probe-parity-2026-12-16.md#pr-1188-package-replay) and [Linux file transfers](../../design/scoped-file-access.md#local-recheck-on-14-december-2026) passed in fixtures. | Installed real-guest workflows, active revocation and cleanup. Delegated file access stays disabled. |
| Snapshots and recovery | [Firecracker snapshot interruption and resume](../../reports/firecracker-cut-2026-12-14.md) passed on lab02. [Local restore of 340,609 rows](../../reports/s32-sealed-history-2026-12-14.md), [schema 102 rehearsal](execution.md#source-collection-and-placement) and [schema 103 local checks](execution.md#publication-credential-reports), [three pinned recovery drills](../../reports/s32-pinned-recovery-2026-12-15.md) and [snapshot replay checks](execution.md#independent-recovery-checks) passed. | Grant expiry, installed abort recovery, independent storage, source fencing, approved recovery targets and installed recovery. Remote suspend stays off until key management is ready. [Encrypt real guest memory before any upload](execution.md#remote-suspend-decision). |
| Upgrade and release | [Schema 99 and 100 rehearsals](../../reports/upgrade-storage-2026-12-13.md) and [issuer retry tests](../../design/upgrade-issuer-storage.md) used disposable databases. | Independent current head, retained proofs, custody and human review. Live issuance and apply stay disabled. |
| Monitoring and capacity | [Prometheus and Grafana](execution.md#administrator-sessions-lifecycle-reads-and-alerts) used synthetic series. [Per-tenant coverage](execution.md#sample-coverage-and-session-retries) checks shared steady time. | Owner receipt, capacity limits, representative measurements and uninterrupted 72-hour soak. |

The owner [limited beta snapshot capture](../../design/snapshot-portability.md#capture-and-restore-boundaries)
to both disks together on the source host after a clean stop. Live capture,
running memory and application-consistency guarantees are excluded.
The [offline XFS check](../../reports/release-n-lw8-disk-2026-12-13.md#offline-xfs-clone-proof)
and [dedicated browser rehearsal](../../reports/s20-browser-lifecycle-2026-12-14.md#dedicated-browser-rehearsal)
used disposable local VMs. Both were removed. The [broker crash](../../reports/m3-terminal-desktop-review-2026-12-14.md#pending-write-and-broker-exit)
overlapped a pending write. Installed browser and terminal drills remain open.

The [offline build comparison](../../reports/offline-runtime-rehearsal-2026-12-14.md)
matched seven Linux AMD64 programs and all 8,232 network inventory entries
across two builders on one computer. The [recovery evaluator](../../runbooks/control-plane-dr-drill.md#measurements-this-produces)
now requires a complete scheduled backup stage sequence before judging
recovery objectives. Neither check establishes installed readiness.

The [beta policy](execution.md#beta-policy-and-lab-evidence) covers the latest
beta only. Operators receive 30 days’ notice of planned Linux or Firecracker
support withdrawals and immediate notice of urgent security changes.
Each deployment controls its own external key manager, separate
from storage. No beta release or Linux pair is qualified yet.

The [public PR build rehearsal](../../reports/public-build-2026-12-14.md)
at `6b365654c` reproduced the signed archive and matched public sources.
Both network inventories passed offline. That full inventory had
558 bytes left. A [later full export](../../reports/network-manifest-5319f8aec-2026-12-14.md#inventory-comparison)
at `5319f8aec` retained all 8,168 entries using Base64 with 161,747
bytes to spare. The [15 December comparison](../../reports/network-manifest-d80d31278-2026-12-15.md)
on `d80d31278` kept all 8,322 files with 146,837 bytes remaining. Both
inventories rejected a modified file. At `31dcfb7b2` the [full G2 export](../../reports/network-manifest-g2-2026-12-15.md)
kept 8,401 files with 138,856 bytes remaining. The [Paris candidate](../../reports/network-manifest-fd7cd103d-2026-12-15.md) retained 8,424 files with 136,610 bytes remaining. The [two-build check](execution.md#release-and-integration-evidence-on-15-december)
also passed at `85a22a873`. Recheck the selected build before delivery. The [earlier lab build](../../reports/format4-rebuild-2026-12-14.md#absolute-sysusers-path-build)
at `1072f7adf` remains separate. Both used disposable keys and neither
was installed. Distribution remains on hold. The [execution log](execution.md#batch-four) separates
the earlier 20-cycle failure, subsequent recovery and independent rerun.
Check the [capacity review](../../reports/release-n-capacity-2026-12-13.md)
and [profile sequence](../../reports/release-n-profile-sequence-2026-12-13.md)
before scheduling another host action.

The [merged build rehearsal](../../reports/merged-build-2026-12-14.md)
at `5319f8aec` reproduced both builds and initially matched five public files.
The [later comparison](../../reports/merged-build-2026-12-14.md#public-browser-version-comparison)
matched ten public files and checked four browser dependency versions.
Emulated Linux extraction passed only on retry after a runtime error.
A [native Linux AMD64 CI run](https://github.com/Shapehost/shapebox/actions/runs/49324264510/job/151775668510)
at `e519c19d7` verified and extracted a separate format-4 build with a disposable
key. It compared the extracted CLI, LICENSE and NOTICE and refused extraction
with the wrong version. The archive SHA-256 was
`ff41042d102187e884b1c8aeba6cc7de898863809435422a53d1e6700524c402`.
The [native Linux AMD64 replay](../../reports/merged-build-2026-12-14.md#native-linux-amd64-validation)
of the retained `5319f8aec` archive matched all 17 files, both receipts
and the normalized tree digest. Installed qualification remains open.

The [teardown and upgrade rehearsals](execution.md#authority-and-restore-checks-on-14-december)
covered mutual TLS on loopback and signed histories across fenced database
restores. S04 and S08 still require independent authority and installed proof.

## What completion means

The target is every required criterion in the [implementation tracker](../../implementation-tracker.md), with all eight milestone gates reviewed in order. Track public production readiness separately. An accepted beta exception stays visible and must be reassessed for wider release. No percentage based on code volume, merged changes or closed findings can substitute for a gate.

An application built on Shapebox has a separate acceptance process. The [server integration proposal](integrations.md) covers reusable interfaces for independent consumers. Keep the standalone installation fully usable with these interfaces disabled. Record consumer compatibility by version, deployment profile and tested capability. A passing consumer test cannot close a milestone on its own.

The planning baseline is local commit `b2451d8c31d976fb1fc10512e52e651671520a81` on `codex/lab-qualification-1213`, seven commits beyond the locally recorded main revision `eb20ab604`. The branch was unpublished at handoff. The [R8 snapshot retest](../../reports/r8-fresh-install-drill-2026-12-13.md#snapshot-retest) used `6205d6492`. The later [installed disk campaign](../../reports/release-n-lw8-disk-2026-12-13.md#inputs) used `185d6fd5f`. The coordinator refreshed main at execution start.

| Measure | Current state | Completion test |
|---|---|---|
| Required tasks | 50 total, 7 done, 41 in progress, 2 TODO | Require reviewed evidence for every criterion. [M1-01](../../reports/m1-component-review-2026-12-14.md), [M1-02](../../reports/m1-identity-2026-12-16.md), [M1-03](../../reports/m1-packaging-2026-12-16.md) and [M4-05](../../reports/s22-snapshot-browser-2026-12-14.md#source-disk-size-and-retention) join the bounded M0-03, M0-06 and M5-04 results. [M4-02](../../reports/m4-recovery-2026-12-16.md) advanced from TODO to IN_PROGRESS. Second-host restore and guest boot remain open. |
| Milestone gates | 0 of 8 formally closed | Named review, precise candidate, evidence, residual risks and decision for each gate |
| Findings requiring action | 120 open, 50 needing lab proof, 1 proposed exception | Every row has an explicit supported disposition. No confirmed blocker remains unresolved. |
| Other findings | 476 fixed and 55 accepted risks | Verify affected fixes and confirm that each exception still applies to the target release. |
| December findings | INS-46, LNX-24 and LNX-25 open, SNP-59 and SNP-60 need lab proof | Verify creation, stop, teardown and reinstall, queue recovery and restore admission on the installed candidate |

The [G0 review](../../reports/g0-gap-review-2026-12-14.md) maps all twelve
M0 tasks to their evidence and outstanding decisions. It recommends
holding the gate. The [Paris pair](../../reports/lw18-paris-inventory-2026-12-16.md)
supplied the initial physical inventory. The [M0-12 decision inputs](../../reports/g0-decision-inputs-2026-12-16.md)
separate Linux, Android, storage and checkpoint recommendations and
apply the 24-hour limit including cleanup. Installed measurements, pool
admission and all four human decisions remain pending.

## Dispatch package

| File | How the coordinator uses it |
|---|---|
| [Assignment queue](assignments.csv) | 43 source and preparation roles, 21 installed evidence roles, 8 gate reviewers. Filter on prerequisites and available resources. Populate assignee, scope, base and result only after authorization. |
| [Integration queue](integrations.csv) | 13 proposed roles for optional integrations. Use their [briefs](integrations.md) and the original handoff. Keep these separate from formal milestone counts. |
| [Delegation briefs](delegation.md) | Copy the common handoff plus the card matching the assignment ID. Each card defines scope, expected work and observable results. |
| [Milestone ledger](milestones.csv) | One row per required task with the baseline tracker state, original acceptance text, primary owner, collaborators, lab routes and gate reviewer. |
| [Findings ledger](findings.csv) | 697 original IDs and five added during execution with severity and status, primary owner, lab routes and review lead. Register anchors resolve relative to this directory. Use the register for current status. The ledger preserves baseline status and links subsequent evidence. |

The [ledger check](../../../internal/docscheck/completion_test.go) checks assignment references and register coverage. A verified assignment covers only the work in its result column. The [findings register](../../security/findings-register.md), tracker and [owner decisions](../../decisions-brief.md) remain authoritative. A mapped ID is a responsibility to investigate and verify. It does not declare the original diagnosis current. Preserve historic evidence, link superseding results and do not silently change the denominator.

## Initial dispatch sequence

The coordinator recorded the [initial reconciliation](execution.md#batch-one). Before a new batch, check the candidate revision, concurrent work and changes to the register. Preserve unrelated local files.

This session has **four concurrent slots**. The coordinator occupies one, leaving three subagents at a time. The 72 standalone roles and 13 proposed integration roles run in successive waves. Independent reviewers take over available slots as writers finish.

The table below is the standalone sequence. For a joint integration effort, keep S01 first, start [X01](integrations.md#x01) in the second slot and give the third slot to the consumer contract owner. Bring S02, S11 and S03 into the next available slots. Use the standalone sequence when integration work is out of scope.

| Initial slot | First assignment | Next handoff | Reason to prioritize |
|---|---|---|---|
| 1 | [S01 deleted snapshot evidence](delegation.md#s01) | S04 drain and attribution | Removes the concrete blocker to safe teardown after real snapshot use |
| 2 | [S02 current release builder](delegation.md#s02) | S05 installer, then S09 provenance | Enables repeatable lab qualification without relying on legacy tooling |
| 3 | [S03 upgrade authority](delegation.md#s03) | S07 compatibility or S39 infrastructure while S08 waits | Establishes the missing upgrade contract and gets host requirements to the owner early |

Refill a slot as soon as it frees up. Pick the earliest eligible row by candidate order, skipping blocked or conflicting paths. Raise S41 and S43 immediately if decisions are delaying other work. If the deployment later allows more concurrent agents, start independent S06, S07, S11, S13, S15, S16, S23, S25, S30, S32, S33, S34, S36, S37, S38, S39 and S41 as capacity permits. Count available memory, disk, database and CI capacity before expanding. A review or investigation can fill a free slot while a heavy suite runs.

### Coordination rules

- Give each writer an explicit file list. Two agents may share a package only with non-overlapping edits and agreed interfaces. S04 and S08 serialize service installation edits. S13, S25, S26 and S28 coordinate runtime state changes. S14, S22, S24 and S36 share schema review. S20 and S42 divide UI fixtures and product code.
- The coordinator allocates migration numbers, generated outputs and shared CLI entrypoints. Only the coordinator writes final tracker and register changes. An implementation agent proposes the exact update and supporting evidence.
- In a shared checkout, review one change at a time and stage only the intended paths. Use prepared isolated checkouts for separate PRs when authorized. Never replace another agent's uncommitted changes.
- Add a fresh reviewer for each material change, especially ownership, recovery, storage, permissions, upgrade and migrations. An implementation author cannot approve their own result. Assign a new review instance even if the same expertise is needed again.
- Give one operator exclusive control of a mutable lab target. Other agents may analyze sanitized evidence, review changes or prepare fixtures. Keep unrelated CI workloads and VMs outside the allocation.
- Mark a row planned, held, assigned, in review, verified or blocked. A blocked item needs the observed reason, owner, next admissible action and evidence needed to resume. Never turn a blocked row into a pass.

## Execution phases

| Phase | Work that can overlap | Evidence required to advance |
|---|---|---|
| 0 · Reconcile | Candidate review, evidence inventory, owner and capacity requests | Baseline, ownership and discrepancy list agreed. Confirm actual availability before booking hardware. |
| 1 · Remove source blockers | S01–S10, S39, S41 and readiness design for the other teams | Current verified release path, typed teardown evidence design, upgrade boundaries, recovery and rollback matrix, host admission sheet |
| 2 · Build and test | S11–S38, S40, S42 and S43 as dependencies clear | Small reviewed changes, failure tests, complete migration checks, scoped acceptance fixtures and resource estimates |
| 3 · Freeze a candidate | Coordinator reviews integrated changes and affected contracts. Independent teams prepare reports and fixtures. | One immutable release, verified artifacts and image pins, reviewed plan, authorized target, explicit success and stop conditions for the next window |
| 4 · Qualify | Run the approved sequence below. Work on unrelated fixes can continue on a different revision. | Each run has a signed-off scope, exact build identity, failed attempts, redacted results and cleanup. Rerun affected evidence after candidate changes. |
| 5 · Decide | G0–G7 can draft gap reviews concurrently. Formal sign-off follows the dependency order. | Individual gate recommendations, human security decision, current risk ledger, recovery objectives and measured capacity |
| 6 · Wider release | S43 tracks conditions outside capped beta. | Separate release decision for each target audience. Public deployment requires its own authorization. |

### December findings

- **[LNX-25](../../security/findings-register.md#lnx-25)** remains open. [Paris step 6](../../reports/r8-fresh-install-drill-2026-12-15-second.md#step-6-failed-during-creation) failed during artifact preparation. The [sixth run](../../reports/r8-fresh-install-drill-2026-12-15-sixth.md) launched successfully. Verify bounded cancellation and account for resources after a canceled create.
- **[LNX-24](../../security/findings-register.md#lnx-24)** remains open. [Paris step 7](../../reports/r8-fresh-install-drill-2026-12-15.md#step-7-failed-during-stop) lost the stop terminal after VMM exit. The [sixth run](../../reports/r8-fresh-install-drill-2026-12-15-sixth.md) verified ordinary stop and deletion. Recovery from interrupted verification remains open.

- **[INS-46](../../security/findings-register.md#ins-46)** remains open. The [December refusal](../../reports/r8-fresh-install-drill-2026-12-13.md#final-cleanup-and-open-finding) led to a [mixed teardown fixture](execution.md#mixed-teardown) and [ownership checks](execution.md#teardown-scope). L14 still needs an authenticated inventory, plan, check, apply, receipt verification and reinstall with all history retained.
- **[SNP-59](../../security/findings-register.md#snp-59) and [SNP-60](../../security/findings-register.md#snp-60)** need installed evidence. The [queue and restore tests](execution.md#snapshots) cover independent progress and a missing immutable initramfs. L02 and L09 must verify the relevant installed paths. The original 47 repeated calls remain unexplained.

### Proposed blocker routing

Of the 171 actionable findings, 9 have proposed blocker severity, 40 high, 89 medium and 33 low. The original 11 proposed blockers include SEC-03 under a beta exception and REL-01 marked fixed. Revalidate both at release review. Prioritize actual unresolved risk, using the full register descriptions.

| Proposed blockers still requiring action | Primary work | Proof or decision |
|---|---|---|
| SEC-01 | S41 and G7 | Named human threat-model review and decision. The owner previously selected self-review. Record that limitation. |
| SEC-02, SEC-25 | S15 and L06 | Real guest network boundaries and measured limits |
| REL-02 | S09 | On 15 December the owner confirmed that the offline Ed25519 signing key and sealed backup are not set up. Keep release signing blocked until custody and independent verification are documented. Disposable signing proves the tooling only. |
| INS-01 | S03 and S08 | Installed interruption, rollback and compatible upgrade evidence |
| BRW-16 | S20, S11 and L03 | Installed project isolation and active revocation |
| OPS-01, OPS-02 | S35, S34, L07, L11 and L18 | Representative measurements and a complete 72-hour soak |
| OPS-19 | S32 and L12 | Restore into a separate installation with artifacts and keys and demonstrate a working guest |

## Lab sequence and external dependencies

Use the [window plan](../../lab-evidence-plan.md), [current hardware assessment](../../reports/lab-feasibility-2026-12-13.md) and each card's runbook. The older plan predates the December M5 completion and several owner decisions. Carry those decisions forward. Verify any still-required cleanup receipts before reuse. Do not replay old commands or stale release pins.

The [format 4 compatibility review](../../reports/format4-lab-payloads-2026-12-15.md)
found eleven of fifteen pinned shell files still address the previous
installation layout. Hold these files for format 4. The [four comparison pins](../../runbooks/lw-format4-observer-pins.md)
cover offline review only. The original scripts remain frozen. No
replacement has been authorized for dispatch.

**Group A dependencies.** The empty-host L08D run and cleanup finished. Preserve its evidence. After the L01 teardown hold is resolved, recheck the LW1 build and all host prerequisites. The dependency order is L01 → L02 → L03 → L04 → L05 → L06 → L07 → L08N → L09 → L10 → L11 → L12 → L13 → L14. L08N needs a separate reviewed empty-host slot after L07 and S29. The launcher cannot share installation A. Preserve the independent witness, separate diagnostic and campaign identities, and fresh capacity checks. Schedule L01H after L01 in isolation and requalify any changed installation. L14 ends the installation. Preserve the existing LW4 exclusions. Split work across windows only at runbook-supported safe boundaries with an inventory and restart check.

**Independent groups.** L15 needs capacity for managed Android. L16 remains held under the owner's keep-off instruction for lab01. For L17 the owner selected a separate customer test domain. Keep the existing product UI. The [command rehearsal](../../design/customer-preview-domains.md#command-rehearsal-on-22-december-2026) used a local operator fixture. [Chromium exercised the customer form on loopback](../../design/customer-preview-domains.md#chromium-form-submission-on-17-december-2026). The public gateway and exposure window still need approval. Live assignment and approval services, DNS, TLS and public browser evidence remain open. L18 and L18R require two independent hosts. These groups can overlap group A only on independent resources. Reusing the same host, witness, database, network or storage requires a fresh conflict check. Move hardware and DNS requests ahead of code completion so their lead times overlap.

| Input for installed qualification | Impact and proposed handling |
|---|---|
| New Linux windows and equipment | The dual-boot parent is shared. Confirm power, time, resource reserve, current jobs and target ownership. Preserve unrelated VMs. The previous window does not carry over. |
| Sustained test slots | [Lab02 cannot yield an automatic soak allocation](../../reports/release-n-capacity-2026-12-13.md#soak-allocation-preflight-on-14-december) with the current ladder and reserve. Earlier estimates allow 1–2 days per cycle run and about 3.5 days for smoke, review, 72 hours of uninterrupted load and reporting. Reserve cleanup time separately. Never splice shorter tests into a full soak. |
| Android capacity | [All ten inputs matched offline](../../reports/m6-android-plan-2026-12-14.md#recovered-inputs-for-5319f8aec) for `5319f8aec`. The [15 December pair](../../reports/android-builder-2026-12-15.md) passed build and readback for `eb0a239a3`. The [replacement pair](../../reports/android-builder-2026-12-16.md#replacement-disk-verification) passed build and readback for `099cfea86`. The [Amsterdam receipt](../../reports/android-qualification-2026-12-26.md) matched the effective initrd for that installation. The [26 December replacement](../../reports/android-builder-2026-12-26.md) passed independent offline readback for `24de56d5d`. The [29 December pilot](../../reports/android-qualification-amd-2026-12-29.md#managed-pilot) registered that installation’s template and timed out during cold readiness. It completed zero managed cycles. A replacement needs its own registration and both managed runs. Current contract minimum is 6 vCPU, 20.5 GiB available memory and 196.375 GiB free disk. Recalculate before allocation. The assessed lab cannot meet it. Sparse disks do not provide physical headroom. |
| Second compute host | Limit the [two-host window](../../runbooks/lw18-two-host-lab.md#0-human-gates) to 24 hours including cleanup. Confirm independent physical hosts, CPU compatibility, storage headroom, fencing and host identity. A sibling VM can test coordination only. |
| Storage, witness and recovery | Prepare the agreed MinIO environment, a distinct recovery target, independent witness, disposable test credentials and wrapped off-host custody. Keep production credentials outside agent briefs. |
| Identity and preview | Keep local sign-in available. Verify MFA after provider selection. Check [the preview base](../../runbooks/preview-domain.md), certificate and public suffix plan separately for each deployment. No external exposure during preparation. |
| Release and governance | Confirm measured D-06 objectives, enforcement of [audit retention](../../design/audit-log.md#44-personal-data-and-gdpr-style-deletion), and human security review. The [26 December G1 check](../../ci.md#enforcement-through-pr-1292) covered both protected branches and main merges through #1292. The [G2 source review](../../reports/g2-integration-delta-2026-12-15.md#review-selection-at-the-qualification-change) maps 39 mandatory and 90 sampled fixes. [Seven reports](../../reports/g2-integration-delta-2026-12-15.md#dispositions-at-the-same-revision) cover the 225 non-fixed entries at `d11f934e6`. The [LNX-24 review](../../reports/g2-lnx24-2026-12-15.md) covers the additional open entry at `07de4a3a5`. The [LNX-25 review](../../reports/g2-lnx25-2026-12-15.md) brought the historical total to 227 non-fixed entries. The [27 December G2 comparison](human-review.md#g2-selection-on-27-december) identifies 226 dispositions and a change to the A3 sample. Complete the [G2 review record](../../ci.md#integration-review-still-open) for GOV-01. Track egress and encryption requirements before wider release. |

**Time planning.** Use actual throughput after the first two review batches for forecasts. Re-estimate when candidate or hardware changes. Do not set a completion date until an independent host, Android capacity and uninterrupted testing windows are available. Use the runbook durations as preliminary estimates.

## Verification and closeout

1. **Per change** — record exact revision, changed files, failing case before the change, focused tests and regression results, expected refusals, skipped cases and residual limits. Check gofmt, both Go vet configurations, relevant race and integration tests and applicable Node or Python tests. Run host-runtime source and path guards on their prescribed Linux environment.
2. **Integrated candidate** — use a clean tracked export, current migration paths and the repository CI matrix. Check documentation links, citations and register counts. Require named tests to have run. Compare independently built release artifacts and validate signatures, notices, SBOMs and guest pins. Document any difference in tested and shipped bytes.
3. **Per lab run** — capture environment fingerprint, time bounds, workload, observed assertions, failures, metrics, identity checks and before/after inventories. Stop on lost ownership, unsafe resource pressure, unexplained data loss, conflicting workloads or insufficient cleanup time. Preserve evidence and report partial results separately. Never publish keys, tickets, private host details or raw session logs.
4. **Per gate** — review the [milestone sign-off template](../../implementation-tracker.md#milestone-sign-off-template) against linked evidence. M0 → M1 → M2 → M3 → M4 → M5 → M6 → M7. Group outcomes as risk qualification, useful Linux MVP, internal alpha and multi-tenant beta. The formal sequence does not prevent preparation in later areas.
5. **Status report** — report reviewed tasks out of 50, passed gates out of eight, unresolved findings by severity, installed windows passed or blocked, active risks, next three assignments and exact owner inputs needed. Keep the original three bounded completions distinct from any expanded claims.

### Evidence that should be reused

- [Fresh install, reboot, revocation, snapshot retest and cleanup](../../reports/r8-fresh-install-drill-2026-12-13.md)
- [Local control-plane recovery and CA rotation](../../reports/current-dr-2026-12-13.md)
- [Chromium fixtures](../../reports/current-browser-2026-12-13.md) and [ARM64 Compose](../../reports/current-compose-2026-12-13.md)
- [M3 offline readback](../../runbooks/m3-05-offline-snapshot-readback.md) and [M5 completed same-boot track](../../decisions-brief.md#m5-track-status-refreshed-6-dec)

Reuse only the demonstrated scope. The local tests do not establish production trust, device capacity, installed off-host recovery or independent failure-domain behavior.
