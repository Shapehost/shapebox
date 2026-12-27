# Completion work, 13 December 2026

**The 16 December [Linux window](../../reports/desktop-rebuild-2026-12-16.md) ended after image builds and cleanup.** See [local verification](#local-verification-on-16-december) for subsequent checks. See [batch four](#batch-four) for the latest results and [next dispatch](#next-dispatch) for open work. The [tracker](../../implementation-tracker.md) records 7 completed tasks including [M1-02](../../reports/m1-identity-2026-12-16.md) and [M1-03](../../reports/m1-packaging-2026-12-16.md), 41 tasks in progress and 2 TODO. No milestone gate has closed. L08D passed. All eight gate decisions and the other 20 installed assignments remain held. Image builds ran on lab02. The [Paris installation](../../reports/r8-fresh-install-drill-2026-12-14.md) used a separate rental. Distribution remains on hold.

## Batch one

The coordinator refreshed main at `eb20ab604` and preserved all seven local commits through `b2451d8c31d976fb1fc10512e52e651671520a81`. At the start of batch one the R8 snapshot retest used `6205d6492`. The source and release checks below end at `16e27fcdb98af244528b28dab72651a47505bd76`. The tracker and register changes at the end of batch one were documentation only.

- At the end of batch one the [source queue](assignments.csv) recorded 11 verified first deliverables and two blocked assignments. Each result names the scope that was checked. Larger cards still need their remaining work. The [integration queue](integrations.csv) records the first design and compatibility tests separately.
- The [register](../../security/findings-register.md) now holds 700 rows including INS-46, SNP-59 and SNP-60. Of 186 requiring action, 133 are open, 52 need installed proof and one awaits a decision. Severity totals are 9 proposed blockers, 39 high, 94 medium and 44 low. The remaining 460 fixed and 54 accepted risks retain their prior scope.
- The [findings ledger](findings.csv) preserves baseline status and records subsequent evidence separately. The [task ledger](milestones.csv) links partial results. The [human review packet](human-review.md) lists outstanding decisions and the limits of owner self-review.

## Teardown

**S01, S04 and S38 · `bca5a4297`.** The [December refusal](../../reports/r8-fresh-install-drill-2026-12-13.md#final-cleanup-and-open-finding) reached the real drain walk in a local fixture. The [reader](../../../internal/hostruntime/deleted_snapshot_evidence_linux.go) verifies a deleted pair against journal history, owner, route, disk and manifest identity, deletion receipts and surviving references. The drain accepts complete evidence and rejects a missing receipt. [Attribution](../../../internal/nodeteardown/workspace_linux.go) requires an independent node identity and inventory coverage, matching owner and record identities and a separate workload decision.

Independent review kept **INS-46 open**. The mixed installation also retained deleted fork preparation and restore records, warm-stop intents and stopped receipts. The [ordinary reader](../../../internal/hostruntime/reboot_inventory_deletions_linux.go) and [checkpoint reader](../../../internal/hostruntime/reboot_inventory_checkpoint_deletions_linux.go) do not cover that combination. The warm exit successor and cleanup proof must agree with the retained machine decision. There is no supported issuer of the required recovery inventory for this installation. [Batch two](#mixed-teardown) addresses the local reader and fixture gaps. A handwritten request or removal of history would invalidate the proof.

## Snapshots

**27 December · S22.** At `499c50547` invalid success receipts from the
snapshot manager stop both mutation and historical lookup with HTTP 500.
A genuine helper refusal remains eligible for independent polling on 409.
The [installed checks](../../runbooks/m3-05-offline-snapshot-readback.md#independent-capture-and-restore-refusal)
include a read-only comparison at `93e377106`. The PostgreSQL fixture
at `d0edfd7b1` exercises its query across two same-key refusals and
rejects a changed key or charge. Independent static review completed.
Hosted tests, installed psql execution and the fault window remain pending.

**S22 · `04e4e17b2` and `ee3b197cb`.** The two-machine test reproduced starvation before the fix. The [node](../../../internal/nodeclient/snapshot.go) reports saved receipts first, retries persisted commands and can exclude busy sources for one poll after an operation-specific failure. The [store](../../../internal/machines/snapshot_delivery.go) preserves ordering among eligible operations without releasing reservations. Scheduling hints are transient. Recovery after restart uses the journal.

Review exposed additional cases. Interrupted helper replies now permit independent work, including a truncated HTTP 200. Oversized or malformed complete replies, wrong helper identity, redirects, incomplete control-plane authorization and invalid receipts stop dispatch. A hard failure on an independent operation stays first for retry. Tests cover an older peer, duplicate source, interrupted completion, authorization refusal and restart.

Restore without a pinned immutable initramfs retains HTTP 409 and `no_capacity`, adds `snapshot_initramfs_required` for authorized callers and explains the prerequisite in the browser. The refusal creates no restore reference. Unrelated placement errors stay generic. **SNP-59 and SNP-60 need installed proof** in L02 and, for queue progress across recovery, L09. These local tests do not establish the cause of all 47 historical calls.

## Installation

| Work | Evidence and limits |
|---|---|
| S02 and S09 | `08eb68f65` makes the portable CLI build and refuses live qualification off Linux. `1aea2569b` and `4c99841f7` provide the [format 4 build and check](../../runbooks/release-n-format4.md). An independent record hash is required before using staged tools. Disposable signing proves the tooling only. Production custody, freshness and rollback protection remain open. |
| S05 and S06 | `1cb428a28` provides an [offline installer review](../../../scripts/lab/release_n_lab02_install_v4.py). It checks artifact pins, device and ticket identity, permissions, restore initramfs and replay. Reapproved VMM substitutions failed after independent review added runtime pin checks. Host observations are synthetic. The [transport audit](../../reports/lab-transport-2026-12-13.md) found a rejected partial archive at its final path. The current uploader is external. No live apply or cleanup was attempted. |
| S03 | `15c660408` checks [signed upgrade plans](../../design/node-service-upgrade.md) against the installed generation. Review found substituted runtime trust and mismatched resource envelopes. Negative tests now reject both. Only offline pre-intent validation for the supported class is covered. Issuance, replay journal, locked apply, rollback, recovery and installed continuity remain with S08 and its dependencies. |
| S07 | `cdc19331f` reconciles the [hardware evidence](../../reports/hardware-admission-2026-12-13.md). Fourteen existing evidence files verified. Three jailed guests booted after an initial failure on one SATA host. Kernel provenance, an independent NVMe pair, managed Android capacity and uninterrupted soak time remain outstanding. |

## Identity and consumer compatibility

**X01 and S11 · `f4c516e9a` and `281cc64dd`.** The [client contract](consumer-contract.md), [trust proposal](../../design/server-client-trust.md) and [access matrix](../../design/identity-access-matrix.md) separate existing cookie and CSRF behavior from prospective delegated access. Tests exercise a signed local issuer, role and membership boundaries, logout, session eviction and open event streams. An unrelated authorization header cannot replace the cookie or CSRF check. No delegated grants were enabled. The actual issuer, claim mapping and installed revocation still need D-04 and L03. The consumer comparison remains separate and version approval is pending.

## Verification

- Two clean Linux amd64 builds with the same disposable key at `16e27fcdb98af244528b28dab72651a47505bd76` produced archive SHA-256 `1fe814c937d72edd861ce2fcd670f3daeaabc8b4327386f0ccfeae2c96044e8b`. The Mac verifier passed. Paired archive tampering and substituted public keys failed verification. The format is for fresh lab use, with compatibility epoch zero. A new key changes the signed output.
- Six release-N suites passed 120 tests under Python 3.12 including the opt-in real build. Eight separate transport fixtures passed. All 275 Node tests in 20 files passed. The portable CLI built with Go 1.27.3.
- Clean Linux ARM64 exports used a disposable PostgreSQL 16 instance and serialized Go checks. Both vet configurations passed. At `04e4e17b2` the host-runtime CI source guards, host path guard, drain, attribution, upgrade, identity and focused integration and race tests passed. The real-boot transition guard was skipped. At `16e27fcdb` both vet configurations and the changed node snapshot race tests passed again. Full privileged CI, live browser sessions against an installed guest and KVM drills remain outside this run.
- Strict documentation checks and generated register counts passed. The coordinator checked 1,096 links and ledger references, including all 700 finding IDs, 85 public assignment briefs and 50 task rows.

## Batch two

After batch two the [assignment queue](assignments.csv) listed 12 verified source deliverables and two blocked roles. S04 needs an inventory issuer. S08 needs the durable upgrade journal and S04. The first-batch results above describe their original revisions. No installed window, release decision, finding closure or tracker promotion occurred in this batch.

### Mixed teardown

**S04 and S38** worked from `129bd531be37c2dabd2931f205fa32f960dadcba`. At `c9b497a73` a [version 2 qualification-lane fixture](../../../internal/hostruntime/teardown_warm_linux_test.go) reproduces the retained shape of the December drill. It contains two deleted sources, two local forks, two deleted disk pairs and one direct warm resume followed by a stop and checkpoint cleanup. The fixture uses simulated guests and local files. The [drain check](../../../internal/hostruntime/teardown_mixed_drain_linux_test.go) and repeated teardown inventory pass without mutating retained evidence.

- The reader binds the warm stop to the exact runtime, shutdown, exit, retired ownership, collected artifacts and cleanup. Review found mismatched disk sizes and assignment IDs in the first fixture. [Capture checks](../../../internal/hostruntime/teardown_capture_linux.go) now cover every warm capture, including one without a restore, and reject a capture after source deletion.
- The [fork reader](../../../internal/hostruntime/teardown_fork_linux.go) binds the source, paired journal, restore markers, distinct prepared disks, shutdown and machine delete. Ordinary recovery still refuses the additional histories. [Registration](../../../internal/hostruntime/teardown_registration.go) also refuses them if a caller supplies the graph directly.
- At `ffb800470` the planner checks the checkpoint deletion records against the graph and matches snapshot identities in the live descriptor's device coordinates. An independent shared lock conflicted with the installer's exclusive DATA lock. The paired reader now verifies and borrows that exact descriptor. Tests cover a competing lock, wrong inode, version 3 refusal and preservation of exclusivity. An additional temporary harness exercised the actual workspace classification twice under the installer lock. Both passes retained the workspace.

**INS-46 remains open.** The [issuer proposal](../../design/teardown-inventory-issuer.md) identifies missing control-plane export and Linux composition steps. Local inspection does not prove control-plane release of every hold. No product-issued request, installed plan, apply, receipt or reinstall was exercised. The proof covers one direct warm resume and local forks. It does not cover transitions, imported forks, arbitrary restart chains or removal of retained data.

### Staging and upgrade

- **S05 and S06** delivered the [bounded stdin receiver](../../runbooks/release-n-staging.md) at `ae64d0f17`. It verifies ownership, permissions, size, digest and readback before publishing without replacement. It accepts a non-secret input in a private, exclusive staging directory. The receiver limits files to 8 GiB and the CLI to 30 minutes. A hard interruption on macOS may leave a private temporary file. Consumers must require a successful exit even if a complete file exists. The external writer, enrollment ticket path and installed workflow have not changed.
- **S03 and S08** delivered [offline replay validation](../../design/node-service-upgrade.md) at `27198588e`. Tests exercise a synthetic issuer, authorization reuse after rollback or completion, and interruption at each of 13 recorded stages. The validator assumes independently verified history and an installation head. It cannot authenticate files, issue production approvals or execute an upgrade.

### Batch two verification

The checked source commit is `ffb800470665bfe9e1fce3b95bec76e543d8dfd5`. Later documentation and ledger edits do not change the binaries.

- Two clean Linux amd64 builds using one disposable signing key produced the same archive SHA-256 `fccce2c6b70102559cc31ac294c9678fab42a44a899eccc99b9dea36898ddafa`. All 17 release builder tests passed, including verifier and tamper checks. No signing material or deliverable was retained.
- Both Go vet configurations and the Linux host-runtime and path source guards passed. The full node teardown package passed with the race detector. Focused race tests passed for the new host-runtime evidence and upgrade cases.
- All 16 staging tests passed on macOS and again as root in a disposable Linux container. The installer fixture produced the same review after staging. Portable Go reboot and upgrade tests passed and the macOS CLI built.
- Linux used the existing byte-copy fallback for fixtures on storage without reflinks. The real-boot transition guard was skipped. Four publication import tests required executable tmpfs and the Linux 6.8 kernel's `CAP_DAC_READ_SEARCH` for `linkat(AT_EMPTY_PATH)`. Those tests ran separately with a disposable test binary, no network and no host mounts.

## Batch three

Base `513ad500d6a7f5849d274b5cba97407b9bee5b07`. Three writers worked in parallel on the preview, transport and journal. The coordinator added the database query. Subsequent waves reviewed those changes, added restart coverage and automated ledger checks. The [queue](assignments.csv) still has 12 verified source deliverables and two blocked roles. No installed assignment, finding or milestone changed status.

### Teardown scope

- **S04 with S12 and S38**. The [offline preview](../../design/teardown-inventory-issuer.md) at `eddb57091` compares a synthetic signed export with independent administrator, node, generation, installation, freshness and local deletion evidence. Review added independent scope substitutions. The challenge, snapshot revision and trusted key come from fixtures. A valid export can be replayed during its five-minute window.
- At `976bf9df8` the [read-only query](../../../internal/machines/teardown_inventory.go) requires an enabled platform administrator and a fully cordoned node. The whole query fails if any machine on that node lacks a matching released reservation, differs from the expected generation or lacks either desired or observed deleted state. Review found that migration 0068 permits reuse of canceled generations. The query now rejects canceled and cross-node history. A [restart test](../../../internal/machines/teardown_inventory_restart_integration_test.go) checks the original operation and rejects a broken predecessor.
- **INS-46 stays open.** These are independent checks. No path signs the query output or turns it into an installed request. Historical qualification, command and receipt validation, checkpoint and snapshot holds, locked local capture and revalidation remain outstanding. L14 still needs teardown, receipt verification and reinstall.

### Local transfer

**S06 and S05**. At `00e710535` the [sender](../../runbooks/release-n-staging.md#local-sender-results) streams a verified non-secret input to the receiver in a local subprocess. Review reproduced a source directory replacement that escaped the original check. Reopening the directory and comparing its identity before the final block now catches it. The timeout covers pipe writes and receiver exit. A blocked filesystem operation can exceed it. Forced termination can leave a private temporary file on macOS. Remote delivery, purge and protected ticket handling remain open under LAB-18 and TST-022.

### Journal replay

**S03 and S08**. At `70d2f98ee` the [Linux reader](../../design/node-service-upgrade.md#linux-journal-scan-for-offline-fixtures) checks installation pins, scans twice and rejects pending, missing, reordered or replaced records. It depends on a caller-held installation lock, independent pins and an authenticating record verifier. The tests supply a fixture verifier. The scans alone cannot exclude concurrent writes. INS-01 and CKP-09 still require production verification, crash recovery and installed compatibility evidence.

### Batch three verification

The checked source commit is `b99e779cbe78bcc533f0b06f13dedd2e00e112de`. The [ledger test](../../../internal/docscheck/completion_test.go) checks unique assignments, ownership and review references, and exact register coverage without rewriting historical status.

- On isolated Linux ARM64 with PostgreSQL 16.16, both cross-project and restart integration tests passed twice under the race detector. The full node teardown package and focused upgrade plan tests also passed with race detection. The macOS CLI built and the portable preview and upgrade checks passed.
- All eight sender tests and 16 receiver tests passed on macOS and as root on isolated Linux. The transfer fixture exceeded 32 MiB. No ticket, external host or paid resource was used.
- Two clean Linux amd64 builds using one disposable signing key produced archive SHA-256 `ff74f649898ba77ea25a76cf5716abb7c92a3b09111bbab20cc09225e83f5b3b`. All 17 release-builder tests passed. The fixture removed its worktree, signing material and build outputs.
- Both Go vet configurations and the Linux host-runtime and host-path source guards passed. The real-boot transition case was skipped. Strict documentation checks, register counts and 961 link and ledger references passed. The live register has 133 open and 52 awaiting lab evidence. The ledger preserves 135 open and 50 awaiting lab evidence in its historical status column.

## Batch four

Base `c5297202a140194afa2a66867bea76f1374f9085`. The user renewed Linux access and allowed Scaleway deployment if needed. The six-zone hourly catalog had no available offer with two NVMe devices of at least 500 GB each and 32 GB RAM within the previous €0.667 hourly limit. Lab02 was sufficient for the image builds. Lab01 remained off.

The [14 December offline integration rehearsal](../../reports/completion-integration-2026-12-14.md)
combined 18 inputs and resolved one Android runbook conflict. The report
separates the initial test counts from the Linux launcher rerun.

### Guest image evidence

**S17**. The [desktop and minimal rebuilds](../../reports/desktop-rebuild-2026-12-13.md) used the same independently verified guest agent on four fresh builds. The [comparison](../../runbooks/desktop-comparison.md) at `3b7b48a85` distinguishes image, input and metadata differences. Nine synthetic tests passed. Real readback and byte comparisons support BRW-02 closure for these inputs. The register now has 132 open, 52 awaiting lab proof, one proposed exception, 461 fixed and 54 accepted risks. Of 185 actionable findings, nine have blocker severity, 39 high, 93 medium and 44 low. No installed workflow or gate passed on that basis.

### Source verification

- S04 at `7b9e11e75` checks [historical generation and ordinary deletion evidence](../../design/teardown-inventory-issuer.md) in the same read-only PostgreSQL snapshot. Four regression cases passed incorrectly before review fixes and now refuse wrong targets and late predecessor stops. The tests also reject failed startup with verified cleanup. Mixed checkpoint, snapshot and fork histories still need separate proofs.
- S03 and S08 at `2b6fd88a1` check [canonical records and a signed head](../../design/node-service-upgrade.md). All 17 Linux upgrade plan tests passed with race detection. A trusted current digest and historical evidence are still caller inputs. No locked apply or recovery was exercised.
- S06 at `362e6b180` added [mutually authenticated loopback transport](../../runbooks/release-n-staging.md). All 32 Python tests passed on macOS and Linux. The QGA delivery used for S17 was separate. Protected enrollment and remote purge remain outstanding.
- S13 at `0b8917bd8` exercises [interrupted create and delete replay](../../../internal/machines/create_n3_integration_test.go) against PostgreSQL. S23 at `e3cfa1fc3` rejects ambiguous S3 absence responses and tests retry after simulated storage exhaustion. Neither test establishes installed failure recovery.
- S14 and S15 at `185d6fd5f` covered two simulated nodes with concurrent PostgreSQL placement, cancellation and retry under the race detector five times. Network accounting exercised 17 cases across 32 slots and two profiles. Kernel enforcement, live resource pressure and independent hosts remain outstanding.
- S25 at `6d9f311ac` rejects retry exits that precede retirement of the previous process on both write and replay. The regression failed before the fix. The affected Linux fault tests passed serially after the shared temporary filesystem ran out of space. Historical invalid state needs recovery.
- S16 at `db2ca5169` adds lower bounds for free XFS inodes during boot, restart, capture and restore. The first 30 Linux cases passed before review increased the bounds to account for directories and copies. Four revised capacity and inode cases passed on Linux at `16cc93cd3`. L07 still needs installed pressure and recovery evidence.
- S32 at `d9102c1f7` rejects incomplete restore receipts and preserves backups with malformed verification records. Recovery, recovery CLI and control plane tests passed on macOS. A stale receipt from the same origin with the same keys and migrations still needs independent restore identity. L12 remains held.

- S12 at `b4fdaa164` rejects ambiguous revocation JSON and stops heartbeat and key rotation after revocation. Five malformed responses reproduced the issue. Focused race tests passed five times. The [Linux manifest](../../reports/evidence/linux-isolated-2026-12-13.csv) records a pass for `TestConcurrentVerifiedRevocationStopsIdentityTraffic` at `319865b05`. Installed renewal and revocation remain open.
- S24 at `d7df1e0a3` validates protector and manifest accounting before releasing publication capacity. Local unit tests passed. PostgreSQL and installed collection evidence remain outstanding.
- S26 at `e45d71da3` checks reboot inventory device identity and route ownership, including retired routes. The offline suite passed 62 cases and skipped a root-only case. L13 requires controlled boot transitions and retained journal verification.

### Installed disk diagnostic

The owner reserved up to 48 hours on Linux including cleanup. The coordinator uses **15 December 2026 at 16:36 UTC** as the latest end. Lab01 stays off. Preserve unrelated guests. Return lab02 to its original off state after settlement. The parent had 145 GB available and lab02 had 85.8 GB available on XFS with project quotas. The coordinator closed the lab CI gate and compared the drained parent observations before launch.

The [disk runbook](../../runbooks/release-n-linux-100-cycle.md) uses the S0 slot before install A. Release `185d6fd5f0e49f94813b20533da592c8b0037548` was built twice with a disposable signing key. Lab02 verified and extracted the archive. The harness at `fbcae26094c77b04164341cc2e75c214451b86c0` verified the complete script inventory, release manifest, four binaries, initrd, candidate manifest and checksums, and matched the guest agent. The database and empty-installation checks passed.

| Input | SHA-256 |
|---|---|
| Signed archive | `5265bba791c7d9ee15d15b9c30ac30b9ded03603b77031fb1c6390e8d60f09c9` |
| Initrd | `68ab04c4f9a282367cbdc1fc2c3abc605cc01659628f7985cc704b55d07f2220` |
| Diagnostic inventory | `dbefa827a64aa55a624807745d95946ffb6a4a010f098accf74bceb260a7e616` |

The two-cycle diagnostic `service-split-b4af20725e26` started on 13 December at 16:51 UTC. Both cycles and independent cleanup checks passed. The [100-cycle attempt](../../reports/release-n-lw8-disk-2026-12-13.md) began at 16:58 UTC and failed after 20 verified cycles when the first retirement invalidated a live-count assumption. Both machines and all holds were settled separately. A separate run-specific archive preserved all 32 earlier anchors. The updated diagnostic passed both cycles and independent cleanup checks with no retirements. The [independent 100-cycle pass](../../reports/release-n-lw8-disk-2026-12-13.md#terminal-verification) later closed CKP-30 and CKP-31. The network campaign requires its own witness.

### Parallel source checks

The coordinator tested an isolated export of `aab531ce4` against a private PostgreSQL 16.16 instance built from the checksum-verified upstream archive. It listened only on a private local socket. All 44 top-level race-enabled integration tests passed across preview access, publication collection, checkpoint registration and teardown. Eleven selected package suites and Go vet with and without integration tags passed. These checks cover source changes made after the installed release. The [issuer design](../../design/teardown-inventory-issuer.md) separates the verified database history from authority to act on a stopped node. Independent review continues.

| Role | Revision | Result and limit |
|---|---|---|
| S10 | `5ccca10bf` | Explicit localhost certificate renewal preserves other credentials. Native unit tests and Linux cross-builds passed. Manual development Compose renewal passed on [ARM64](../../reports/s10-dashboard-renewal-2026-12-14.md) and [native AMD64](../../reports/s10-amd64-compose-2026-12-14.md) at their respective revisions. Production TLS was outside scope. INS-12 remains open for emulation failures. |
| S18 | `fca8aae7c` | Replacement before dispatch and mixed-scope refusal passed repeated race tests. Live reconnect and failover remain open. |
| S19 | `45abe1701` | Truncated frames, ambiguous metadata and membership revocation passed race and database tests. Installed recovery remains open. |
| S20 | `a5665a13c` | Foreign terminal denials on both boots passed 21 Node and 28 Python tests. Live browser checks remain open. |
| S21 | `e9e1518ae` | TLS renewal, origin checks and PostgreSQL revocation tests passed. Each installation needs separate site and public trust evidence. |
| S24 | `d7df1e0a3` | Protector completeness and bounded accounting passed unit and PostgreSQL tests. Installed collection remains open. |
| S27 | `724cb348c` | Disk owner reuse refused. Native checkpoint suite passed. Publication, fencing and two-host recovery remain open. |
| S28 | `a048f0074` | Stale cancellation cannot replace newer idle intent. PostgreSQL race tests passed. Installed interruption remains open. |
| S30 | `c4699487e` | Read-only mount and pre-allocation checks passed Go and 77 Python cases. Hardware and installed Binder proof remain open. |
| S31 | `dc754a624` | Typed APK refusal, fork identity and cleanup checks passed local and database tests. Live viewer and real app persistence remain open. |
| S33 | `521864e4c` | Ambiguous PEM and inconsistent trust reports refused. Unit tests passed. Installed rotation and recovery remain open. |
| S34 | `9ba8460bc` | Regression after stale poll no longer double counts. Race tests passed. Installed p95 and p99 measurements remain open. |
| S35 | `ced503458` | Incomplete runs and ambiguous drill records refused. Four race suites passed. No 72-hour soak or live fault qualification. |
| S36 | `a301033db` | Bounded deletion step tested on disposable PostgreSQL. No scheduler, production window or index migration. |
| S37 | `7f77a8f0b` | Column and reachable writer roles refused. PostgreSQL audit suite passed. One cross-node race assertion passed on rerun only. Independent anchors and retention remain open. |
| S40 | `8dbcf6891` | Reviewed historical evidence and refusal. Warm transition remains blocked. Keep lab01 off. |

The [retained installation review](../../reports/retained-installation-review-2026-12-13.md) used historical evidence only. The Android capacity checks require a fresh preflight after assets are installed. Browser and identity settings belong to each installation. The public project has no default hosted provider or tenant preview domain.

### Independent review and client checks

All eleven teardown integration suites passed under the race detector on private PostgreSQL. Revision `0742821df` adds eleven negative cases and tightens operation targets, release flags and applied receipts. A verified database history alone grants no permission to delete data.

S42 at `69ddcfa98` passed 52 Node tests, client race checks and API event stream checks. The CLI trust test requires the Linux journal. Installed browser qualification remains open. S43 mapped all 54 accepted risks in the [wider release review](beyond-beta.md). No exception was extended by that review.

### Source evidence after the failed disk run

The [Linux fixtures](../../reports/release-n-linux-fixtures-2026-12-13.md) cover revocation, ticket delivery, scoped downloads, storage and reboot inventory in isolated transient units. They carry separate source pins from L08D.

- The protected [ticket rehearsal](../../runbooks/release-n-ticket-fixture.md) and buffer cleanup at `5cf594157` and `73b397dd0` leave on-disk retirement open. Systemd reload and installer replay still depend on the file.
- The [upgrade verifier](../../design/node-service-upgrade.md) at `f6ca3c42d` passed 17 native tests. Revision `d1e6cfc75` also verifies the signed historical upgrade and rollback archives. Its witness is synthetic. Linux execution and durable authority remain open.
- The [teardown query](../../design/teardown-inventory-issuer.md) at `a1543bd88` refused outstanding storage holds. The planner at `ee32dee60` passed portable isolated checkpoint attribution tests. Neither changes the installed decision. The [reinstall preflight](../../../scripts/lab/release_n_reinstall_preflight.py) at `aba3011e1` distinguishes a retained account from an empty lab.
- Optional consumer evidence covers [delegation](../../design/delegated-sessions.md), [API compatibility](../../design/api-compatibility.md), [replay](../../design/server-client-replay.md), [accounts](../../design/portable-accounts.md), [inventory](../../design/machine-inventory-policy.md), [snapshots](../../design/snapshot-portability.md) and [execution](../../design/usage-execution-evidence.md). Authenticated grants remain a proposal.

### Independent checks during the second disk campaign

The candidate on lab02 remains `185d6fd5f`. The following changes were tested separately.

| Work | Evidence | Still required |
|---|---|---|
| S04 | [Database and local inventory](../../design/teardown-inventory-issuer.md) at `0b3762321`, `1d5842d5e`, `984a2238a` and `e62bf3096` now share the proof format at `ffc9cf944`. All 13 focused PostgreSQL tests passed under the race detector, including cancellation, withdrawal of maintenance and changed authority during signing. | Trusted independent scope and freshness, installed Linux evidence, applicable plan, interrupted apply, receipt and reinstall. INS-46 remains open. |
| S05 and S06 | [Preflight capture](../../runbooks/release-n-format4.md#compare-a-complete-preflight-capture) at `d239339e2` binds the agent size and digest to the verified release. The [ticket handoff](../../runbooks/release-n-ticket-channel.md) at `eeeccab17` and `a565990ac` checks the durable claim across the write. [Reconciliation](../../../internal/enrollment/ticket_reconciliation.go) at `4853bcfa1` checks issuer state and the expected certificate request. | Authenticated host inputs, installed credential retirement, ticketless reboot, recovery after interruption and real transport cleanup. |
| S08 | [Historical verification](../../design/node-service-upgrade.md) at `c58c58149` checks release continuity and rollback floors. Revision `fb392c6a5` also verifies the retained initial installation and signed archive. | Trusted acquisition and retention, authority, Linux execution and installed upgrade and rollback. |
| S16 and S26 | `6f88911a6` rejects qualification pool collisions with tenant routes. `7f2ae9f86` exercises inode counts across restart phases. Both passed in the [later Linux suite](../../reports/linux-isolated-2026-12-13.md) at `53fd1eaa0`. | L07 pressure and L13 reboot remain open. Payload inode estimates do not guarantee space for journal writes. |

The full macOS race suite at `524c78e0e` and the tagged PostgreSQL machine suite at `d239339e2` are separate runs. macOS reported node agent and CLI failures, including missing Linux journal primitives. Preserve those results and test the affected cases on Linux. No source-only run qualifies an installed milestone.

### Storage, recovery and hardware preparation

At `be181da5b`, eight [local storage contracts and two disaster recovery runs](../../reports/local-storage-recovery-2026-12-13.md) passed, including a real SeaweedFS backend. The TCP outage test at `d239339e2` passed three times with the loopback database. S39 added a [read-only inventory collector](../../runbooks/lw18-preinstall-inventory.md) for a future approved NVMe host. At 18:33 UTC a second six-zone stock check found one matching Paris offer reporting low stock at the earlier hourly limit. No server was ordered.

The [offline ticket retirement model](../../reports/release-n-ticket-retirement-2026-12-13.md) at `014a0f421` checks the previous accepted restart. Reconciliation at `2a0c748c9` binds original audit events. Earlier reservations without that history cannot be reconciled through this path. The Linux client replay case and real service transition remain outstanding. The [paired inventory preview](../../design/teardown-inventory-issuer.md) at `e37f61085` covers restarted forks separately from normal planning. `195d21020` rechecks database evidence after refreshing authority. The [upgrade verifier](../../design/node-service-upgrade.md) at `fc5c8086a` separates signing roles and rejects reused authorization IDs in history.

### Regression checks during the second disk attempt

The disk observer recorded 23 verified cycles by 18:52 UTC. This passed the earlier failure point. Both helpers recorded retirements. The [terminal report](../../reports/release-n-lw8-disk-2026-12-13.md#terminal-verification) supersedes this checkpoint. The separate [network replay tool](../../runbooks/network-checkpoint-witness-controller.md) at `048b6dc4a` checks saved witness data offline. It cannot replace the independent live witness.

The tagged machine run at `d239339e2` had three failures. The TCP proxy required a network database address. The two checkpoint network tests used an isolated resume fixture. At `a93a4c6e9` both focused PostgreSQL race runs passed with a restricted warm resume and matching fleet route. The [expanded restore checks](../../reports/local-storage-recovery-2026-12-13.md#tenant-and-artifact-recheck) passed on both backends. The CLI race suite passed on macOS at `e3bc00db6` after checking the exact journal refusal before the missing identity check.

At `d894497a7` the [Python CI baseline](../../ci.md) was corrected and the affected files reran with 122 tests including four skips. S39 inventory version 2 at `db84f9220` passed nine synthetic tests. Require fresh evidence with reviewed lab identity, device capacity and controller details before accepting a new host.

### Profile and installation review

The [capacity calculation](../../reports/release-n-capacity-2026-12-13.md) and [profile sequence](../../reports/release-n-profile-sequence-2026-12-13.md) changed the assessment of L01. A matching qualification binds one runtime profile and artifact manifest. The documented desktop LW6 requires two simultaneous guests while lab02 has room for one with the qualification reserve. L08N also needs an empty environment. Earlier teardown archives can prevent L14 from planning a second teardown. Preserve the existing order as the acceptance baseline. Require an explicit sequence review before installing or crediting a different profile.

The [offline installer](../../runbooks/release-n-format4.md) at `67cedb1ad` and `7ab362f8c` binds node and trust configuration and rejects an unapproved capture or zero installer time. All 22 focused Python tests passed on synthetic inputs. S04 at `e80bae4fb` checks authorized fork stops, stable UID and chronology. At `c607e87f8` the [paired reader](../../design/teardown-inventory-issuer.md) repeats graph, receipt and journal verification after refreshing authority. The macOS teardown race suite passed. S08 at `db11162c2` and `0736b2d53` checks upgrade replay continuity and rejects contradictory installation stamps. The [witness replay](../../runbooks/network-checkpoint-witness-controller.md) at `1149c4847` passed 19 offline tests. The network identity update at `6393fb9b0` passed 47 offline tests. None of these revisions changes the installed disk candidate.

### Local CI follow-up

- At `81442392b` all 282 Node tests across 20 files passed with Node 22.22.3 and Playwright 1.62.1. No skips or listed failures. The previous run at `e3bc00db6` failed three files. The repaired fixtures supply the correct project and private session data and check the full multiline renderer. This includes synthetic Chromium tests with loopback peers.
- The broad macOS race run at `524c78e0e` exposed 17 node agent failures, one CLI failure, 18 host runtime failures, 319 node client failures and a stale service installer assertion. The command retest at `5e55b6a45` passed with 16 skips. Fifteen agent startup cases verified the platform refusal before skipping. Linux journal cases still need Linux execution. The installer test now follows the extracted enrollment constructor and secret flags through receipt generation at `203af4efd`.
- At `66b364178` all 24 runtime guards selected by CI and the host path inventory guard passed on macOS. Revision `ba1ada8fb` classifies the development certificate lock, the teardown DATA lock check and a graph reader. Retest on the prescribed Linux environment.
- The Python suite at `db84f9220` failed the disk-space fixture and a historical pin lookup in a shallow checkout. The focused run at `5e55b6a45` ran 20 tests with one skip using a deterministic free-space boundary. A complete run requires the historical Git object.

### Replay and issuer verification

At `b8642fc90` all 23 native [upgrade plan](../../design/node-service-upgrade.md) tests passed on macOS with race detection. A consumed grant now binds its signed ID to its exact envelope digest. A fresh signature cannot reuse that ID after completion or rollback. The challenged private proof uses v2. Retest the Linux journal separately. Durable issuance, host locking and installed interruption evidence remain open.

The [teardown reader](../../design/teardown-inventory-issuer.md) checks fork stop chronology at `213db76fe` and `1ad801734`, renewed local evidence at `dc38edd3e` and snapshot ownership at `b0640cc33`, `6ff029f2d` and `7419a5bba`. Revisions `60f9f0d00` and `6719308de` require an accepted historical qualification from the locked workspace and an independent execution key. At `e0e8a273b` both control-plane reads require the selected challenge. Multiple renewals can share a generation. At `d624eacfe` private v2 reviews bind the challenge and receipt digest on both sides. A v1 export requires a new review. Live authority and installed evidence remain open. The [ticket handoff](../../reports/release-n-ticket-retirement-2026-12-13.md) uses a disposable issuer and synthetic installation.

- The broad PostgreSQL race suite at `db84f9220` passed 596 top-level machine tests in 1,638 seconds over loopback with SCRAM authentication. Two tests skipped. The [separate recovery report](../../reports/local-storage-recovery-2026-12-13.md) records the dedicated restore drills. The seed later passed in the dedicated CLI drill below.
- The full-history Python run at `81442392b` passed the CI policy for 202 of 210 tracked files. The 2,725 cases include 68 skips and two listed failures in the historical M3 and M5 lab02 installers. Seven archived copies and one Linux root fixture were excluded.
- At `0cb27d8cf` all 48 selected database tests, 11 package checks, both vet configurations and strict documentation checks passed. The lab tests now resolve physical checkout paths. The stream cancellation test at `a40d43557` passed eight race runs after moving cancellation between steps. These results do not change the candidate running on lab02.

### Installation evidence and recording failures

- **S03 and S08.** At `6307db1c5` the next [upgrade proposal](../../design/node-service-upgrade.md) must match the verified head, installed plan, release, floors, runtime artifacts and signed target. At `fb36dc5df` the reader reproduces the installed node and helper preflight configuration digests. All 24 portable upgrade tests passed with race detection. Revision `fd578649f` also rejects unrelated signed heads and incompatible node settings. The witness is synthetic.
- **S04.** At `d8371eb56` the [paired verifier](../../design/teardown-inventory-issuer.md) observes ordinary and warm terminal receipts on both locked reads. At `77103f1a1` ordinary owners without a journal identity need an independent assignment digest. The local terminal command cannot by itself establish project membership. Keep L14 blocked.
- **S05 and S06.** The [desktop profile](../../runbooks/release-n-format4.md) at `04900ae1b` passed 25 Python cases on 3.12 and 3.13 and 16 comparative checks with the Go validator. At `12b64bc47` the [v2 channel](../../runbooks/release-n-ticket-channel.md) binds both TLS identities and the separate plan pin. At `1cc3c39be` all 114 service installation tests passed on macOS with integration tags and race detection. The [ticket review](../../reports/release-n-ticket-retirement-2026-12-13.md) at `579cf198f`, `b4791bdde`, `58b5a0ebc` and `616fca7e1` rejects superseded identities, reconstructs history and checks the private directory before and after append. The fresh digest still needs independent publication. No ticket was removed from an installation.
- **S35.** The [soak runner](../../runbooks/soak.md) at `909602302` stops scheduling work when it cannot record evidence. It drains resources under the configured policy and publishes completion only after a successful sync and close. Both package suites passed with race detection. The final regression test exercised sample, event and stream write failures three times each. No installed soak ran.
- **Local CI.** The clean macOS race selection at `60f9f0d00` passed 117 packages. Fourteen more had no tests. The selection omits the dedicated host runtime, checkpoint and node client suites and the nested mount case. During an isolated Python review with the proposed network launcher, a simulated cgroup reader observed a truncated status file. Revision `99efeece1` publishes complete snapshots atomically. Eight repetitions of the failing case and all 45 LW9 driver and pin tests passed. The deployed scripts and active disk campaign were unchanged.

### Independent verification and recovery

- **S04 and S37.** The [assignment verifier](../../design/teardown-inventory-issuer.md#assignment-history-and-the-missing-trust-anchor) at `c96607a3a` and `ba0acb25a` reconstructs ordinary assignments from the audit history. Review at `b217bc5a0` added nine refusal cases for snapshot deletion and fork stop ordering. The offline witness at `fade79c63` requires two fresh signed replies at the same tip and continuity from a separate retained pin. A stale witness remains possible. L14 still needs an independent authority.
- **S05 and S06.** The optional [desktop smoke profile](../../runbooks/release-n-format4.md) at `0d9be9413` requires independent reservation checks for UID and GID 61001. The private service plan comparison at `ede87cbc4` passed 30 Python tests on 3.12 and 3.13 and three Go race tests including 13 substitutions. At `80f56c4f5` the [offline append review](../../reports/release-n-ticket-retirement-2026-12-13.md#reconciling-an-interrupted-offline-append) matched complete records after failed syncs and lost replies. No external pin advanced.
- **S23 and S35.** All nine [local S3 contracts](../../reports/local-storage-recovery-2026-12-13.md#interrupted-paired-publication-and-restore) passed at `11c0e8ca8`. At `b6da5bbc2` the soak reader checks new recordings against file digests and row counts, catching loss of whole trailing rows. Legacy recordings remain readable with weaker evidence.
- **Verification.** At `c9fd47d8c` the repeat loopback PostgreSQL suite passed 596 cases in 1,485 seconds with the same two exclusions. Both vet configurations failed at `f73cc2621` on unkeyed test literals. At `c942c3285` both passed alongside 49 database cases, 11 package checks and strict documentation checks. An isolated review of the proposed network launcher against `99efeece1` passed Python CI policy with 2,739 cases, 68 skips, two listed historical failures and no retries. The live disk campaign continues on its pinned bundle.

### Local control plane and installer checks

- **S32.** The [fenced CLI drill](../../reports/local-storage-recovery-2026-12-13.md#cli-recovery-after-losing-the-source) at `1ccc5f096` restored from private S3 and PostgreSQL fixtures after removal of the source cluster. All five startup refusal cases passed. The [managed-role and migration suites](../../reports/local-storage-recovery-2026-12-13.md#managed-roles-and-migrations) passed 91 and 96 tests respectively. D-06 and L12 remain open.
- **S05 and S06.** At `2618aa4fe` the plan review refused four more re-sealed IPv4 substitutions. At `7ef4b789f` the Python comparison used the Go test's private directory. Review at `f6a9d1db8` refused return to an earlier installation boot and pinned the intended file list across callbacks. No live ticket was consumed.
- **S34.** At `0d4a4f7d3` the [capacity tool](../../operator/supported-capacity.md) checks offline p95 and p99 and distinguishes overflow from a finite HTTP bound. The first 70 Python tests passed. No installed latency limits follow from synthetic data.

### Storage contracts and release review

- **S23 and S32.** The [managed recovery runs](../../reports/local-storage-recovery-2026-12-13.md#checked-database-role-and-repeated-measurements) verified PostgreSQL target ownership. At `66b4d7943` all ten [storage contracts](../../reports/local-storage-recovery-2026-12-13.md#minio-and-versioned-rollback) passed on local MinIO with and without shared bucket versioning, and on SeaweedFS. Five local artifact workloads passed with both the library and CLI. Keep independent and installed recovery open.
- **S04 and S38.** At `683785a6f` the paired verifier checks the same signed audit tip on refresh. At `a7e668f1f` the producer refused eleven ambiguous histories. The [retained marker review](../../reports/release-n-profile-sequence-2026-12-13.md) at `f0c231adc` found a further reason to hold L01. A clean S0 preflight can coexist with archives that block T3. No retained files were opened or moved by the new preflight.
- **S05 and S16.** At `e1d536391` [migration verification](../../runbooks/release-n-lab02-install-tooling.md#migration-list-assertion-release_n_migrationspy) checks a separately supplied list digest. The reviewed patch passed both real CLI reports and ledger verification against the prior 98-entry pin. At `2dbf26dd5` and `927c74852` the [minimal capacity calculator](../../reports/release-n-minimal-sizing-2026-12-13.md) passed synthetic bounds and refusal tests. A feasible observed installation remains unproven.
- **CI.** At `fade79c63` the macOS race selection passed 117 packages, with 15 more containing no tests. At `683785a6f` all 50 selected database tests, 11 package checks, both vet configurations, 24 host runtime guards, the host path guard and strict documentation checks passed. The full-history Python run at `e1d536391` passed policy with 2,750 cases in 202 files, including 68 skips and two listed historical failures. No retry was needed.

### Deployment scope and local verification

The owner confirmed that each deployment chooses its addresses. No exact hostname is needed for local qualification. Ordinary sibling subdomains share a browser site. Keep public previews disabled pending the [dedicated domain and browser checks](../../runbooks/preview-domain.md#operator-and-human-decisions). A private suffix can change the source policy result after list updates, but does not establish operational approval. No shared login provider has been chosen. Keep local sign-in enabled.

The following loopback PostgreSQL suites ran with the Go race detector and integration tags. Counts cover top-level tests at the recorded revisions only.

| Revision | Scope | Passed | Skipped | Interpretation |
|---|---|---:|---:|---|
| `1cf24704b` | Enrollment | 84 | 0 | Local database |
| `1cf24704b` | Control plane, audit, auth, operations, installation, limits, teardown, snapshot store and observation | 507 | 14 | Excludes skipped fixtures |
| `1cf24704b` | CLI rerun | 87 | 1 | Four initial database refusals on database `test` passed on the required `shapebox_test`. The draft evidence test skipped. |
| `06f338870` | Service installation | 117 | 0 | No installed host changes |
| `01353e79e` | HTTP API | 231 | 4 | The cross-node lookup case failed at `1cf24704b` and passed after refreshing the checkpoint. Account recovery, idle, OIDC and snapshot browser fixtures skipped. This run predates the stronger other-node assertion at `064db5dc0`. |
| `42897d9d0` | HTTP API | 231 | 4 | The stronger other-node assertion passed. The same four browser fixtures skipped. |

The [mixed history test](../../../internal/nodeteardown/inventory_mixed_history_test.go) at `c8aa44135` checks seven interleaved owners. The [witness experiment](../../design/teardown-freshness.md) at `b6e8591f3` and `82791eea9` challenges both reads and rejects late responses. Upgrade replay at `c06b5346e` and `d2ad463c6` propagates cancellation and checks the deadline during replay and after validation. The tests used local keys. Independent custody, current storage and live comparisons remain open.

The host path guard failed at `c06b5346e` because the standalone observer and planner passed different DATA sources through one helper. At `f28c881d7` the helper shares only fixed system roots. The original host path guard and all 24 runtime source guards passed on a clean archive.

### Offline reviews and integration reruns

- **S03 and S08.** The [issuer history verifier](../../design/upgrade-issuer.md) at `673f7b422` and `6581e527c` reconciles consumed grants against a pinned prefix. It refuses invalid release order even for unused grants. Durable issuance remains open.
- **S16.** The [sizing calculator](../../reports/release-n-minimal-sizing-2026-12-13.md) at `a042a46fe` can check the policy, maintenance, project eligibility, slots and quota for an empty node and project. Omitted placement inputs leave that check unperformed.
- **S23 and S24.** The [managed publisher CA](../../design/managed-publisher-ca.md) at `cbb6c10de` binds the source, service credential, replay and teardown. The [LW9 review](../../reports/lw9-service-review-2026-12-13.md) at `ccb27bfbe` and `955cb5e03` verifies supplied observations. The [A8b driver](../../../scripts/lab/lw9_lab02/lw9_restore_race.py) at `02eae6405` and `2061eb1ae` checks the start receipt, original operations, grace and collection timing. No provider or fault drill ran on the installed host.
- **Verification.** Two administrator guards failed at `c06b5346e` on the new offline witness check. At `cde893ef4` the audit inventory records its read-only scope. Eight affected packages passed with the race detector. PostgreSQL integration passed 122 service installation tests and 51 selected machine tests without skips. A working-directory documentation run scanned generated lab artifacts and failed. The strict check passed with the tracked sources and documentation isolated from generated files.

### Linux verification after settlement

The [isolated Linux report](../../reports/linux-isolated-2026-12-13.md)
records six passed groups and two earlier failures. All 103 root cases
passed at `53fd1eaa0` after two test setup fixes. Across four revisions
444 distinct node-client cases passed. The host baseline and CI gate
were restored. Keep L01 and L14 held.

The clean macOS race selection at `c06b5346e` failed in audit and host
path checks. After both corrections the full selection at `f5f7b45b8`
passed 120 packages, with another 16 containing no tests. The Python
suite at `f28c881d7` exposed an initial restart classification error.
At `0168b1aa0` all 204 exercised files passed repository policy, with
2,787 tests including 68 skips and two listed failures. The follow-up
at `319865b05` also checked final observations and incomplete evidence.
See the [M1 candidate pins](../../runbooks/m1-follow-on-release-n.md#unpublished-candidate-hashes).

### Upgrade transactions and offline reviews

- S03 at `83914d86b` ran 15 selected maintenance and issuer cases three times
  with race detection on disposable PostgreSQL. All 45 passed without skips.
  The caller-owned reader saw an uncommitted cordon and stale heartbeat.
  Rolling back restored the original assessment. At `d765337ca` all four
  [storage contract cases](../../design/upgrade-issuer-storage.md) passed
  three times without skips, including two nodes racing for one administrator
  request key. These use unsigned fixture bytes. No live grant was issued.
- S12 at `cbe4577cb` rejects contradictory systemd observations in the
  [format-4 reviewer](../../reports/m1-format4-2026-12-13.md). The offline
  package passed race and vet checks. L14 still requires installed evidence.
- S27 at `28456d3d4` passed independent review and 12 focused race tests.
  The [suspend receipt check](../../reports/checkpoint-rollforward-eligibility-2026-12-13.md)
  requires an independently retained digest. Existing ownership cannot
  reconstruct it. Keep R2 and R3 held.

### Transaction contention and boot changes

At `6bebcc293` two disposable PostgreSQL runs with the race detector
passed all 21 selected maintenance, mixed ownership and issuer tests and
three upgrade fact tests three times each. No skips occurred. The
[policy lock](../../../internal/machines/upgrade_target.go) blocked a
competing revocation. When the revoker committed first, assessment waited
and refused the revoked policy. The [maintenance assessment](../../../internal/machines/upgrade_maintenance.go)
also refused a concurrent uncordon and a certificate with less than 30
minutes remaining. These internal checks issue no authorizations.

The [boot matrix](../../reports/reboot-readiness-2026-12-13.md) records
the changed-generation refusal for a stopped machine. The [LW13 runbook](../../runbooks/release-n-reboot-replay.md#r5-replay-and-refusal-checks)
now expects that refusal and includes every held owner in inventory.
S12, S16, S26 and S29 are verified for their recorded source and fixture
results. L07, L08N, L13 and L14 remain held. S04 at `23130ddc8` checks
both witness deadlines and S08 at `4e0c6070a` bounds observations by
installation and attempt times. Neither check establishes live settlement.

### Schema 99 and retained evidence

[Migration and restore verification](../../reports/upgrade-storage-2026-12-13.md)
records the new schema, role checks and the separate failed inventory test.
The [offline G-R1 composer](../../design/reboot-request.md) at `49960a309`
rejects directory aliases. The [R4 parser](../../reports/m1-format4-2026-12-13.md)
at `0ebfb5295` also rejects impossible PIDs and signal values. Neither
tool acquires installed evidence. The 98-entry installation pins continue
to identify the older build only.

### Schema 100 and private issuance

The [100-entry ledger](../../reports/upgrade-storage-2026-12-13.md) at
`0b4837966` passed all 100 migration cases. The list digest is
`d5000b8e81c93612168dc9c39dcffea4b7ef88b1c4189fa2381050ba0899a86e`.
The [partial index measurement](../../reports/upgrade-expiry-plan-2026-12-13.md)
at `e1aefa7fc` reduced candidate buffer hits from 2,762 to 2 on synthetic
data. The [shared migration lock](../../../migrations/verify.go) at
`102d05460` protects the schema and floor check inside issuance.

S03 and S08 now cover [private class (ii) issuance](../../design/upgrade-issuer-storage.md).
The first composed test supplied an invalid operator ID. After `c4e4a7e80`
corrected the fixture, the wire and composed PostgreSQL tests each passed
three race runs at `c9335d13a`. They exercise concurrent matching requests,
a held audit lock, changed inputs, stale checkpoints and retries without
the archive. Expiry and invalidation preserve the signed bytes. These tests
use disposable credentials and simulated independent evidence. The
[genesis check](../../../internal/serviceinstall/upgrade_genesis.go) at
`df4a4d8fc` passed 22 fixture cases. It cannot register a live installation.
S04 at `c9d7b0188` requires two fresh challenges for ordinary assignments in
the [locked preview](../../design/teardown-freshness.md). No installed
teardown, upgrade or gate decision follows from these checks.

### First grants, restoration and witness replies

The [issuer results](../../reports/upgrade-storage-2026-12-13.md#first-issuance-and-delayed-audit-checks)
cover 69 passing PostgreSQL test executions at `4a4a87b02`, including a
first-grant race and audit expiry. At `af851aabf` both vet configurations,
24 host runtime guards and the host path guard passed on macOS. The earlier
broad race selection at `081af9dc9` passed 122 packages and failed four
documentation citations. `60d361254` remapped those references. A further
tracker insertion shifted three register citations. `659b7ba66` restored
their positions and the strict documentation suite passed.

S04 at `f86a8dd99` pinned local evidence before callbacks after two
regressions reproduced acceptance of replaced data. The [assignment responder](../../../internal/machines/teardown_assignment_witness.go)
at `983901d57` and [upgrade responder](../../../internal/serviceinstall/upgrade_issuer_responder.go)
at `3cd7a5c9d` check independent observations around signing with test keys.
The [completion comparison](../../design/upgrade-report.md) at `cca233244`
checks one fixture against its journal. Live witnesses, report attribution,
restored authority and installed acceptance remain open.

At 22:05 UTC on 13 December a new six-zone hourly catalog check found low
Paris stock for an EPYC 8024P at €0.37 per hour and a 7313P at €0.667 per
hour. The API validated Ubuntu 24.04 on one disk of the 8024P offer with
no setup fee. This was an availability check only. No rental or physical
qualification follows from a listing.

### Linux report comparison and protected restore

The [locked report review](../../design/upgrade-report.md#acceptance-coverage)
at `f63a27602` rejects journal replacement even after the initial two
walks. The first container attempt could not mount a macOS temporary path.
A read-only binary mount under the workspace resolved the fixture issue.
The tests ran in a disposable Linux arm64 container without network access.
They did not touch the retained lab installation. The separate
[audit verifier](../../../internal/audit/verify.go) at `4826d281d` passed
21 selected PostgreSQL runs after rejecting malformed and oversized
offline details. Its historical hash vectors were unchanged.

[Restore reconciliation](../../design/upgrade-issuer-storage.md) now
compares the registered installation set under one snapshot and checks
the protected restore receipt. All five selected tests passed three times
at `2ba2837aa`. At `21292972d` seven tests passed three times, including
orphaned records and row-level security. This read-only comparison grants
no permission to resume issuance. Independent custody and installation
observations are still required.

### Installer lock lifetime and assignment history

At `4a4a87b02` the clean macOS race selection passed 123 packages.
The selection excludes hostruntime, checkpoint, nodeclient and the
Linux-only nested mount case. At `f118208e5` both vet configurations,
24 host runtime guards and the host path guard passed on macOS.
These runs do not replace the required Linux jobs.

The [first installation lease](../../design/upgrade-issuer.md#first-installation-and-lock-lifetime)
at `2e6da6a9d` and `e70554327` preserves the installation lock through
the transaction. Nine signed history and issuance runs passed. At
`64a784ac0` all 23 selected PostgreSQL cases passed three times including
audit waits crossing each of the grant, observation and certificate limits.
At `c41d179b4` six Linux arm64 tests passed three times in a disposable
container. The [restore check](../../design/upgrade-issuer-storage.md#restore-inventory-verification)
at `3b3283ffe` moved the migration prefix into the inventory snapshot
after a concurrent drift regression. Independent live authority remains open.

The [assignment review](../../design/teardown-freshness.md) at `a98ac16cb`
passed six PostgreSQL test executions and 66 subtests under a restricted
reader, including permission loss, schema substitution, elapsed deadlines
and row-level security. At `f118208e5` signed inventory, checkpoint and
mixed snapshot scenarios passed 12 executions. All used disposable
databases. No installed request, revocation or teardown occurred.

### Remote delivery, cleanup and CI evidence

At `acb7a019d` the [isolated OpenSSH test](../../reports/release-n-ssh-loopback-2026-12-14.md)
passed 30 cases including a 33,554,449-byte transfer, interruption at
4 MiB, retry, peer checks and preservation of an existing destination.
A test-only receiver ran inside the container. TST-022 needs the remote
workflow and exact harness verification before launch.

For LAB-04, the failed command in the three historical cleanup paths
was `node network-recover`. Its precise refusal remains unknown. At
`0a66325cb` the [fixture](../../../scripts/lab/managed_forwarding_reboot.py)
records the command, exit status and a fixed refusal category without
copying command arguments or raw output. All 31 selected forwarding,
desktop and oneshot tests passed. The [e604 archive](../../retained-e604-archive-recovery.md#actual-lab-recovery)
removed nine installation entries from active paths and preserved runtime
data and the schema. It does not prove accounting release. The
[d03d cleanup](../../reports/retained-d03-peer-cleanup-2026-11-17.md) and
[13345 review](../../reports/retained-installation-review-2026-12-13.md)
cover different retained owners. LAB-03 and LAB-04 remain open.
Do not start lab01 or attempt automatic removal.

The [repository setting check](../../ci.md#enabling-required-checks-and-branch-protection-human-step)
confirmed private reporting and external workflow approval. Neither base
branch required checks or had protection during that review.
A separate owner-authorized change on 14 December at 20:41:12 UTC
enabled ruleset `29519131`. Both branches returned the required rules.
The [G2 review evidence](../../ci.md#integration-review-still-open)
remains outstanding for GOV-01.
At `f63e7b358` the clean Linux arm64 selection passed 48 test executions
and the portable race selection passed 159. The Linux amd64 service
installer compiled and passed vet. These were isolated checks only.

### Offline review on 14 December

- **S03 and S08.** At `2c21d3df7` the [proposal review](../../design/node-service-upgrade.md#offline-review-before-intent)
  passed 51 Linux arm64 and 162 portable race-test executions across the
  selected packages. The Linux lock fixture at `23472cc85` passed eight
  cases after releasing the fixture's initial lock. At `0f04748f0` ten
  Linux cases passed three times, including expiry during the final walk
  and identical-byte receipt replacement. No apply or recovery was run.
- **S04.** At `28dee6411` both signed inventory reads checked the schema
  and all 32 required tables. The PostgreSQL selection passed 21 times.
  The qualification guard recognizes that lock list at `9f138a628`.
  At `99b738784` the locked preview checks a separately retained assignment
  checkpoint across both challenges and local walks. Three race-test runs
  passed for both packages. Installed checkpoint custody and L14 remain open.
- **S06.** The [network launcher](../../runbooks/network-checkpoint-witness-controller.md)
  at `4a0299bf9` requires the exact pinned inventory before import and after
  execution. All 63 selected Linux cases passed. Interrupted staging blocked
  import and a fresh retry succeeded. TST-022 still needs remote validation.
- **S39.** The [Linux helper report](../../reports/tst-005-helper-2026-12-14.md)
  records 45 selected passes with a UID 0 peer and three non-root controls.
  Nine failures reproduced with the wrong peer UID. See the [subsequent pinned fixture verification](#lab-tooling-and-kernel-clone-verification).
- **S11 and S21.** Each installation selects its own sign-in provider
  and dashboard address. Sibling subdomains share a browser site.
  Keep public previews disabled for that combination. Local sign-in
  remains available to operators. No hosted name
  or identity provider becomes a project default.

### Locked review and transport follow-up

- At `b62cf50bf` both vet selections, all 24 runtime source guards and
  the host path guard passed. The checks first identified an unclassified
  installation lock and two release catalog paths. The review classified
  the DATA lock and added component validation before joining filenames.
- At `79d95bc2c` the selected Linux arm64 tests passed 54 times and
  the portable race selection passed 171 times. At `33210d111` eight
  [catalog and proposal scenarios](../../../internal/serviceinstall/upgrade_catalog_review_linux_test.go)
  passed three times with disposable signed archives and synthetic witnesses.
- The [checkpoint reader](../../../internal/nodeteardown/inventory_checkpoint_linux.go)
  at `fb088bea5` and [locked planner test](../../../internal/nodeteardown/inventory_checkpoint_review_linux_test.go)
  at `70b4f9626` exercise mixed owners, retained evidence and real DATA
  exclusion. The installed comparator still rejects the synthetic root.
- The [SSH follow-up](../../reports/release-n-ssh-loopback-2026-12-14.md)
  at `cdce9a6c5` passed 45 isolated cases. The actual launcher inventory
  check refused changed or stale inputs. A lost acknowledgement after
  publication left the destination intact and stopped the client.
  No deployed target or external witness participated.
- At `d597f74d8` the [retained archive and journal checks](../../design/retained-teardown-chain.md#read-only-linux-evidence)
  passed alongside the checkpoint tests in 42 top-level Linux arm64
  executions. Linux amd64 compilation and vet passed. The first container
  lacked the reboot contract fixture. Mounting the checked-in test data
  read-only restored the real locked planner test. L01 and L14 stay held.
- The wider macOS race selection at `23472cc85` passed 122 packages
  and failed two source checks. At `8ca027af1` the outbox guard pins the
  exact teardown query, schema check and lock list. At `0a126a507` the
  helper child environment guard includes both recovery subprocesses.
  Focused race tests passed for both corrections.

### Independent evidence and deployment checks

- **S04.** At `c88eb0ba0` the [combined PostgreSQL review](../../design/teardown-freshness.md)
  passed six top-level executions with 96 subtest passes over three runs.
  Two independent pools, four witness challenges and unchanged external
  scope are required. The [original verification fixture](../../design/retained-teardown-chain.md#read-only-linux-evidence)
  at `fc0434b1f` exercised reused paths. No prior lab evidence was adopted.
- **S08.** At `9c3d1e1c9` all 55 selected Linux arm64 tests passed
  three times. Every one of the 13 [interruption prefixes](../../design/upgrade-interruption-review.md)
  requires retained issuance. Removing that check in a disposable copy
  failed all 13 cases. Recovery actions and installed proof remain open.
- **S21.** At `251ee3c82` the [new offline diagnostic](../../runbooks/preview-domain.md#check-two-proposed-origins-offline)
  accepted distinct sites and refused sibling subdomains. The CLI,
  configuration and origin test selections passed three race runs.
  DNS, ownership, certificates and browser qualification remain open.
- **S39.** The [Linux guard run](../../reports/s39-linux-guards-2026-12-14.md)
  at `6f46ae269` passed 62 runtime tests, the host path guard and ten
  targeted unit checks. One privileged kernel test skipped. The Linux
  result covers 39 additional runtime selections beyond macOS.

### Local storage and recovery checks

- **S23.** The [MinIO drill](../../reports/s23-minio-bucket-protection-2026-12-14.md)
  checked prefix exclusions and governance retention. At `f86c09e3a`
  ambiguous lock settings fail closed. At `1e5bbd80b` seven Linux metric
  cases passed three times with independent versioning admission.
  [Resumed collection](../../operator/publications.md) at `8f7ea6c9d`
  checks the protector list and saved marks again before deletion.
- **S32.** The [sealed copy drill](../../reports/scheduled-copy-2026-12-14.md)
  verified recovery after pruning and an interrupted transfer. At `156f1ada3`
  clock rollback can no longer carry a future success into the next run.
  L11 and L12 still require installed evidence.
- **S33.** The [CA rotation review](../../design/authority-key-rotation.md)
  at `c1639cc00` reproduced an inode change even after unstage restored the
  original bytes. At `6a512d97a` three Linux tests passed three times for
  private comparison of installation and rotation receipts. No installed
  replay, adoption or teardown was authorized.
- **S39.** The clean macOS race rerun at `6f46ae269` passed 124 packages
  after the two guard fixes. It excluded hostruntime, checkpoint, nodeclient
  and the nested mount case. Linux verification is tracked separately.

### Interruption and monitoring evidence

- **S14.** Five PostgreSQL tests passed three times at `91c35ac09`.
  [Two simulated nodes](../../reports/lnx17-interrupted-placement-2026-12-14.md)
  could move a request before commit. Neither a lost acknowledgement nor
  a late observation allowed a committed assignment to move. L18 remains open.
- **S24.** The [interrupted collection drill](../../reports/s24-minio-interrupted-collection-2026-12-14.md)
  reproduced a deletion after a pinned manifest changed under the same name.
  At `8f7ea6c9d` all 11 local MinIO contracts passed. Rechecking an interrupted
  window can cost up to 1,024 additional reads. Keep the foreign writer
  fence and require installed reassignment and accounting evidence.
- **S32 and S34.** At `156f1ada3` the six PostgreSQL schedule executions
  passed again. Default and integration vet, 24 macOS runtime guards and the
  host path guard passed. At `3123f0047` an unreadable monitored filesystem
  raises a warning. At `a42ac3bc2` a [clock warning](../../runbooks/alerts.md#shapeboxbackupclockskew)
  covers stale textfiles even if the backup scheduler stops. Prometheus
  2.55.1 and 3.7.3 checked all 59 rules and passed all three fixture files
  in network-isolated containers. Installed delivery remains open.
- **S35.** Before `cf7ee82a6` [combined reports](../../runbooks/soak.md#several-harness-processes)
  passed when the first tenant drained before the third started, or when
  one tenant supplied all canary and browser evidence. Both regressions
  now fail the report. Three race runs passed for the soak package, CLI
  and resilience drill package. A positive overlap is only a minimum
  validity check. No installed 72-hour run or fault approval is implied.

### Checkpoint faults and release verification

- **S25.** At `ae6a52d83` the [retry drill](../../reports/ckp03-retry-faults-2026-12-14.md)
  recorded no violations across 245 modeled power-loss states, 99 I/O
  injections, 1,264 recovery states and ten child-process deaths. Actual
  power loss, installed helper and VMM interruption remain untested here.
- **S34.** At `d8bc4bb68` both pinned Prometheus versions passed the
  [expanded filesystem fixtures](../../reports/s34-filesystem-alerts-2026-12-14.md)
  from a clean archive. The capacity thresholds still need real host data.
- **S09.** At `4d0fc649d` the [signed inventory verifier](../../../internal/release/sbom.go)
  rejected seven previously accepted ambiguous SPDX documents. Tests
  covered duplicate fields, escaped names, case, UTF-8 and conflicting
  relationship identifiers. Verification and extraction both refused
  each document and published nothing. Both release packages passed
  three race runs. Guest and kernel coverage and signing custody remain open.

### Release and audit verification

- **S02 and S09.** The [paired format 4 build](../../reports/format4-rebuild-2026-12-14.md)
  at `4d0fc649d` matched all four output digests and the pinned offline
  check. It predates the audit and gateway changes below. The separate
  [guest inventory](../../reports/rel12-guest-inventory-2026-12-14.md)
  at `cc3f43679` reconciles 126 historical package records. It cannot
  authenticate missing binaries or qualify the rebuilt candidate.
- **S37.** Three [regression cases](../../../internal/audit/audit_test.go)
  failed before `92014d95a`. Reusing the caller's row buffer could reject
  a valid chain or change the previously accepted hash before the next
  link or head check. The [verifier](../../../internal/audit/verify.go)
  now retains its computed digest. The audit package passed three race
  runs. On disposable PostgreSQL 16 three race runs each passed
  `TestVerifyDetectsDatabaseTampering`, `TestVerifyDocumentedLimits`
  and `TestVerifyReadOnlyRole` with 21 passing tamper subtests. The
  cluster stopped after verification. The receipt is still unanchored.
- **S39.** The [Linux report](../../reports/s39-linux-guards-2026-12-14.md)
  records 132 passing packages and 23 without tests at `4e575142c`.
  The nodeclient suite at `f9ca39ff0` passed 446 top-level tests.
  See the report for conditional skips and the additional fixtures.
  The paired published-store check at `9479f1a8b` exercises both the
  legacy refusal and a current successful profile.

### Session, operation and retained history checks

- **S20.** The [gateway tests](../../reports/s20-membership-revocation-2026-12-14.md)
  at `032ed1285` closed idle desktop and terminal WebSockets when membership
  ended. The account remained signed in and further tickets were refused.
  The route matrix passed 6,680 cases, including 1,745 project isolation
  cases. Simulated endpoints leave BRW-16 open for L03.
- **S21.** At `c0c84e034` the [offline command](../../runbooks/preview-domain.md#check-two-proposed-origins-offline)
  distinguishes a shared browser site, nested hosts, public suffixes and
  malformed origins. Policy, configuration, gateway and CLI selections
  passed three race runs. The compiled command refused sibling subdomains
  and accepted an unrelated pair. No deployment address is required by default.
- **S42.** All 282 Node tests passed at `6f7c156d2` before the new client
  changes. At `325c346bc` and `cb8be85de` the [CLI and dashboard](../../reports/s42-machine-replay-2026-12-14.md)
  check stop and delete reply identity before following an operation. The
  report distinguishes CLI restart recovery from dashboard session retry.
- **S04.** At `3ed5c6257` the [retained history responder](../../design/retained-teardown-chain.md)
  requires the independent current history before and after signing.
  Three portable race runs passed, as did 48 selected Linux top-level
  executions over three runs. Linux amd64 compile and vet passed.
  This remains a private fixture without a live independent publisher.

### Additional local qualification

- **S20 and S21.** At `ef398b8b0` the [upload test](../../reports/s20-membership-revocation-2026-12-14.md)
  stopped after 64 KiB without committing the upload. Preview access
  after removal failed before another attachment. At `52f6617e6` the
  [TLS renewal check](../../runbooks/preview-domain.md#local-renewal-check)
  verified both generated route names against a private root and refused
  a mismatched key. L03 and L17 remain open.
- **S31.** Three clock cases passed incorrectly before `43690a7c3`.
  Missing, reversed or overflowing readings now fail the cycle and
  preserve cleanup. At `bff94cc19` the [receipt tests](../../reports/m0-10-checkpoint-identity-2026-12-14.md)
  verified the links across 100 simulated cycles. L15 remains held.
- **S39.** The [checkpoint suite](../../reports/s39-linux-guards-2026-12-14.md)
  passed 127 top-level tests at `032ed1285`. It covered 953 modeled power-loss
  states and 384 injected I/O errors. Both [storage-full runs](../../reports/s39-linux-storage-full-2026-12-14.md)
  passed with isolated 128 MiB data volumes. Neither result qualifies a
  physical host or the selected deployment provider.
- **S42.** At `43690a7c3` the Node suite passed 288 tests in 20 files
  after the [additional client checks](../../reports/s42-machine-replay-2026-12-14.md).
  The earlier Python 3.12 run at `4c2297721` met the CI baseline with
  2,799 tests, 72 skips and two expected failures in frozen M3 and M5
  installation tests. There were no retries.

### Storage signals, access and CI

- **S23.** At `0b5999ac2` and `6929a6c6c` an explicit PUT response of
  HTTP 507 produces a [redacted node warning](../../runbooks/alerts.md#object-store-capacity-during-publication)
  when readback cannot establish success. Both SDK 507 cases returned
  generic errors before the change. Three race runs passed for the store
  and publication packages. On Linux ARM64 50 node-agent and 63 publication
  tests passed. A child-only entry ran through its parent. The earlier
  [SeaweedFS drill](../../reports/s39-linux-storage-full-2026-12-14.md)
  returned HTTP 500, which remains ambiguous. The control plane has no
  dedicated signal and provider qualification remains open.
- **S11.** At `e93e77efb` three race runs covered [local recovery and
  role changes](../../design/identity-access-matrix.md). The same account
  lost desktop control but retained viewer access after demotion. No
  operator login service was configured.
- **S39.** At `d6f613895` and `fa445f816` the documentation checks
  distinguish ignored working copies from tracked exports. A shared
  checkout had timed out after ten minutes. The full checks passed
  after scoping generated directories and retaining configured checkout
  trust. Archives still receive a complete scan. The frozen M3 and M5
  input digests matched their runbooks.

### Integrated build and interruption tests

- **S09 and S39.** The [second pair of builds](../../reports/format4-rebuild-2026-12-14.md#integrated-rebuild-and-local-staging)
  agreed at `d7c595d4f`, including the SPDX subject checks in `aff3661d1`.
  Six files passed local staging, overwrite refusal and offline verification.
  Both vet configurations, 24 runtime guards and the host path guard passed.
  This was a disposable signing exercise with no installed upgrade.
- **S03, S04 and S08.** [Upgrade replay](../../reports/upgrade-witness-retry-2026-12-14.md)
  covered witness outage and authority loss at `f66e277de`. The
  [retained history test](../../design/retained-teardown-chain.md#interrupted-publication-on-disposable-postgresql)
  at `4c81c3fca` exercised contention, rollback and lost acknowledgement
  in two PostgreSQL sessions. A busy row during signing prevented a reply.
  Neither test supplies a live issuer or the missing original lab history.
- **S15 and S39.** The [LW6 collector](../../runbooks/lw6-hostile-guest-network.md)
  rejected eight previously accepted malformed observations at `c60f17c1f`.
  The [LW18 inventory](../../runbooks/lw18-preinstall-inventory.md) at
  `62972e44b` checks for capture drift. The 59 payload and pin cases and
  ten inventory cases passed with Python 3.9 and 3.12. Kernel-specific
  UDP observations remain pending under the approved N2 policy.
- **S31.** The [Android evidence tests](../../reports/m0-10-checkpoint-identity-2026-12-14.md)
  at `d7c595d4f` refused eleven additional mismatched resume or cleanup
  records. The [fork checks](../../runbooks/android-managed-acceptance.md#snapshot-identity-and-cleanup) at `3030a0927` also bind both disk descriptions
  and cleanup to the admitted capture. Installed Android remains open.
- **S32 and S35.** [Scheduled backup](../../reports/scheduled-copy-2026-12-14.md)
  tests covered out-of-range dates at `2e7ec450e` and database rename at
  `6a64a7267`. The [soak checks](../../runbooks/soak.md) at `0c6bbba01`
  require each tenant to demonstrate its own workload and configured
  stream traffic. Independent restore and an uninterrupted soak remain open.
- **S42.** All 289 tests across 20 Node files passed at `c0fd25e40`.
  The [authorization checks](../../reports/s42-machine-replay-2026-12-14.md)
  covered a cached collector reassignment after demotion and delayed
  recovery responses arriving after dashboard privileges changed.

## Database and checkpoint checks

- **S09, S36 and S39.** The [schema 101 rehearsal](../../reports/format4-rebuild-2026-12-14.md)
  and [staging checks](../../reports/release-n-staging-upgrade-check-2026-12-14.md)
  exercise both slow migrations. At `4ebb89c37`, 102 migration and 96
  recovery tests passed on PostgreSQL 16.16. [Runtime event pruning](../../reports/outbox-retention-2026-12-14.md)
  preserves the newest revision per operation. D-06 remains open.
- **S12 and S33.** [Node rotation](../../reports/s12-node-rotation-2026-12-14.md)
  exercised lost acknowledgements and restart with a real client and mTLS
  handler. [CA cutover](../../design/authority-key-rotation.md) refuses
  conflicting role aliases until a fresh report resolves them.
- **S14, S22–S24, S26 and S28.** The [runtime](../../reports/lnx17-interrupted-placement-2026-12-14.md#runtime-observation-retries),
  [snapshot](../../reports/s22-s24-snapshot-release-2026-12-14.md),
  [checkpoint](../../reports/s26-checkpoint-commit-2026-12-14.md) and
  [keepalive](../../idle-wake-orchestration.md#keepalive-confirmation-and-retry)
  checks distinguish rollback from a lost commit response. The fixtures
  use disposable databases. Installed interruption drills remain open.
- **S27 and S31.** [Offline checkpoint tests](../../reports/checkpoint-publication-2026-12-14.md)
  passed with synthetic memory and protected MinIO versions at `40d540883`.
  [Android restore evidence](../../runbooks/android-managed-acceptance.md#snapshot-identity-and-cleanup)
  must match the admitted snapshot at `53ec03f01`. Neither result
  qualifies a guest for transfer or substitutes for an Android device.

## Source ownership and transfer evidence

**S27 remains open.** Revision `189a84ee2` includes the checks below.
The [local resume controls](../../reports/s27-local-resume-2026-12-14.md)
confirmed that a revoked node can still use an existing bucket credential.
The [owner decision](#remote-suspend-decision) requires encryption before any real guest memory upload.

On macOS ARM64, Go 1.27.3 with the race detector, private PostgreSQL
16.16 and loopback MinIO passed 49 top-level checkpoint publication tests
at `189a84ee2` in 20.283 seconds. At `8851b796e` all 55 passed in 20.566
seconds, including [marker races](../../reports/checkpoint-marker-races-2026-12-14.md)
and [upload consistency](../../reports/s27-upload-consistency-2026-12-14.md).
Neither run skipped tests. The [grant inventory](../../reports/checkpoint-transfer-grants-2026-12-14.md)
checks result types, leaving behavioral enforcement open.

| Capability | Evidence and limits |
| --- | --- |
| Source export | [Request identity and range](../../reports/checkpoint-export-requests-2026-12-14.md), [owner lock and holds](../../reports/checkpoint-export-hold-2026-12-14.md), [quota and staging](../../reports/checkpoint-upload-accounting-2026-12-14.md). No grant registration or upload worker. |
| Durable storage | [MinIO and scratch recovery](../../reports/checkpoint-publication-2026-12-14.md) and [28 interruption points](../../reports/s27-publication-crash-2026-12-14.md). The fixture uses synthetic memory. |
| Placement | [Linux observations](../../reports/s27-linux-platform-2026-12-14.md) and [reciprocal canary evidence](../../reports/checkpoint-class-qualification-2026-12-14.md). No live class qualification. |
| Fencing | [Local relinquishment](../../reports/checkpoint-relinquish-2026-12-14.md), [source evidence](../../reports/checkpoint-fence-evidence-2026-12-14.md) and [observation races](../../reports/checkpoint-fence-tripwires-2026-12-14.md). Operator evidence and authenticated issuance remain external. |
| Recovery | [Reboot refusals](../../reports/checkpoint-transfer-inventory-2026-12-14.md) preserve unfamiliar records. The [schema 101 review](../../reports/checkpoint-transfer-fence-inventory-2026-12-14.md) found 54 initial tables and 26 more candidates. The transfer trigger and import remain open. |

**S03, S04 and S08.** [Upgrade review](../../reports/upgrade-data-lock-2026-12-14.md)
requires the original exclusive lock. The [teardown witness](../../design/retained-teardown-chain.md#interrupted-publication-on-disposable-postgresql)
rechecks its independent head after comparison. Neither change repairs
missing original lab evidence.

**S28 and S36.** [Queued idle actions](../../reports/idle-wake-authority-2026-12-14.md)
recheck session expiry after lock waits. [Concurrent retention tests](../../reports/outbox-retention-2026-12-14.md#concurrent-writes-and-replay)
preserved all 33 runtime receipts. The production retention window is unset.

**S09 and S39.** The [paired drain test](../../reports/s39-paired-drain-guard-2026-12-14.md)
preserves historical service names. The clean macOS race selection at
`27c41cf0b` passed 125 packages. It excludes hostruntime, checkpoint,
nodeclient and the nested mount case. The separate Linux checkpoint run
at `1faf90fe4` passed 137 top-level tests with two child-only skips.
At `303ec35f6`, all 289 Node tests passed. Python CI at `34775b800`
accepted 205 files with 2,805 tests including 72 skips and two listed
historical installer failures. The [local build](../../reports/format4-rebuild-2026-12-14.md#source-ownership-build)
and follow-up validations use separate source revisions.

## Source collection and placement

On 14 December the [S24 sweep regression](../../reports/s24-sweep-consistency-2026-12-14.md)
confirmed that a storage listing can omit a readable protector. Sweep now
retains data on contradictions and checks the final retry window.

The [schema 102 rehearsal](../../reports/checkpoint-machine-placement-2026-12-14.md)
closed the in-place node change at the database boundary. The design now
tracks 31 placement reads. The transfer admission matrix remains open.
At `7f30137e7`, all 96 PostgreSQL recovery tests passed under the race
detector in 134.601 seconds with no skips.

[S27 collection](../../reports/checkpoint-release-2026-12-14.md) and
[import identity](../../reports/checkpoint-import-identity-2026-12-14.md)
cover separate checks on synthetic fixtures. A local collection receipt
alone cannot authorize a return or release a machine reservation. The
installed candidate, hardware holds and milestone decisions are unchanged.

## Admission and runtime checks

The [admission retry](../../reports/s14-admission-commit-2026-12-14.md)
and [local snapshot](../../reports/s22-snapshot-backing-2026-12-14.md)
fixtures verify uncertain commits and lost accounting under schema 102.
[Terminal activity](../../reports/terminal-idle-accounting-2026-12-14.md)
closed CKP-27 after 87 passing runs and two deliberate regressions.
[Exit observations](../../reports/node-exit-observations-2026-12-14.md)
passed on a simulated node. OPS-10 remains open. The
[import replay tests](../../reports/checkpoint-import-identity-2026-12-14.md)
exercise scratch writer death while the parent retains the lock.

These are local qualifications. No service upgrade or new installed run
took place. The number of formally accepted gates remains zero.

## Release, teardown and restore checks

The [schema 102 build](../../reports/format4-rebuild-2026-12-14.md#schema-102-build)
at `d86372617` passed two builds, bootstrap, staging and fresh PostgreSQL
migration checks. The [checkpoint exit regression](../../reports/checkpoint-exit-proof-2026-12-14.md)
is included. The initial Linux checkpoint run at `4522c493f` failed the
reader method inventory. The rebuild adds both owner-only collection
methods to the source checks and negative compilation test.

Later changes are separate from that build.

- [Assignment freshness](../../design/teardown-freshness.md#scope-refresh-and-complete-history-limits)
  now covers an append during the final scope read. At `e6d3a53cc`,
  both PostgreSQL tests passed three times under race with no skips.
- [Upgrade inputs](../../reports/upgrade-issuer-inputs-2026-12-14.md)
  reject impossible lifetimes before witness signing.
- [Local snapshot recovery](../../reports/s22-manifest-recovery-2026-12-14.md)
  isolates broken manifests. All 290 Node tests in 20 files passed at
  `4ffe42cab`. [Publication restore](../../reports/s23-publication-restore-recovery-2026-12-14.md)
  later added missing boot prerequisites and uncertain report tests.
- [Parent capacity](../../reports/s39-parent-capacity-rechecks-2026-12-14.md)
  now has 27 local tests, including the interrupted short-job coordinator.
  Installed integration, the L01 marker reconciliation and L07 remain open.

## Integrated local verification

At `d86372617` the [Linux checkpoint rerun](../../reports/checkpoint-release-2026-12-14.md#linux-package-rerun)
passed in 611.136 seconds. At `214c864d0` the clean macOS ARM64 race
run passed 125 packages. It excluded hostruntime, checkpoint, nodeclient
and the nested mount case. These checks cover separate candidates.

The [retained mount](../../reports/retained-archive-mounts-2026-12-14.md)
and [journal summary](../../reports/s34-checkpoint-journal-summary-2026-12-14.md)
checks preserve the installation hold. Local [stream replay](../../reports/s36-outbox-stream-2026-12-14.md)
passed during competing prunes. Cleanup remains off by default.
The [soak and outage fixtures](../../reports/s35-soak-evidence-2026-12-14.md)
now require verification during each tenant's steady interval and at least
five minutes offline for power loss. Installed evidence is outstanding.

At `a0b472df0`, both vet configurations, 24 runtime source guards,
the host-path inventory and all 291 Node tests across 20 files passed.
The [reboot graph checks](../../reports/reboot-qualification-pool-2026-12-14.md)
and [backup retention checks](../../reports/s32-retention-records-2026-12-14.md)
now reject inconsistent histories. The [pressure measurement command](../../reports/s39-parent-capacity-rechecks-2026-12-14.md)
has synthetic coverage only. At `0c8ed8233`, all 61 checkpoint publication
checks passed including [scratch staging and seal](../../reports/checkpoint-import-identity-2026-12-14.md#scratch-staging-and-seal).
No new installed or production capability is enabled.

## Standalone setup and recovery

Each installation chooses its own sign-in and domains. The [local
administrator test](../../reports/s11-local-administrator-2026-12-14.md)
verified first setup, login, owner access and logout over loopback HTTPS.
[Migration preflight](../../reports/s10-installation-migration-preflight-2026-12-14.md)
ran on a temporary database. [Preview diagnostics](../../runbooks/preview-domain.md#check-an-installations-configuration-offline)
explain the separate browser site requirement. No public preview or DNS
change was made.

- [File upload](../../reports/s19-upload-interruption-2026-12-14.md)
  now stops on a source error at a chunk boundary.
- [Original verification](../../design/retained-teardown-chain.md#original-verification-under-the-data-lock)
  checks the archive after service probes and rejects failed retry receipts.
- [Checkpoint progress](../../reports/checkpoint-import-identity-2026-12-14.md#independent-progress-on-postgresql)
  survived lost replies in a disposable database. The [writer review](../../reports/checkpoint-transfer-writers-2026-12-14.md)
  counted 422 sites. Production transfer remains disabled.

## Local integration results

The [collection status build](../../reports/format4-rebuild-2026-12-14.md#collection-status-build)
at `d7b606a48` passed default and integration vet, 24 hostruntime source
guards and the host-path inventory. The [Linux test guide](../../testing/hostruntime-test-environment.md)
explains the PID 1 fixture requirement. Separate clean runs passed 293
Node tests at `6ef1ee7d2` and the Python 3.12 CI policy at `ac4ac6377`.
The latter counted 2,844 tests across 208 files, 72 skips and two listed
pre-R8 installer failures in the frozen M3 and M5 records. Eight files
were archived or outside the unittest runner. There were no retries.

- [Collection status and rehash](../../reports/reboot-collection-status-2026-12-14.md)
  cover uncertain commits and replay. Measure the [hash budget](../../reports/reboot-collection-hashing-budget-2026-12-14.md)
  before installed deletion. [Transfer pruning](../../reports/checkpoint-transfer-prune-2026-12-14.md)
  used scratch tables only.
- [Two-cluster recovery](../../reports/s32-two-cluster-recovery-2026-12-14.md)
  and the [sealed restore](../../reports/s32-sealed-metadata-2026-12-14.md)
  exercised temporary databases. The latter restored 40,609 rows after
  source removal. [Managed CA delivery](../../reports/s24-managed-ca-2026-12-14.md)
  used a simulated Linux service mount and loopback TLS.
- [Observability](../../reports/s34-alert-inventory-2026-12-14.md) covered
  104 panels and 60 alerts. [Soak inputs](../../reports/s35-soak-evidence-2026-12-14.md)
  now compare storage claims and require inventories across all tenants.
  [Android](../../reports/m0-10-checkpoint-identity-2026-12-14.md#cycle-completion-and-input-continuity)
  and [cold recovery](../../reports/s42-cold-recovery-2026-12-14.md)
  have local evidence only.
- [Signed history reads](../../design/retained-teardown-chain.md#authenticating-the-independent-history)
  ran after this build. They cannot reconstruct missing original observations
  for the retained lab markers. The installation hold remains.

The [holder inventory](../../reports/s24-holder-inventory-2026-12-14.md)
now supports continuation. The [file-transfer tests](../../reports/s19-transfer-completion-2026-12-14.md)
cover lost cleanup replies and receipt validation. [Fleet cleanup](../../reports/s36-outbox-fleet-2026-12-14.md)
recovered 257 events after rollback. [Publisher recovery](../../design/retained-teardown-chain.md#recovering-an-interrupted-publisher-append)
used local stores. No provider, installation or authority decision changed.

## Integrated regression checks

At `d7b606a48` the clean macOS ARM64 race suite passed 126 packages,
excluding hostruntime, checkpoint, nodeclient and the nested mount case.
The previous run at `6ef1ee7d2` had a stale administrator audit classification
corrected in `2d4fca4da`. The updated holder read passed the focused audit
guard at `b1e323f02`.

On disposable PostgreSQL 16.16 with the race detector, the machines
package at `a0b472df0` passed 686 top-level tests in 2,085.567 seconds.
The independent restore and private drill entry skipped in that run.
See the [separate restore](../../reports/s32-two-cluster-recovery-2026-12-14.md).
The HTTP package failed its positive snapshot delivery fixture, repaired
by `2dbb1148e`. At `33486b66f` the remaining failure was a partial stream
expectation, corrected in `7d1a21e65`. The complete HTTP package at
`b1e323f02` passed 238 top-level tests in 442.494 seconds. Four opt-in
browser fixture entries skipped for account recovery, idle, OIDC and
snapshot recovery. The wrapper returned nonzero on any skip. Both
package results refer to the Go test output, without browser credit.

The [compressed S3 engine](../../reports/s23-engine-memory-2026-12-14.md)
passed 72 local processes. [Canceled collection](../../reports/s24-canceled-sweep-reassignment-2026-12-14.md)
and [exec retirement](../../reports/checkpoint-transfer-exec-2026-12-14.md)
used simulated workloads. [Recovery status](../../reports/s22-recovery-status-parity-2026-12-14.md)
includes retention and import failures. The [publisher restart test](../../design/retained-teardown-chain.md#independent-postgresql-restart-rehearsal)
used two database clusters on the same host. Remote recovery, managed
compression and installed qualification remain held.

## December client and recovery checks

The [capacity coordinator](../../reports/s39-parent-capacity-rechecks-2026-12-14.md#revocation-and-cleanup-timing)
now rechecks approval after durable writes. The [Linux guards](../../reports/s39-linux-guards-2026-12-14.md#collection-and-upgrade-recheck)
ran at `f8b150d96`. At `8e58d557f` both vet configurations, 24 macOS
runtime source guards and the host-path inventory passed. The
[latency appendix](../../runbooks/lab-load-test.md) previously accepted
five impossible duration totals. These included an idle series that
gained time, finite intervals above and below their buckets, an impossible
first observation and an overflow below its lower bound. All now fail.
Five top-level tests passed three times with race detection, including
10,000 observations at the same upper boundary.

[Local issuer recovery](../../reports/upgrade-issuer-postgres-2026-12-14.md)
included nine immediate database shutdowns. See also [enrollment recovery](../../reports/s12-enrollment-process-death-2026-12-14.md),
[Compose TLS checks](../../reports/s10-compose-tls-reload-2026-12-14.md)
and [offline audit receipts](../../reports/s37-offline-receipt-2026-12-14.md).
These tests do not establish independent custody or authorize live upgrades.

[Paired disk recovery](../../reports/local-storage-recovery-2026-12-13.md#paired-disks-after-process-death-on-14-december)
passed on two local providers after 36 abrupt client exits. A
[transfer slot fix](../../reports/s16-transfer-slot-2026-12-14.md)
preserves multipart cleanup eligibility after a canceled wait. M4-02
still requires an independent recovery host.

At `8d066a35e` 300 Node tests passed across 20 files with no skips.
[Terminal closure](../../reports/s18-terminal-close-drain-2026-12-14.md)
and [operation watches](../../reports/s42-operation-revisions-2026-12-14.md)
were included. [Desktop admission](../../reports/s20-desktop-admission-2026-12-14.md)
was tested separately after that revision. Installed browser tests remain open.

The [native ARM64 Compose run](../../reports/s10-compose-arm64-2026-12-14.md)
verified certificate renewal and persistence at `dc085d85e`.
[Issuer role checks](../../reports/upgrade-issuer-roles-2026-12-14.md)
used all 102 migrations. [Queued placement](../../reports/s14-queued-placement-2026-12-14.md)
verified independent progress on two simulated nodes. At `8d066a35e`
the Python 3.12 policy passed with 2,847 tests, 72 skips and two listed
frozen installer failures. None retried.

## Standalone sign-in, placement and import retries

[Standalone setup](../../reports/s11-standalone-return-to-login-2026-12-14.md)
returns administrators to local sign-in after their password change.
[Repeated placement](../../reports/s14-repeated-claims-2026-12-14.md)
released all 400 reservations and cleared finite queues in four rounds.
Two sustained runs saw 15 consecutive refusals for a project. No
starvation bound or physical two-host result follows from this test.

[Import verification](../../reports/checkpoint-import-identity-2026-12-14.md#changes-during-final-observation)
rechecks scratch metadata after the final observation, including on replay.
Both vet configurations, 24 macOS source guards and the host-path inventory
passed at `8ce2aafa6`. Production import remains disabled.

The [offline upgrade adapter](../../reports/upgrade-issuer-adapter-2026-12-14.md)
verified two signed rows and refused an inconsistent history. The
[disposable build](../../reports/format4-rebuild-2026-12-14.md#import-observation-build)
includes that reader. Subsequent changes checked the import journal buffers,
[reserved reporting time](../../reports/s16-collection-work-budget-2026-12-14.md)
and [preserved recovery instructions](../../reports/s22-recovery-refresh-order-2026-12-14.md)
while dashboard requests overlapped.

## Deployment settings and dashboard verification

The [setup guide](../../../README.md#installing) and
[preview checklist](../../runbooks/preview-domain.md) keep domain choices
local to each installation. The CLI accepted `console.example.com` with
`apps.example.net`. It rejected a dashboard and preview
base on sibling subdomains of one site. Neither hostname
was configured. The origin, gateway and relay packages passed 84
top-level checks under race at `106254834`. Nine configuration and
control-plane checks passed under race at `8c2640347`. These used local
trust. L17 still requires the deployment's own DNS and browser evidence.

The [Chromium recheck](../../reports/s20-desktop-admission-2026-12-14.md#chromium-fixture-recheck)
passed with a corrected desktop fixture. The later
[file transfer checks](../../reports/s19-dashboard-transfer-recovery-2026-12-14.md)
verified that a stale response cannot override a newer transfer result.
[Network pool cleanup](../../reports/s15-network-pool-pressure-2026-12-14.md)
preserved 32 active slots. [Stopped-node review](../../reports/teardown-final-refresh-2026-12-14.md)
rejected four stale comparisons with a real directory lock and synthetic
authority. L14 remains held.

## Interrupted publication and delayed operations

[Local publication](../../reports/checkpoint-publication-2026-12-14.md#interrupted-local-publication-across-generations)
distinguished a shared stage from a checkpoint-specific provenance record.
The [ordinary store](../../reports/checkpoint-import-identity-2026-12-14.md#ordinary-store-boundary)
refused version 5 without changing the records. The
[deletion drill](../../reports/s13-interrupted-create-delete-retry-2026-12-14.md)
verified rollback and eight concurrent retries. [Idle wake](../../reports/idle-wake-commit-2026-12-14.md)
now checks the stored deadline after waiting for the audit head.

At `8c2640347` all 314 Node tests passed with no skips. The subsequent
[installer checks](../../reports/s05-offline-artifact-bounds-2026-12-14.md)
enforce artifact limits without optional captures. No lab state changed.

The [standalone Chromium test](../../reports/s11-standalone-return-to-login-2026-12-14.md)
brought the Node run to 315 passing tests in 21 files with zero skips.
The [paired inventory comparison](../../reports/s07-paired-inventory-2026-12-14.md)
exercised distinct synthetic hosts. It provides no hardware qualification.

## Staging and operation replay

The [staging receiver](../../reports/s06-staging-sync-2026-12-14.md)
rechecked the file and directory after sync. A fresh local staging of
[build 8ce2aafa6](../../reports/format4-rebuild-2026-12-14.md#import-observation-build)
passed with that change. All six files verified. The receiver refused
a bad archive digest and a repeated delivery of each file.

[Operation reconnect](../../reports/s42-operation-reconnect-2026-12-14.md)
covered backward cursors and duplicate revision fields. Both vet
configurations, 24 macOS runtime source checks and the host-path inventory
passed at `ee430c3f1`. The [collection rehearsal](../../reports/reboot-collection-hashing-budget-2026-12-14.md#local-cancellation-and-expiry-rehearsal)
stopped mutations after cancellation or expiry and completed a retry.
These results do not qualify installed recovery.

## Publication capacity and retry evidence

At `af95aea3b` the [node counter](../../../cmd/node-agent/metrics.go)
starts at zero and reports a subset of publication worker errors. The
[dashboard](../../../packaging/grafana/node-agent.json) charts failed
passes with an explicit HTTP 507 write refusal and no verified readback.
The earlier [storage results](#storage-signals-access-and-ci) and
[operator procedure](../../runbooks/alerts.md#object-store-capacity-during-publication)
explain why generic failures cannot establish available capacity.

- The new assertion failed before registration. Three node-agent runs
  under race passed, including disabled metrics, exposition, series limits
  and dashboard validation. Native and Linux AMD64 vet passed.
- The [SDK tests](../../../internal/snapshotstore/s3_test.go) and
  [publication retry](../../../internal/snapshotstore/publication_test.go)
  passed three times under race on macOS ARM64. The
  [worker test](../../../internal/nodeclient/publication_publish_backoff_test.go)
  required Linux openat2. Three runs in a network-disabled Linux ARM64
  container passed for v1, v2, unavailable and same-text errors. Deferred
  retries reported no fresh refusal.
- No live Grafana instance, installed provider or control-plane event
  was tested. SNP-14 remains open for ambiguous failures, control-plane
  visibility and qualification with an independent provider.

[Terminal reconnect](../../reports/s18-terminal-close-reconnect-2026-12-14.md)
no longer replays a pending close. [Reboot cleanup](../../reports/reboot-collection-hashing-budget-2026-12-14.md)
stopped between reads on expiry. [Latency accounting](../../reports/s34-recording-accounting-2026-12-14.md)
checks per-tenant sample counts. Separately, the clean Python policy run
at `95a801cff` passed with 2,857 tests, 72 skips, two listed failures
and no retries. It predates these changes.

## Release and restore reconciliation

The [real build tests](../../reports/format4-rebuild-2026-12-14.md#independent-refusal-cases)
checked each refusal separately. The [locally staged build](../../reports/format4-rebuild-2026-12-14.md#recovery-and-soak-build)
includes the [database inventory comparison](../../reports/s32-restored-publications-2026-12-14.md#local-minio-recheck)
and [soak cleanup checks](../../reports/s35-soak-evidence-2026-12-14.md#interruption-and-drain-accounting).
The installed release remains unchanged. The earlier macOS race run at
`1cf055482` passed 126 packages excluding hostruntime, checkpoint, nodeclient
and the nested mount case. It predates the new recovery code.
At `c38e9c89f` the host-path inventory still named two previous soak
readers. After review, `f550be37c` records only the shared reader's
fixed run.json leaf and the same operator input. The inventory, both
vet configurations and 24 macOS runtime source checks passed.

The [desktop comparator](../../reports/s17-desktop-prerequisites-2026-12-14.md)
checks package and viewer prerequisites. Android fixtures check
[available resources](../../reports/s30-android-capacity-2026-12-14.md)
and [fork independence](../../reports/s31-android-fork-write-2026-12-14.md).
These synthetic runs do not establish guest qualification.

## Network evidence and enrollment persistence

The [combined browser suite](../../reports/s18-terminal-close-reconnect-2026-12-14.md#combined-browser-suite)
passed 323 tests in 21 files after replacing the stale T2 source check.
The [network acceptance verifier](../../reports/s29-network-cycle-evidence-2026-12-14.md)
requires a complete ordered chain, including the intervening 98 rows in
a 100-cycle run. The two-cycle and full network gates remain separate
and held. The [enrollment client](../../reports/s12-enrollment-local-save-2026-12-14.md)
now waits for both syncs before advertising the new identity.

The [active index rehearsal](../../reports/s36-active-prebuild-2026-12-14.md)
showed the staged `1adce8ce6` build could advise dropping an index
that was still being built. Do not act on its repair suggestions.
The later `1bcfa66b6` checker withholds them during observed maintenance
and rechecks proposed repairs against a fresh database snapshot. Operator
confirmation is still required.

## Index repair build and concurrent checks

The [local rebuild](../../reports/format4-rebuild-2026-12-14.md#active-index-repair-build)
at `bee0c09b4` includes the revised checker. The docs, vet, 24 hostruntime
guards and host path inventory passed at `6679cbb44`. Subsequent changes
include [one snapshot for collector reassignment](../../reports/s24-holder-reassignment-2026-12-14.md)
and [suspend-aware lab deadlines](../../reports/s39-parent-capacity-rechecks-2026-12-14.md#suspended-parent-and-interrupted-journal).
The latter used fixtures only. No installation or release gate changed.

The [offline teardown review](../../reports/teardown-final-refresh-2026-12-14.md#expiry-between-observations)
now stops between observations on expiry or clock rollback. The
[upgrade interruption drill](../../reports/upgrade-interruption-phases-2026-12-14.md)
accounts for services stopped before journal persistence. It verified
30 interruption states and all 13 rollback prefixes with disposable keys.
Installed apply still requires independent authority.

## Transfer recovery and workload evidence

- [Runtime interruption tests](../../reports/s39-linux-guards-2026-12-14.md#transfer-interruption-and-power-loss)
  passed 1,867 forced process exits and 6,856 simulated power-loss states.
  I/O injection has separate results. The [checkpoint import fixture](../../reports/s27-import-publication-2026-12-14.md)
  uses synthetic files only. Ordinary storage still refuses version 5.
- [Soak reports](../../reports/s35-soak-evidence-2026-12-14.md#filesystem-measurements-across-scrapes)
  reject incomplete measurements on observed volumes, including an
  unreadable sample followed by recovery.
- [Creation retry inspection](../../reports/s13-create-absence-2026-12-14.md)
  checks launch, disk and reservation evidence together.
  [Transfer recovery](../../reports/s19-transfer-endpoint-recovery-2026-12-14.md)
  checks endpoint close results before acknowledging progress.
- [Desktop lifecycle](../../reports/s20-browser-lifecycle-2026-12-14.md)
  passed 40 checks each in Firefox and Chromium with simulated services.
  Installed workflow, reboot and desktop evidence remain outstanding.
- The clean Python run at `7dbd2a573` failed the D03 operator test.
  The mock missed a function already bound as a default argument. At
  `d6fd7093d` three focused runs passed with OS probes stubbed for absent,
  present and inaccessible processes. No operator observation code changed.

## Transaction results and capacity evidence

The PostgreSQL fixtures cover [queued placement cancellation](../../reports/s14-admission-cancellation-2026-12-14.md),
[snapshot delivery](../../reports/s22-snapshot-delivery-2026-12-14.md)
and [idle and manual suspension](../../reports/s28-idle-lifecycle-confirmation-2026-12-14.md).
Clients must retry an unconfirmed admission with its original key.
The [capacity reader](../../reports/s34-recording-accounting-2026-12-14.md#timing-and-verdict-consistency)
keeps timestamps to the nanosecond and checks versioned verdicts before
evaluating the ladder.

At `edb83693a` the standard Node suite passed 323 tests in 21 files
without skips. Later work verified [terminal composition](../../reports/s20-browser-lifecycle-2026-12-14.md#terminal-composition)
and [desktop snapshot pins](../../reports/s17-desktop-prerequisites-2026-12-14.md#independent-snapshot-checks).
Neither demonstrates a native input method on an installed guest.

## Checkpoint delivery and installation checks

The [latest staged build](../../reports/format4-rebuild-2026-12-14.md#snapshot-delivery-and-idle-policy-build)
at `7b36f8723` predates the following local transaction fixes.

- [Checkpoint and transition delivery](../../reports/s25-checkpoint-delivery-confirmation-2026-12-14.md),
  [historical checkpoint collection](../../reports/s25-checkpoint-collection-confirmation-2026-12-14.md)
  and [publication retention](../../reports/s24-collection-confirmation-2026-12-14.md)
  withhold unconfirmed results. The [event cursor](../../reports/s36-step-cursor-2026-12-14.md)
  replayed 12,291 samples despite tied timestamps and concurrent cleanup.
  [Operation updates](../../reports/s42-notification-revision-2026-12-14.md)
  reject responses behind the latest notification.
- The [native ARM64 Compose run](../../reports/s10-compose-readiness-2026-12-14.md#native-arm64-rerun)
  verified writable database readiness at both startup points. The
  [receiver tests](../../reports/s06-staging-sync-2026-12-14.md#abrupt-receiver-death-during-publication)
  recovered from four forced exits using fresh destinations.
- Synthetic [network cycle checks](../../reports/s29-network-cycle-evidence-2026-12-14.md#managed-ram-counter-continuity)
  now compare RAM counters and guest clocks. L08N remains held.
- The Python run at `d6fd7093d` passed D03 but failed the LW9 upload wait
  test when slow startup consumed its polling interval. The test now
  advances its temporary journal on polls four and seven. The first
  rerun found a stale test digest. After updating only that digest,
  all 79 LW9 tests passed at `a570d6972`. Driver bytes did not change.

## Integrated reruns and transition recovery

The clean Python run at `a3831ac6b` confirmed the remaining failure
was the test checksum. At `3cac5bcba` all 209 selected files met CI
policy, covering 2,901 tests with 72 skips and two listed failures in
the pinned M3 and M5 installers. There were no retries. Seven archives
and the root-only APT fixture were outside that selection. At `d67fb1ab6`
all 330 Node tests in 21 files passed without skips. The [native race
selection and runtime timeouts](../../reports/s39-linux-guards-2026-12-14.md#whole-package-timeouts)
are separate results.

- [Terminal output](../../reports/s18-closed-output-gap-2026-12-14.md)
  stays read-only after a closed gap. [Transition selection and cleanup](../../reports/s25-checkpoint-delivery-confirmation-2026-12-14.md#selection-observation-and-cleanup),
  [resume retirement](../../reports/s26-resume-retirement-confirmation-2026-12-14.md)
  and [disposal](../../reports/s26-transition-disposal-confirmation-2026-12-14.md)
  now cover unconfirmed commits and replay.
- [Android capacity](../../reports/s30-android-capacity-2026-12-14.md#capacity-changes-during-candidate-validation)
  is checked again after hashing. [Cleanup](../../reports/s31-android-fork-write-2026-12-14.md#resume-operations-and-final-cleanup)
  must include every resumed operation. These tests are synthetic.
- The [database recovery fixture](../../reports/s32-sequence-restore-2026-12-14.md)
  detects one-unit changes in large sequence definitions. It does not
  establish a production recovery target.

## Administrator sessions, lifecycle reads and alerts

The [standalone administrator](../../reports/s11-local-https-browser-2026-12-14.md)
used local HTTPS and PostgreSQL. [Deferred desktop loading](../../reports/s11-local-https-browser-2026-12-14.md#deferred-desktop-loading)
reduced cold sign-in from 70 requests to 18 without changing the limits.
[Preview TLS rotation](../../reports/s21-preview-root-rotation-2026-12-14.md)
covered both routes with overlapping trust roots. Each deployment controls
its own domains. No public listener or shared sign-in provider was enabled.

At `8a7dcc613` an interrupted read returned one inventory row, a stopped
desired state and one priority ID alongside the commit error, both after
rollback and after a lost acknowledgement. The [regression](../../../internal/machines/lifecycle_read_commit_integration_test.go)
at `8d8579381` requires empty results and verifies the pending stop on retry.
All four focused tests passed three times with race detection.

A clean archive of `8d8579381` passed 47 top-level commit tests without
skips against a disposable PostgreSQL database under race detection.
These include [transition preparation](../../reports/s26-transition-admission-confirmation-2026-12-14.md),
[ordinary disposal](../../reports/s26-ordinary-disposal-confirmation-2026-12-14.md)
and [suspend recovery](../../reports/s27-suspend-recovery-commit-2026-12-14.md).
Separate checks cover [terminal sessions](../../reports/s18-terminal-commit-2026-12-14.md)
and [prelaunch](../../reports/s26-prelaunch-confirmation-2026-12-14.md).
At `0c53ba078`, strict documentation checks, both vet selections, 24
runtime source guards and the host path inventory check passed.

The [capacity reader](../../reports/s34-recording-accounting-2026-12-14.md#intermediate-http-histogram-series)
checks unexpected intermediate series. The [beta route](../../runbooks/alerts.md#beta-notifications)
selected the owner for 13 critical rules and suppressed paging for 47
warnings. [Local delivery](../../reports/s34-alertmanager-delivery-2026-12-14.md)
tested firing and resolution on both channels. [Prometheus](../../reports/s34-prometheus-delivery-2026-12-14.md)
forwarded synthetic alerts to both routes. Installed forwarding and
owner receipt remain open under OPS-04.

The clean Node run at `ea5033512` passed 332 tests across all 21 files,
without skips. At `d7237ade4`, 15 selected PostgreSQL tests passed under
race detection, including [ordinary cleanup repair](../../reports/s26-ordinary-cleanup-confirmation-2026-12-14.md),
[resume recovery](../../reports/s27-resume-recovery-commit-2026-12-14.md)
and [suspend abort](../../reports/s27-suspend-abort-commit-2026-12-14.md).
The selection overlaps the earlier 47 tests. Separate runs verified
[disposal repair](../../reports/s26-ordinary-disposal-repair-2026-12-14.md).
The [locally staged build](../../reports/format4-rebuild-2026-12-14.md#lifecycle-read-and-terminal-build)
predates these latest changes.

The [Grafana drill](../../reports/s34-grafana-rendering-2026-12-14.md) rendered
104 data panels and returned numeric samples for all 137 queries. The
scrapes were synthetic. Installed workloads and thresholds remain open.

## Recovery accounting and Linux coverage

- [Machine delivery](../../reports/s13-lifecycle-delivery-2026-12-14.md)
  now confirms command receipts, stop and deletion requests and their
  grants. Five tests passed three times with PostgreSQL and race detection.
- The [damage](../../reports/s25-damage-confirmation-2026-12-14.md),
  [discovery](../../reports/s25-discovery-refresh-2026-12-14.md),
  [cleanup](../../reports/s25-cleanup-confirmation-2026-12-14.md),
  [cold recovery](../../reports/s26-cold-recovery-confirmation-2026-12-14.md),
  [cold disposal](../../reports/s26-cold-disposal-confirmation-2026-12-14.md)
  and [suspend residue](../../reports/s27-suspend-disposal-commit-2026-12-14.md)
  tests cover local retry and accounting. They do not qualify installed
  reboot or physical removal.
- [Recovery timestamps](../../reports/s32-recovery-timing-2026-12-14.md)
  must agree with snapshot identity and the time service resumed.
  [Journal settings](../../reports/s34-journal-configuration-2026-12-14.md)
  can be checked from local exports. Recovery objectives, retention
  decisions and installed verification remain open.
- [Split Linux coverage](../../reports/s39-linux-guards-2026-12-14.md#split-linux-coverage)
  accounts for 1,435 passes, 42 skips and two separately tracked
  matrices. At `2fb21008d` Python CI ran 209 of 217 tracked files.
  All 2,904 tests met the CI policy with 72 skips, two listed historical
  installer failures and no retries. The 51 LW9 driver tests ran in
  parallel with other files. The later five group runner tests passed
  separately.

## Sample coverage and session retries

[Parent comparisons](../../reports/s39-parent-drift-2026-12-14.md)
preserve changes found at intermediate samples even after the host returns
to baseline. A historical three-sample comparison reproduced the extra
containers, service and changed firewall digest after disposal. The
original desktop drift remains unattributed.

[Soak summaries](../../reports/s35-steady-scrape-coverage-2026-12-14.md)
show the longest steady scrape gap for each run and target. The
[capacity proposal](../../reports/s34-recording-accounting-2026-12-14.md#shared-steady-time-across-tenants)
checks for a common steady interval across versioned recordings.
No capacity target or gap limit was selected.

Local PostgreSQL checks cover [template discovery and restart](../../reports/s13-catalog-restart-confirmation-2026-12-14.md),
[desktop leases](../../reports/s17-desktop-confirmation-2026-12-14.md),
[file transfers](../../reports/s19-file-transfer-confirmation-2026-12-14.md)
and [preview attachments](../../reports/s21-preview-attachment-commit-2026-12-14.md).
An interrupted preview attachment now gets a bounded cleanup attempt.
A database outage can still delay cleanup. Installed sessions remain open.

## Attachment and publication verification

At `f54a064ea` all 15 selected store tests passed three times with race
detection on disposable PostgreSQL. They cover [unsent desktop and terminal attachments](../../reports/s17-s18-unsent-attachments-2026-12-14.md),
[preview cleanup](../../reports/s21-preview-attachment-commit-2026-12-14.md),
[file transfer](../../reports/s19-file-transfer-confirmation-2026-12-14.md)
and [publication verification](../../reports/s23-publication-confirmation-2026-12-14.md).
Lease cleanup after an uncertain reply remains best effort during a database outage.
Separate tests cover [journal retirement](../../reports/s24-journal-confirmation-2026-12-14.md),
[guest downloads](../../design/scoped-file-access.md#local-recheck-on-14-december-2026)
and [cleanup plan equivalence](../../reports/s36-prune-plan-equivalence-2026-12-14.md).
The [staging report](../../reports/format4-rebuild-2026-12-14.md#publication-and-attachment-build)
identifies the exact build and what changed afterward.

## Machine results and consumer evidence

At `22fe38db2`, four PostgreSQL tests exposed ten provisional results
during rollback or lost acknowledgement. The [terminal grant](../../../internal/machines/terminal_grants_integration_test.go),
[maintenance](../../../internal/machines/node_maintenance_integration_test.go),
[qualification](../../../internal/machines/qualification_provenance_integration_test.go)
and [exit](../../../internal/machines/vmm_exit_integration_test.go) checks
now require empty results on error. With the changes in `28e0364c6`
overlaid on `9b27566e1`, nine tests passed three times with race detection.

At `ca7bd2f71`, 21 race-enabled tests passed on disposable PostgreSQL,
including those nine, transition grants and publication cancellation.
The [new source check](../../../internal/machines/commit_result_guard_test.go)
rejects direct returns of data alongside commit errors. Three existing
no-result returns now use the same confirmation helper as successful reads.
They already returned zero values. Eight examples check the rule, which
does not analyze separate assignments or helper bodies. Both Go vet
configurations, 24 host-runtime source checks and the host-path guard passed
on macOS.

Separate fixtures cover [guest execution](../../reports/guest-exec-confirmation-2026-12-14.md),
[request retirement](../../reports/s24-exec-retirement-confirmation-2026-12-14.md),
[holder accounting](../../reports/s23-holder-confirmation-2026-12-14.md),
[metrics and Android reads](../../reports/metrics-android-read-confirmation-2026-12-14.md)
and [ordinary admission](../../reports/s26-ordinary-admission-confirmation-2026-12-14.md).
Consumer evidence covers [inventory cursors](../../reports/x06-inventory-cursors-2026-12-14.md)
and [operation replay](../../reports/x07-operation-feed-continuity-2026-12-14.md).
The [two-cycle reservation fixture](../../reports/x12-reservation-replay-2026-12-14.md)
shows why the current row cannot reconstruct historical compute usage.
Project-wide feeds and usage history remain unavailable.

The [PostgreSQL inventory](../../reports/rel12-compose-postgres-2026-12-14.md)
matched the image used for Compose acceptance. It includes 145 packages
and the server executable. The unsigned inventory passed SPDX 2.3 schema
validation. Current guest artifacts and signing remain open under REL-12.

## Dashboard restart and recovery build

The [ARM64 dashboard restart](../../reports/s10-dashboard-renewal-2026-12-14.md)
reloaded the renewed leaf while PostgreSQL kept running. The
[amd64 rehearsal](../../reports/format4-rebuild-2026-12-14.md#recovery-and-cleanup-build)
includes the [restore catalog fix](../../reports/x11-snapshot-verification-2026-12-14.md)
and [bounded cleanup](../../reports/s36-outbox-server-timeout-2026-12-14.md).
Separate offline tests cover [monitoring delivery](../../reports/s34-monitoring-ci-2026-12-14.md)
and [object-store readiness](../../reports/s39-object-store-readiness-2026-12-14.md).
The installed candidate and gate decisions are unchanged.

## Native browser and separate recovery drills

[Chromium on native ARM64 Compose](../../reports/s10-browser-compose-2026-12-14.md)
passed setup, password change, session invalidation and logout. A separate
API session survived renewal and service recreation. The
[store run](../../reports/s32-managed-recovery-2026-12-14.md) passed 734
tests at `a82d2e92a`. Both skipped recovery paths ran separately at
`5883d2419` with six restore checks and three measured drills.
[Snapshot completion and queue progress](../../reports/s22-snapshot-replay-queue-2026-12-14.md)
and [terminal overlap](../../reports/s18-early-reconnect-2026-12-14.md)
have focused evidence. The [desktop measurements](../../reports/s16-desktop-sizing-2026-12-14.md)
describe historical disk preflight only.

## Browser suite and history checks

The [combined dashboard run](../../reports/s39-dashboard-suite-2026-12-14.md)
verified four opt-in fixtures and cleanup. Separate checks cover
[inventory continuation](../../reports/s42-inventory-continuation-2026-12-14.md),
[two-node placement](../../reports/s14-import-placement-cancellation-2026-12-14.md),
[snapshot queue progress](../../reports/s22-snapshot-queue-limit-2026-12-14.md),
[download interruption](../../reports/s19-download-membership-2026-12-14.md)
and [historical transfer limits](../../warm-file-cleanup.md#resume-limit-checked-on-14-december-2026).

The [sealed history restore](../../reports/s32-sealed-history-2026-12-14.md)
recovered 340,609 rows after dropping the source database. Both clusters
ran on one host. The [desktop inventory](../../reports/rel12-desktop-2026-12-14.md)
covers two builds. Minimal guest package evidence and signing remain open.
The [restart matrix](../../reports/s28-restart-ancestry-2026-12-14.md)
separates local histories from installed evidence. The
[process death checks](../../reports/s39-linux-guards-2026-12-14.md#process-death-and-recovery-outcomes)
confirmed 1,867 interruptions across 26 scenarios. The
[interrupted cycle diagnostic](../../reports/s29-interrupted-progress-2026-12-14.md)
and [drill record checks](../../reports/s35-drill-records-2026-12-14.md)
give no additional installed credit.

## Independent recovery checks

The [snapshot queue review](../../reports/s22-snapshot-source-review-2026-12-14.md)
identified three ways a deletion command could disagree with the original
capture. The [follow-up](../../reports/s22-deletion-confirmation-2026-12-14.md)
found that completion replay could still accept a different retained
manifest. Both checks now require the original pair. The
[checkpoint history review](../../reports/s28-ancestry-review-2026-12-14.md)
rejected four conflicting histories. The
[retirement checks](../../reports/s24-retention-retry-2026-12-14.md)
cover lock waits, lost replies and continued operator history. These
fixtures leave installed verification open.

The [desktop retry run](../../reports/s20-desktop-busy-2026-12-14.md)
covered Chromium and Firefox. The [dashboard review](../../reports/s39-browser-cleanup-review-2026-12-14.md)
found and fixed a leftover database schema after driver loss. All four
normal cases and eight driver failures cleaned up at `44e93a791`.
The same revision passed all 355 Node tests in 24 files without skips.

The [Linux fault totals](../../reports/s39-linux-guards-2026-12-14.md#io-failures-during-durable-transfers)
cover 31 sequences. The [timing review](../../reports/s39-linux-timing-2026-12-14.md)
uses only completed group durations. The [parent comparison](../../reports/s39-parent-drift-2026-12-14.md)
separates changes already visible before recovery from those observed
during individual runs. The [minimal image comparison](../../reports/rel12-minimal-2026-12-14.md)
confirmed disk hash agreement but lacks matching package records.
The [local history build](../../reports/format4-rebuild-2026-12-14.md#stopped-disk-history-and-snapshot-deletion)
predates the receipt fix. No installed candidate changed.

## Retained manifest and fixture confirmation

[The current local build](../../reports/format4-rebuild-2026-12-14.md#retained-manifest-replay-build)
at `df127ec99` includes the receipt fix. Independent checking confirmed
both signatures and the signed hashes, sizes and modes of 17 archive
members, including five SBOMs. No production trust is implied. At
`68fe0e63a` all 39 top-level `TestSnapshot` matches passed under the
race detector in disposable PostgreSQL. Separate single-branch mutations
confirmed that the manifest comparison detects both altered capture and
altered deletion history. Follow-up reviews confirmed
[retirement accounting](../../reports/s24-retention-confirmation-2026-12-14.md)
and [recovered ancestry](../../reports/s28-ancestry-confirmation-2026-12-14.md).

The [eight optional Linux sequences](../../reports/s39-linux-guards-2026-12-14.md#optional-transfer-sequences)
covered 432 injections and 15,887 simulated power-loss states during
injection. All 18 first-attempt successes despite an error occurred
during final idle checks after the receipt write. A temporary mutation
ignoring receipt sync errors failed four file and three directory cases.
The [installer baseline comparison](../../reports/s39-linux-guards-2026-12-14.md#installer-baseline-comparison)
keeps the two historical failures visible. The
[IPv6 run](../../reports/s39-browser-confirmation-2026-12-14.md) passed
all four workflows. The [minimal records](../../reports/rel12-minimal-2026-12-14.md#independent-review)
still lack the original package evidence.

## Remote suspend decision

On 14 December the owner required encryption **before any real guest
memory upload**, including lab and canary runs. Keep remote suspend
disabled until key management is ready. A node can retain its storage
credential after revocation. The [design](../../design/m5-06-durable-suspend-fenced-recovery.md)
assigns an external key manager to each deployment, separate from storage.
Implementation still requires key recovery, authenticated transfer,
independent fencing and a qualified second host.

At `4b6fb2a24` the [plaintext publisher](../../../internal/checkpointpublication/synthetic_publisher_test.go)
builds only in tests. It refuses non-fixture memory before writing. The
[ordinary store](../../../internal/snapshotstore/checkpoint_refusal_test.go)
refused all six checkpoint key types. The race run passed 110 tests
including two loopback MinIO checks. Independent Linux amd64 command
dependency review found no production checkpoint publisher. CKP-08,
M5-06 and L18R remain open.

## Checkpoint hardware and rehearsal evidence

The [installed disk campaign](../../reports/release-n-lw8-disk-2026-12-13.md#terminal-verification)
passed 100 cycles and cleanup. The [earlier d03d network run](../../reports/network-hundred-cycle-d03d-failure-2026-11-17.md#observed-boundary)
completed 12 cycles. The [witness archive receipt](../../reports/failed-d03-witness-retirement-phase3-retry-2026-11-17.md#archive-receipt)
confirms retirement. The cause of the failure at resume 13 remains unknown. The [capacity checks](../../reports/s29-joint-capacity-2026-12-14.md)
and [joint replay](../../reports/s29-joint-flow-2026-12-14.md) cover synthetic
two-cycle and 100-cycle flows. The [six-binary rehearsal](../../reports/s29-joint-flow-2026-12-14.md#six-binary-rehearsal)
at `47b436e89` left 8,786 bytes of manifest space. Require a fresh export,
reviewed pins, L07, S29, a separate empty host slot and independent
sequence-zero witness before L08N.

The [G-R2 comparison](../../reports/s26-journal-compare-2026-12-14.md)
used synthetic inventories. The [G-R4 observer](../../reports/s26-clone-observer-2026-12-14.md)
refused unsupported cloning. The initial positive tests substituted the clone operation. A later
lab02 check used real XFS kernel clones on synthetic images. L05 and L13 still need installed evidence. L13 requires L12,
actual captures, G-R3, cloning of the intended fixture, approved pins, isolated
equipment and explicit power consent.

At 06:31 UTC on 14 December the hourly catalog showed empty stock for
both approved Paris configurations in fr-par-1 and fr-par-2. The server
list was empty. No allocation occurred. The preferred option is one
EPYC 8024P at €0.37 per hour for at most four hours including deletion
(€1.48 before VAT). The earlier 7313P alternative shares the overall
€2.67 cap. Neither configuration alone proves two-host recovery.

## Regression checks on 14 December

- At `df127ec99`, 127 race-enabled unit packages passed. At `b020e1c38`,
  the PostgreSQL race selection passed 765 top-level tests in 2,448.907
  seconds. The recovery drill and seed skipped. The separate recovery
  test passed at `5883d2419` with local object storage.
- At `47b436e89`, Python policy passed with 234 tracked files, 226
  selected and 3,023 tests. There were 84 skips, two listed installer
  failures and no retries. The increase from [72 skips](../../reports/s39-linux-python-2026-12-14.md)
  comes from 12 clone cases covered in the separate Linux run.
- At `4716e6f03` all ten [retained schema tests](../../../scripts/lab/test_retained_schema_backup.py)
  passed twice on PostgreSQL 17.12 in network-disabled disposable Linux
  containers. Eight require that fixture. They exercised local peer
  maintenance, restore, view checks and removal. TCP trust was confined
  to container loopback. No retained lab data was used.
- At `4b6fb2a24` both vet modes, 24 source checks and the host path
  inventory guard passed. All [twelve timed groups](../../reports/s39-linux-timing-2026-12-14.md)
  fit the current timeout. No CI policy changed.

## Lab tooling and kernel clone verification

- [LAB-57](../../reports/lab-transport-2026-12-13.md#lab-57-recheck-on-14-december)
  was corrected in `5b1fc9129`. Independent Linux ARM64 verification
  passed eleven tests five times with three concurrent fixture processes.
  Three historical pin checks passed. No live purge ran.
- [TST-005](../../reports/tst-005-pinned-2026-12-14.md) takes the documented
  environment option. The runner at `eb19d337c` covers 55 selected cases.
  Its result does not cover the full CI matrix or installed hardware.
- The [clone observer](../../reports/s26-clone-observer-2026-12-14.md)
  ran at 06:46 UTC on lab02. Kernel FICLONE succeeded on the XFS data
  volume. Both valid prefixes passed, including a partial suffix. A dirty
  journal and a wrong digest were refused. All four original image hashes
  were unchanged. Private scratch was removed and the parent inventory
  matched. The shared gate reopened. No real workload, power interruption
  or G-R4 closure is claimed.

## Beta policy and lab evidence

On 14 December the owner [approved U5](../../decisions-brief.md#upgrade-and-release).
Ship the control plane and node together. Only the latest beta receives
fixes. Initially support one qualified Linux distribution and kernel pair.
Give 30 days’ notice before a planned Linux or Firecracker support drop
and immediate notice for urgent security changes. REL-03, REL-07 and
REL-08 close as policy decisions. The exact pair, production signature,
installed upgrade and release approval still need evidence.

[LAB-12 and LAB-17](../../reports/lab-transport-2026-12-13.md#lab02-evidence-reconciliation-on-14-december)
close for historical lab02 checks only. The November effective SSH checks
and December XFS kernel clones cannot substitute for L01 preflight.
[INS-14](../../reports/s10-dashboard-renewal-2026-12-14.md) closes for
documented manual development renewal on ARM64 and
[native AMD64](../../reports/s10-amd64-compose-2026-12-14.md). The AMD64
run verified the architecture of all three executables, refused repeated
initialization and preserved API session access to the project after service
recreation. The [earlier packaging checks](../../reports/m1-recheck-2026-12-14.md#packaging-and-installation)
used a separate revision. M1-03 still requires installed release verification.
[INS-12](../../security/findings-register.md#ins-12) remains open for the
[emulated failures](../../reports/m1-control-plane-compose-2026-11-14.md#historical-emulated-amd64-http2-failure-and-target-retry).
The native run did not establish their cause.

## Private preview and release evidence

The [private preview evidence review](../../idle-wake-orchestration.md#private-preview-evidence-review)
confirmed 83 archived hashes and 25 browser checks. BRW-15 closes for
the installed private path only. The six current PostgreSQL passes
cover explicit suspension and cross-project denial. L17 remains held.

At `247fb4d28` the [historical guest inventory](../../reports/rel12-guest-inventory-2026-12-14.md#challenge-and-snapshot-consistency)
rejected 27 inconsistent records. The retained inventory stayed byte-identical.
At `42fd50a7f` the [offline install review](../../reports/s05-offline-artifact-bounds-2026-12-14.md#control-plane-packaging)
bound the four control-plane packaging files. A separate projection using
the `47b436e89` record accepted all four and refused 12 changed, removed
or extra entries. Repeat approval of the new layout digest. REL-12 and
INS-07 still require independent release and installed evidence.

## Retirement correction and publication contention

The [retirement refusal](../../checkpoint-resume-retirement-refusal.md)
at `110badd1f` covers S6 Q8. A fully verified, nonempty version 2 history
without the requested digest can settle the command before any retirement
intent. Incomplete evidence stays held. A corrected digest requires a new
key. No reservation is released by refusal. Read the compatibility rules
before rollout. CKP-103 remains open for other stuck retirements.

- The earlier validator at `18d90b01d` rejected the new reason in the
  correction and bounded history tests. The Linux ARM64 run passed 17
  selected checks including exact replay, corrected completion and 14
  negative cases. A second run at `cefb8ecca` passed 16 selected tests
  including two signed pairs and a wrong node in either position.
- At `05f98fc02` seven PostgreSQL retirement tests passed three times
  with the race detector in 28.728 seconds. The tests include unchanged
  holds, a conflicting key, historical replay, the 16-refusal bound and
  rejection after execution authority. Both vet modes, 24 source checks,
  the host path guard and 49 targeted Python checks passed.
- The [publication admission test](../../reports/s22-publication-slot-2026-12-14.md)
  at `964d470de` retried the losing project's own request after verified
  release or cancellation. Fifteen PostgreSQL and 18 Linux worker test
  executions passed. SNP-08 still needs sustained contention evidence.
- At `2af1d1122` 126 race packages passed, 17 had no tests and the
  historical import check failed. The new shared scanner was classified
  as product code. At `d65d93c16` the scanner itself joined the historical
  import scan. Only the M3 and M5 purge packages import it. The focused
  guard passed with no additional product references allowed.

## Updated build and explicit deletion

The [2eade2ab7 rebuild](../../reports/format4-rebuild-2026-12-14.md#retirement-refusal-build)
reproduced the archive, passed bootstrap and staging, and verified all
8,091 network inventory files. Remeasure the remaining 7,624 manifest
bytes on the next export. These are local disposable artifacts.

S7 settled [SNP-24](../../operator/publications.md#beta-retention-policy)
with explicit deletion. At `2eade2ab7` seven PostgreSQL race tests passed
twice. They covered tombstone grace and collection, protected references,
restore races, exclusion of tombstones from recovery, foreign IDs, replay
and continued publication charges after local deletion. No remote provider
retention or automatic expiry is claimed.

## Lab settlement

[Lab02 shut down cleanly](../../reports/s39-parent-drift-2026-12-14.md#lab02-returned-to-its-original-off-state)
on 14 December. Lab01 remained off and the CI guest kept running. One
of 15 observations recorded a temporary additional service. The final
two matched the baseline. The shared gate reopened at 07:14 UTC.
No retained marker or power test was part of this cleanup.

## Local regression and policy checks

- **S39.** The clean macOS ARM64 Go 1.27.3 race run at `cefb8ecca`
  passed 127 packages including the historical dependency guard.
  Seventeen packages had no tests. The selection excluded hostruntime,
  checkpoint and nodeclient, which have separate jobs, and skipped
  the nested mount case of TestInventoryRefuses. The [Linux dashboard
  rehearsal](../../reports/s39-linux-dashboard-2026-12-14.md) passed four
  scenarios twice after the first build exceeded memory. The second
  successful run used race detection for the HTTP tests. The CLI
  ran without it both times.
- **S22.** [Repeated competition](../../reports/s22-publication-slot-2026-12-14.md#repeated-competition)
  produced up to eight consecutive refusals across 384 competitive admissions.
  The second set of 192 also checked final ownership of both charges
  and the source reference.
  No wait bound was established. At `2eade2ab7` four snapshot tests ran
  twice under the race detector against PostgreSQL 16.16 on macOS ARM64.
  All eight passed without skips. They covered capture locks, quota,
  replay and deletion, unconfirmed shutdown refusal, fresh identity
  on cold restore and refusal of live capture after restart. The runtime
  was synthetic. The owner clarified S7 on 14 December. Beta capture
  covers paired disks from a cleanly stopped machine on its source host.
- **S24.** The [retention policy](../../operator/publications.md#beta-retention-policy)
  resolves the duplicate policy question in SNP-21. Live snapshots stay
  disabled. M4-05 was still in progress at this point. Forks can copy credentials,
  an accepted beta risk under SNP-34.
- **S07.** The [compatibility review](../../reports/ins-15-compatibility-2026-12-14.md)
  recovered the lab02 object store version and the original lab01
  cloud image digest. The November desktop run recorded Chromium
  148.0.7778.0. INS-15 remains open for the original M1 browser.

## Component acceptance and host observations

- **M1-01 completed.** The [component review](../../reports/m1-component-review-2026-12-14.md)
  covered all five Linux command dependency lists and two linked service
  binaries. At `43808cddb`, 47 native race tests and 12 PostgreSQL
  executions passed. At `44d9bbe80` the full migration and operations
  suites passed 110 and 23 top-level tests respectively without skips.
  Independent review confirmed task coverage. This was the fourth
  task completed out of 50. Installed restart and revocation tests,
  history retention and G1 remain open.
- **S07.** The [G0 review](../../reports/g0-gap-review-2026-12-14.md)
  records evidence and outstanding work for all twelve M0 tasks.
  The [boot marker check](../../runbooks/lw18-preinstall-inventory.md#review-the-historical-boot-workaround)
  failed its new tests before implementation. At `0095b5429` all 17
  synthetic inventory tests passed twice, including an independent
  run. The review checks the command line digest and boot identity.
  No host was probed. REL-09 remains open.
- **S34.** The [offline journal check](../../reports/s34-journal-configuration-2026-12-14.md#service-routing)
  now distinguishes service output routing from host settings. No
  retention period or delivery destination was selected.

## Recovery view and candidate review

- **M4-05 completed.** At `5c2bfd537`, [Chromium, CLI and PostgreSQL](../../reports/s22-snapshot-browser-2026-12-14.md#source-disk-size-and-retention)
  confirmed the difference between captured sizes and current reservations.
  The four dashboard scenarios passed and cleaned up. The focused suites
  passed 38 executions without skips. Live capture is disabled. SNP-25
  is accepted for beta. Independent-host recovery remains open. Five tasks now meet their
  recorded criteria. No gate changed.
- **S09 and S17.** Both [new archives](../../reports/format4-rebuild-2026-12-14.md#recovery-view-build)
  passed local staging checks. Their [guest agent](../../reports/m2-image-review-2026-12-14.md)
  differs from the one inside both December templates. Require fresh
  builds for this candidate.
- **S13.** The [lifecycle review](../../reports/m2-lifecycle-review-2026-12-14.md)
  records 28 PostgreSQL and 14 Linux test passes. Installed cancellation
  during launch and serial diagnostics tied to that runtime remain open.

## Tracker verification and snapshot readback

At `4d7853e44`, the milestone check began comparing the plan with
live task states while retaining historical CSV fields. In an isolated
copy, moving one completion back to in progress in the plan alone
failed the check. Both vet modes and strict documentation checks passed.
At `803b55dcc`, the [browser and CLI](../../reports/s22-snapshot-browser-2026-12-14.md#historical-durability-and-local-availability)
distinguished the historical disk guarantee from current availability.
Both retained R8 receipts matched the readback driver. M3-05 remains
in progress.

### Image rebuild, terminal fixtures and snapshot interruption

The [four image builds](../../reports/desktop-rebuild-2026-12-14.md)
at `5c2bfd537` reproduced both disk pairs. The guest agent matches
the staged archive. Six desktop metadata files differed. The
[transaction review](../../reports/m5-transaction-review-2026-12-14.md)
covers the 100 disk cycles. All 24 additional PostgreSQL checks passed.
[Direct Firecracker S0(a,b)](../../reports/firecracker-cut-2026-12-14.md)
passed on the read-only minimal image. The test copies were removed,
lab02 shut down gracefully and the shared gate reopened. No installed
abort, remote suspend or change to archive ownership occurred.

The [terminal and desktop review](../../reports/m3-terminal-desktop-review-2026-12-14.md)
covers the 16 KiB boundary and offline client build. The subsequent
`87bb92652` adds S1 progress checks and ten source pins. Independent
review matched all 23 pins to the merged sources and all ten pin tests
passed. Both additional [Mac clients](../../reports/m3-client-builds-2026-12-14.md)
reproduced from clean builds. [Cold navigation](../../runbooks/m3-cold-navigation.md) has
a separate fixture at `8ea18100d`. Its ten simulated tests passed.
Actual page review and installed stream and fault drills are outstanding.

### Minimal image metadata readback

After the [first shutdown](../../reports/firecracker-cut-2026-12-14.md#lab-return),
a fresh parent and VM inventory, reserve check and gate drain preceded
a short lab02 boot at 08:21 UTC. The coordinator read only five build
records from each of the two new minimal candidates through the
UUID-bound guest agent. Both manifest and checksum list hashes matched
the original verifier receipts. The [minimal reader](../../reports/rel12-minimal-2026-12-14.md#retained-package-records)
confirmed all 126 package records and matching input pins. The
unsigned minimal and desktop inventories cover 129 and 336 entries
respectively. Neither establishes signed or installed coverage.
No installation, archived marker change or guest workload occurred.

Lab02 shut down gracefully again at 08:22 UTC. All eight new parent
observations matched the reference except for time. Lab01 remained off
with autostart disabled. The fully allocated CI guest retained ID 1.
The last check at 08:22:43 UTC showed 124,266,061,824 bytes free and
70,254,141,440 projected after active growth. Only the approved exclusion
of lab01 growth applied. The raw all-disk verdict remained negative.
Two final inventories matched and the shared gate and backup reopened.

### Baseline and control plane recheck

The [December baseline](../../reports/m0-baseline-2026-12-14.md)
separates three direct boots from 100 nested disk cycles. The
[M1 recheck](../../reports/m1-recheck-2026-12-14.md) at `62b4e94df`
passed 371 Node tests, the four dashboard workflows, standalone
administration and the selected Go suites. Later commits `b5730c16c`
and `4b7321172` bind the original desktop socket and package cold
navigation separately. The [offline package](../../runbooks/m3-cold-navigation.md#offline-packaging)
passed independent review with seven staging tests on Python 3.9
and 3.12 and 28 Node tests. Installed navigation remains held.

### Host inventory and installation candidate

The [dashboard fix](../../reports/m1-inventory-2026-12-14.md#dashboard-correction)
and [installer refusal checks](../../reports/m1-recheck-2026-12-14.md#reboot-marker-and-plan-review)
were included together in the local [9d1808855 rehearsal](../../reports/format4-rebuild-2026-12-14.md#inventory-and-preflight-build).
Its guest agent matches both rebuilt templates. The full inventory has
2,322 bytes free. The [smaller trial export](../../reports/s29-joint-flow-2026-12-14.md#isolated-linux-check)
remains a proposal. At `52143ab06` a separately reviewed
[restart checker](../../reports/m1-format4-2026-12-13.md#r2-process-continuity-review-on-14-december)
passed synthetic process-identity tests. It cannot replace installed R2.

At `9d1808855` all 375 Node tests and all five Chromium workflows
passed. The disposable database had no fixture schemas left. The Linux
ARM64 container passed 72 top-level checks across the hostruntime,
helper, guest protocol and operations selections. The privileged
`TestTransitionSpawnGuardRefusalSettlesOnRealBoot` skipped. The separate
host-path inventory guard passed. At `572f06041` the [storage guide](../../operator/known-gaps.md#linux-guest-container-layers)
distinguishes workspace storage from proposed development-image layer
paths. Neither current Linux template includes a container engine.

At 08:33 UTC both approved hourly offers still showed empty stock in
both Paris zones. The project had no rented server. The remaining lab
window cannot accommodate an uninterrupted 72-hour soak.

### Synthetic recovery checks

The [memory and state fixture](../../reports/checkpoint-publication-2026-12-14.md#synthetic-encryption-and-key-recovery)
at `9a382723d` recovered the original synthetic digests. The key model
at `c8d7d433a` and `1168ce6c9` tested rotation, scope and revocation.
The real decoder still refuses the proposed mode. No provider, protected
publication or recovery path was activated.

The `9d1808855` Python 3.12 policy run selected 227 of 235 files.
It counted 3,038 tests with 84 skips, two [listed historical installer
failures](../../ci.md) and zero retries. The seven archived files and
one root-only APT fixture remained outside this run.

At the same revision the macOS ARM64 Go 1.27.3 race run passed 127
packages in the CI unit selection. It excluded the separate hostruntime,
checkpoint and nodeclient jobs and skipped the nested-mount inventory
case. The Linux source checks above cover their named selection only.
Independent review matched both archives, all 8,134 staged files, 102
migrations, five binary SPDX documents and the guest agent digest.
The later synthetic encryption tests were verified separately.

## Replay and restore verification

A clean export of `f9896c734` passed 20 selected top-level race tests
on macOS ARM64 across HTTP, machine storage and checkpoint packages.
The disposable PostgreSQL 16.16 cluster retained zero test schemas and
stopped. The run included [Chromium reconnect](../../reports/s42-machine-replay-2026-12-14.md#native-event-stream-reconnect),
[collection while a receipt was blocked](../../reports/local-storage-recovery-2026-12-13.md#collection-during-restore-completion)
and [competing retries](../../reports/release-n-lw8-disk-2026-12-13.md#restore-evidence-review).
The later quota test ran separately.

Review matched all 1,600 published disk measurement fields to the
redacted records. The harness correction applies to future CLI replay
observations only. The [encrypted layout experiment](../../reports/checkpoint-publication-2026-12-14.md#synthetic-encryption-and-key-recovery)
uses synthetic data and a simulated external key manager. No installed
role or release gate changed state.

## Owner decisions and isolated acceptance

On 14 December the owner accepted [SNP-25](../../security/findings-register.md#snp-25)
for cleanly stopped paired disks on the source host. Five PostgreSQL
tests ran twice under the race detector at `1072f7adf`. They covered
capture locking and accounting, refusal after an unconfirmed shutdown
or restart, restore identity and recovery charges. Both historical R8
readbacks matched their 16 comparisons. The selected release still
needs the installed software and file persistence workflow.

- **S18 and S20** verified an [isolated broker crash](../../reports/m3-terminal-desktop-review-2026-12-14.md#pending-write-and-broker-exit),
  a [dedicated browser workflow and separate browser shutdown](../../reports/s20-browser-lifecycle-2026-12-14.md#dedicated-browser-rehearsal)
  and independent gateway lease expiry. Use a separate B1 run. Immediate
  recovery counts. It cannot prove expiry. Require an actual service
  crash during a pending write for installed BRW-25.
- **S25 and S42** verified [XFS writable clones](../../reports/release-n-lw8-disk-2026-12-13.md#offline-xfs-clone-proof)
  and [compiled CLI inventory](../../reports/s42-machine-replay-2026-12-14.md#cli-pagination-and-operation-fields).
  At `a41b68b39` all 23 selected integrated race tests passed including
  real Chromium SSE replay and inventory CLI execution. No test schemas
  remained. Both disposable local VMs were removed.
- **S05, S09 and S29** corrected the [manual account setup example](../../reports/format4-rebuild-2026-12-14.md#absolute-sysusers-path-build)
  and verified two new release archives. The full network inventory
  matched. The [smaller option](../../reports/s29-joint-flow-2026-12-14.md#network-only-export-review)
  needs fresh checks at delivery. Manual control-plane installation
  and replay are still outside the product installer.
- **S39** verified 127 macOS race packages at `38bc4f11f` with the
  same dedicated package and nested-mount exclusions as the earlier
  run. Python selected 227 of 235 files, 3,039 tests with 84 skipped,
  the two listed frozen pre-R8 failures and no retry. Node passed all
  376 tests at `d14288108`. Linux source checks at `a024326c2` passed
  72 tests, with the real-boot case skipped. The path guard passed
  separately. These checks cover different revisions. They do not
  qualify the latest staged build for installation.

## Recovery checks on 14 December

The [terminal broker shutdown test](../../operator/stream-close-reasons.md#terminal-recovery-after-a-gateway-restart)
passed 100 race-enabled runs on loopback. A dispatched write with no reply
remained uncertain. The replacement broker needed a new node registration.
BRW-08 remains open for distributed operation. The
[helper drift test](../../resource-envelope.md#drift-between-observation-and-start)
covered four changes before start. The
[forwarding checks](../../operator/uninstall.md#forwarding-recovery-after-a-reboot)
preserved settings and journals across repeated refusals in Linux fixtures.
No installed reboot or automatic cross-boot rollback was demonstrated.

The [R8 transcript check](../../runbooks/r8-fresh-install-drill.md#check-private-transcripts-before-deleting-the-vm)
passed 15 unit tests including the existing sweep checks and 14 independent
CLI checks on synthetic copies. It checks counts and structure only.
Missing transcripts from earlier drills remain missing.

## Named browser gate and release sources

- **S20 and S39** passed the [strict named gate and guardian cleanup](../../reports/s20-browser-lifecycle-2026-12-14.md#named-profile-and-guardian-verification)
  at `da11da990`. Both synthetic cases passed with one missed sample
  each. The dedicated VM was removed. The installed browser workflow
  still needs a matched image and reviewed driver pins. The clean Node
  run at `5c4b38cbe` passed 376 tests in 25 files without skips.
- **S09** verified the [unsigned disk and runtime companion](../../reports/rel12-guest-inventory-2026-12-14.md#supplemental-disk-and-runtime-inventory).
  On 14 December at 09:49 UTC the [source checklist](../../signed-release-archives.md#source-publication-checklist)
  matched five anonymous downloads against public main at
  `eb20ab6049cd81239ccfb30542890b2256d7885f`. The noVNC patch SHA-256
  was `350b0ab402e1158bd8204b20335be13cc617b0aaf3f87c154adb15bc86ba1d0e`.
  These files match the local `1072f7adf` tree. Its exact source commit
  still needs publication and verification before distribution.
- **S31** verified the simulated rotation round trip at `eb98309d8`
  and `3c2257698`. A stale portrait epoch or an invalid display epoch
  now fails [Android acceptance](../../runbooks/android-managed-acceptance.md).
  At `d4a3044fb` the [host JNI test](../../android-sample-apps.md#offline-native-storage-check)
  passed across two JVMs, including copy isolation and damaged records.
  Installed Android remains pending.
- **S35** verified [capacity at the measured peak](../../reports/s35-soak-evidence-2026-12-14.md#capacity-at-the-measured-peak)
  at `6060f4650`. Incomplete observations fail and prior scrapes no
  longer contribute to the peak. Database freshness and the installed
  72-hour soak remain separate checks. At `beddcc6b2`, [latency readers](../../reports/s35-soak-evidence-2026-12-14.md#latency-measurements-and-recorded-zeroes)
  rejected missing durations and null measurements. Both vet modes passed.
- **S07** found neither approved offer available in either Paris zone
  at 09:44 UTC. Both server lists were empty. No allocation was made.

### Linux and recovery measurements on 14 December

- [XFS replay](../../reports/release-n-lw8-disk-2026-12-13.md#independent-replay-of-the-offline-xfs-measurement) at `3ca404a80` reproduced 16 clone digests and checked all 22 samples after removal. The dedicated-volume test remains open.
- [Interaction measurements](../../runbooks/m0-baseline-measurement-tools.md) at `428a192ba` report full pixel completion separately from header latency. Three local race runs passed with simulated endpoints. Published hardware percentiles still require a dedicated pair.
- [Terminal resize](../../reports/m3-terminal-desktop-review-2026-12-14.md) at `1c2a2af85` preserves resize order across queued input. Native Linux AMD64 passed five additional race runs of `TestPTYResizeReattachAndExit` with a real shell. The browser test used a simulated gateway.
- [Application queue](../../reports/m4-fork-queue-2026-12-14.md) at `f353b65b0` verified a root index and data upload across ext4 image copies. Managed restore on an independent host remains open.
- [Scheduled recovery](../../reports/scheduled-copy-2026-12-14.md#scheduled-takeover-after-a-signing-key-rotation) at `dcc088bff` restored 127 tables on a second disposable PostgreSQL cluster after source removal. Both clusters ran on one computer.
- The [Linux release round trip](../../../scripts/ci/release-roundtrip.sh) from [PR #1122](https://github.com/Shapehost/shapebox/pull/1122) at `9cdfaaaa5` passed on native AMD64 in an offline Go 1.27.3 container. Both receipts and all 17 files matched. The disposable CI archive had SHA-256 `030f5106af32c59f4168f106637f678ba53fb5f44acce7e85a34b9167ec196d5`. The test removed the signing key, scratch directory and container. No distribution or installation followed.

### Format-4 recovery and restart evidence on 14 December

The [optional XFS recovery review](../../runbooks/release-n-format4.md#optional-xfs-recovery-layout)
at `7bbaacd4a` passed 37 installer fixtures and the Python comparison
against a compiled Go verifier. Changing either directory inode invalidated
the synthetic review. The [R2 restart review](../../reports/m1-format4-2026-12-13.md#r2-observer-and-offline-verdict)
now compares four observations against the approved plan, release and
installed configurations. The command tests passed the same sealed fixtures
through both Go reviewers with and without recovery. No host was installed,
restarted or rebooted for these checks.

Keep L01 held. The [Paris qualification failure](../../reports/r8-fresh-install-drill-2026-12-14.md)
recurred on [public main after #1092](../../reports/r8-fresh-install-drill-2026-12-14-second.md).
The same-revision summary confirmed `unverified` at `ipv6-deny`.
The measurement completed. Its cause is still open. Teardown verified
19 checks and the control plane confirmed revocation. Both the second
server and temporary key were removed before the deadline. Preserve the
retained lab02 archives. Require the complete passive LW1 observation
before any R2 workload. The [R4 recovery reviewer](../../reports/m1-format4-2026-12-13.md#recovery-observations-for-r4)
and [private polling workflow](../../reports/m1-format4-2026-12-13.md#private-r4-collection-and-review)
passed synthetic tests for both profiles. The reviewer refused changed
boots, conflicting process records, stale journal events, failed reads
and incomplete settlement. A complete installed watch, independent
action receipts and teardown are still outstanding.

## Milestone evidence updates on 14 December

The [milestone ledger](milestones.csv) now points to the follow-up checks
below. The earlier observations still apply within their original scope.
These checks leave all tracker states and gate decisions unchanged.

| Task | Earlier evidence | Follow-up |
| --- | --- | --- |
| M0-05 | [Per-cycle space and 31 stable post-exit readings](../../reports/release-n-lw8-disk-2026-12-13.md) at `185d6fd5f` | [`fb6ae964f`](../../reports/release-n-lw8-disk-2026-12-13.md#paired-disk-growth-and-cleanup-on-14-december) |
| M0-10 | [Checkpoint and cleanup receipts](../../reports/m0-10-checkpoint-identity-2026-12-14.md) at `d7c595d4f` | [`1cf1c9dce`](../../reports/m0-10-checkpoint-identity-2026-12-14.md#resume-clock-evidence) |
| M4-02 | [Paired restoration after 36 client exits](../../reports/local-storage-recovery-2026-12-13.md#paired-disks-after-process-death-on-14-december) at `7fc89536d` | [`a0cbcbedd`](../../reports/m4-02-offline-restore-2026-12-14.md) |
| M4-04 | [Collection deferral during restore completion](../../reports/local-storage-recovery-2026-12-13.md#collection-during-restore-completion) at `f9896c734` | [`9561fc610`](../../reports/s22-s24-snapshot-release-2026-12-14.md#quota-changes-during-collection) |
| M5-02 | [Resume and predecessor collection evidence](../../reports/release-n-lw8-disk-2026-12-13.md#restore-evidence-review) at `a12fc416f` | [`fb6ae964f`](../../reports/release-n-lw8-disk-2026-12-13.md#paired-disk-growth-and-cleanup-on-14-december) |
| M6-04 | [Typed APK refusals, fork identity and cleanup](execution.md#parallel-source-checks) at `dc754a624` and [final source readback](../../reports/s31-android-fork-write-2026-12-14.md#final-source-readback) at `4c242a0b5` | [`bd6b670fd`](../../reports/s31-android-graphics-2026-12-14.md) |
| M6-05 | [Template limitations and copied identifiers](../../android-limitations-and-fork.md) | [`e12fe12d8`](../../runbooks/android-managed-acceptance.md#local-validation-no-lab) |
| M7-01 | [Sealed recovery and scratch identity](../../reports/scheduled-copy-2026-12-14.md) at `6a64a7267` and [scoring at `6f154436b`](../../runbooks/control-plane-dr-drill.md#measurements-this-produces) | [Local interrupted takeover and fresh retry at `8e3b11c6a`](../../reports/s32-interrupted-restore-2026-12-14.md) |
| M7-02 | [Issuer outage and per-tenant checks](execution.md#integrated-build-and-interruption-tests) | [Local create and stop during database outages at `36cf6e6e0`](../../reports/s35-database-outage-http-2026-12-14.md) |
| M7-05 | [Absolute sysusers path build and staging](../../reports/format4-rebuild-2026-12-14.md#absolute-sysusers-path-build) at `1072f7adf` | [`5319f8aec`](../../reports/merged-build-2026-12-14.md) |

M4-04 also includes the [quota reuse check](../../reports/local-storage-recovery-2026-12-13.md#collection-during-restore-completion)
at `45e9b0142`. A lost acknowledgement after collection allowed one
replacement. Replaying that replacement did not charge the project twice.
The follow-up introduced a competing quota reduction.

For M7-05, `5319f8aec` identifies the tested source. The build report
landed separately at `3489349b4`. Distribution remains on hold.

### Native Linux journal and command checks

At `32b1d1427` on 14 December, a disposable native Linux AMD64
container ran Go 1.27.3 with networking disabled, a read-only module
cache and temporary fixture directories. The full command packages
passed 51 top-level node-agent tests and 95 Shapebox CLI tests with
no skips. This includes the previously platform-dependent trust stage.

The focused selection passed 72 service installer tests and three
CLI tests, including authenticated upgrade journal replay, interruption
and recheck. The selection matched no node-agent tests, so the node-agent
count above comes from the separate full command run. To repeat the
selection in an isolated Linux test environment use

```sh
go test -count=1 -timeout 8m -v -run '^Test(Upgrade|.*Interruption|.*Issuer|.*Journal|NodeTrustStage|AgentStartup)' ./internal/serviceinstall ./cmd/shapebox ./cmd/node-agent
```

The first restricted fixture setup could not write under `/run` and
`/root` or change ownership. With private tmpfs mounts and ownership
support, the full installer package had 202 top-level passes, 19 skips
and one failure. Three device fixtures in
`TestSEC65HostileRecordsRefusedByForwardingDrain` returned
`operation not permitted` during setup. The broader suite remains open.
All test containers were removed. Both lab nodes stayed off.
No installed service, issuer or upgrade was exercised.

### Workflow and backup observations

The [snapshot reader](../../runbooks/m3-05-offline-snapshot-readback.md)
at `f5e6e375b` checks the root and data device numbers before accepting
either hash set. The [persistent workflow](../../runbooks/linux-user-workflow.md)
at `3c35867f2` requires two distinct boots and installed package state.
The CLI regression in `ba7460add` exercised four lifecycle operations
through loopback HTTP and PostgreSQL 16.16 with simulated node reports.
Refresh merged pins before installed tests. At `f9143d0c1` the
[backup alert](../../runbooks/alerts.md#shapeboxbackupstatusmissing)
detected missing status from one dedicated target while another still
reported. Prometheus 2.55.1 and 3.7.3 passed the rule tests offline.

The [boot harness](../../../scripts/lab/README.md) at `86cad7311`
records both initial disk hashes and retains the private run directory
on uncertain cgroup cleanup. Five offline tests passed. No new installed
boot or cleanup was attempted.

## Timing and workspace checks on 14 December

- M0-11 retains the [measured baseline](../../reports/m0-baseline-2026-12-14.md).
  The [boot timing checks](../../reports/m0-boot-timing-2026-12-14.md)
  at `6ed2c3909` and [terminal and desktop checks](../../reports/m0-interaction-deadlines-2026-12-14.md)
  through `f0ee1930e` used simulated observations. Dedicated measurements remain open.
- M1-04 and M7-02 now check a [drained workspace](../../reports/m1-fleet-preflight-2026-12-14.md)
  against the proposed profile and retained routes at `81e46ff75`.
  Five Linux installer tests passed three times with the pending completion
  journal changes. Planning with a matching profile succeeded under the
  idle helper lease. These fixtures did not exercise a live handoff.
- M7-04 [HTTP percentile validation](../../reports/s34-http-ranks-2026-12-14.md)
  at `a707ee77f` refused nine inconsistent summaries. The installed
  capacity ladder, owner review and uninterrupted 72-hour soak remain open.

## Authority and restore checks on 14 December

The [assignment witness rehearsal](../../reports/teardown-witness-loopback-2026-12-14.md)
connected the control-plane responder and stopped-node reader over mutual
TLS on loopback. Nine cases passed three times with the race detector.
A shared stale view could still satisfy both readers. Live checkpoint
custody and a locked comparison on an installed node remain open.

The [fenced restore rehearsal](../../reports/upgrade-fenced-history-2026-12-14.md)
used two disposable PostgreSQL clusters on one computer. The same signed
issuer head described snapshots before and after a completion, with
different outcomes. Both refused the later issuer head. The completion
and node journal were synthetic. No upgrade or rollback ran on a node.

## Evidence checks on 14 December

- S31 retained [clock observations](../../reports/m0-10-checkpoint-identity-2026-12-14.md#resume-clock-evidence)
  at `1cf1c9dce`. The simulation now rejects a changed final skew and
  invalid tolerances. The Android command and acceptance suites passed
  under the race detector in a combined local export. Installed M0-10
  evidence is still required.
- S39 verified [journal content](../../reports/s39-parent-capacity-rechecks-2026-12-14.md#linux-journal-verification)
  at `9a5910ef0` using synthetic callbacks. Both Linux and macOS passed
  all 56 parent tests. A 220-unit Linux run rejected a same-size change
  in the second block. Preserve the existing lab archives.
- S09 compared the [four browser versions](../../reports/merged-build-2026-12-14.md#public-browser-version-comparison)
  with the public source at `5319f8aec` using `4fc0e2b0d`. All 17
  extracted files matched the signed manifest. Repeat with the selected
  distribution build before approving delivery.

## Pinned recovery receipts on 15 December

S32 repeated the [local recovery drill](../../reports/s32-pinned-recovery-2026-12-15.md)
three times after removing the source. All six refusal probes passed each
time, including a whitespace-only change to the installed receipt. A
separate test at `27ee5370d` confirmed that a closed output pipe reports
the committed restore and returns failure. L12 still needs independent
custody, source fencing and installed recovery evidence.

## Review after interrupted operations on 15 December

- S04 tested a [one-use challenge](../../design/teardown-inventory-issuer.md#one-use-review-rehearsal).
  One claimant out of sixteen succeeded. A separate process rejected both
  a complete spent marker and an empty marker left by interruption. The
  fixture requires trusted storage and cannot detect storage rollback.
- S08 tested a [reserved upgrade grant](../../design/upgrade-issuer.md#read-only-comparison-after-interrupted-publication)
  against the independent checkpoint and the issuer history. A pending
  grant must still match the maintenance review. A committed grant can
  be identified after expiry. Neither result authorizes a new grant.

Both assignments remain blocked on independent custody and installed
evidence. Neither offline check changes a live decision.

## Next dispatch

1. **L08D with S29** verified [100 cycles and settlement](../../reports/release-n-lw8-disk-2026-12-13.md#terminal-verification) for `service-split-42deeea7e95b`. The [32 retained markers](../../reports/release-n-profile-sequence-2026-12-13.md#post-l08d-marker-check) block L01. Preserve them. The isolated fixtures have settled. Require a new preflight before another host action.
2. **S04 with S12 and S38** need independent authority and witness inputs for the stopped-node comparison. The locked fixture uses synthetic inputs. Keep L14 held.
3. **S03 and S08** need an authenticated issuer, independently published current head and retained historical proofs. Keep apply blocked until authority, interrupted recovery and S04 prerequisites are met.

The owner controls signing custody, issuer mapping, human security review, capacity and recovery targets. Keep lab01 off. Lab02 is off. Any later approved operation requires fresh identity, capacity and coordination checks. The earlier rental ended. See [resource prerequisites](README.md#lab-sequence-and-external-dependencies) before allocating another host.

## Heartbeat and shutdown checks on 15 December 2026

The [fourth Paris rehearsal](../../reports/r8-fresh-install-drill-2026-12-14-fourth.md)
ran on 14 December UTC. Two qualifications succeeded, then a stale heartbeat
blocked workload registration. The following checks target later changes.

- S12 reproduced the stale and missing-generation transitions on a temporary
  PostgreSQL 16 cluster with three race-enabled passes (`244ebfa77`).
  The former recovered on a fresh heartbeat. The latter required a new
  accepted qualification even after the original generation returned.
- S12 and S17 tested [timing and full verification](../../generation-measurement.md#heartbeat-timing)
  at `5e175dc08`. Linux AMD64 passed 25 selected agent, helper and client
  tests and 55 selected runtime checks. One separate opt-in real-boot
  transition test was skipped. Cross-target integration vet passed.
- The initial broad runtime selection lacked a machine ID, protected
  temporary paths and file ownership capabilities. A separate attempt
  filled the compiler tmpfs. The final AMD64 runtime selection used an
  ephemeral machine ID and separate compiler scratch. Ownership and
  journal checks ran separately in offline Linux ARM64 Colima. The
  extended fixture selection needed MKNOD for an inert device. All 63
  selected checks passed with that capability, including the shutdown
  diagnostics in `d247f3a57`. Cold fixtures used the unsupported-reflink
  fallback. This gives no installed clone credit.
- The macOS race selection passed agent, runtime and helper tests.
  Node-client tests require Linux openat2 and failed on macOS. Their
  selected Linux run passed. No support for macOS node operation is implied.

Sustained installed readiness, qualification renewal under load, the
helper shutdown cause and the remaining R8 steps are open. Remote suspend
remains disabled. The run did not qualify two physical hosts.

### Renewal after a slow qualification

The 82–83 second receipts from the fourth installation exceeded the
previous one-minute renewal window. Commit `7a6e1a251` uses the last
accepted duration to [schedule renewal](../../operator/nodes.md#qualification-renewal-timing)
without extending validity. At `2a4634cf7`, 48 selected Linux AMD64
client tests passed in short mode, including restart, earlier renewal
and lost readiness. The skipped history test passed separately. At
`f6a7a1655`, two simulated 1,150-cycle histories passed on Linux AMD64.
One used the earlier 867.5-second interval and the other used 735 seconds
to stress retention at the fastest ordinary rate for a successful smoke.
Both covered restarts, two generation changes and a refusal interval.
These are simulated history ages. They do not measure installed uptime.

The next [workload drill](../../runbooks/r8-fresh-install-drill.md#6-workload-25-min)
must distinguish advancing heartbeats from repeated reads of a single
sequence. Verify renewal under workload and record any loss of readiness.

## Audit attribution and installation evidence on 15 December 2026

At `6ae3278f0` three HTTP integration tests passed together under the Go
race detector against disposable PostgreSQL. The 172-route cross-node
matrix checked the audit table alongside authorization state and examined
new events on 26 certificate-scoped routes. A second enrolled node could
neither settle nor replay a valid suspend receipt for the first node.
The suspend and ordinary resume tests matched the recorded certificate
and receipt digests to the exact inputs and found one completion after
replay. These tests use synthetic receipts. They do not prove installed
suspend or remote recovery.

The [staging review](../../reports/s05-staged-binary-replay-2026-12-14.md)
at `4b712b37c` refused metadata changes during review on macOS and Linux
ARM64. LAB-18 still needs installed delivery. The installer identity matrix
and service replay test also passed locally. The [R8 reboot instructions](../../runbooks/r8-fresh-install-drill.md)
now distinguish mount and device renumbering from a change of filesystem.

Two disposable builds of `d80d31278` matched. macOS and isolated Linux
verified the same 17 release files. All ten anonymous source downloads
matched the public revision and four browser licenses matched the notices.
These checks cover offline preparation only. Installed workload readiness,
renewal and shutdown after the heartbeat changes remain unverified.

At `31b64d6f9` all three tests passed together again under race detection
with a positive rotation case. A separate local mutation using the wrong
presented certificate caused the attribution assertion to fail as expected.
The step 8 comparison accepted both unchanged and renumbered devices in a
simulated new boot. It refused seven synthetic cases including a changed
machine ID, filesystem or inode and missing boot evidence. An installed
reboot still needs an independent observation.

## Recovery and signed history on 15 December 2026

At `5f33d1202` all 49 top-level audit tests passed with race detection
and integration enabled on disposable PostgreSQL. Six teardown and two
audit CLI tests passed in a second isolated run. The documentation checks,
machine unit tests and vet of the audit, recovery and machine packages
also passed.

- S37 compares an externally supplied signed history with a read-only
  database snapshot. The [checkpoint test](../../../internal/audit/checkpoint_integration_test.go)
  distinguishes rewritten signed history from a shorter unsigned tail.
  See [the limits](../../design/audit-log.md#detached-checkpoint-verification-on-15-december-2026).
  Only test keys were used. No production checkpoint writer or export ran.
- S04 rejected eight invalid combined requests and five invalid standalone
  requests before opening the restricted audit connection. The control
  requests reached that connection. Live witness and authority remain
  required before L14.
- S08 rechecked the locked journal and proposal deadlines across witness
  calls. [The offline Linux tests](../../reports/upgrade-journal-witness-window-2026-12-15.md)
  do not authorize apply or establish installed recovery.
- S32 rejected conflicting field names and completed an encrypted
  [two-cluster takeover rehearsal](../../reports/s32-restore-evidence-2026-12-15.md).
  The independent installed target and guest checks remain open.

## Detached checkpoint comparison on 15 December

S37 ran seven focused audit CLI tests under the race detector at
`c84adc833` with a disposable PostgreSQL 16 cluster. The
[split-role test](../../../cmd/shapebox/audit_checkpoints_integration_test.go)
refused a writer, verified both fully covered and unsigned-tail histories,
then reported a signed mismatch at sequence two without claiming coverage.
Three repeated tests also checked invalid signatures and blank database URLs.
The [operator procedure](../../operator/audit.md#compare-detached-checkpoints)
requires independent custody of the current file digest and initial trust
inputs. At `abf5b012a` the [cadence test](../../../internal/audit/checkpoint_input_test.go)
verified 115,200 synthetic signatures in 59,216,895 bytes, equivalent to
400 days at five-minute intervals. It did not process real events or
exercise database comparison at that volume.

At `323bad2d22bf19ac3badc5bd7a6f87f50ca11dfd`, the
[PostgreSQL comparison](../../../internal/audit/checkpoint_cadence_integration_test.go)
passed in 19.50 seconds on macOS ARM64 with Go 1.27.3. The recorder wrote
115,200 synthetic events to a disposable PostgreSQL 16.16 cluster on
loopback with the append-only triggers enabled. After revoking audit write
access, the test signed one checkpoint per event with a fixture key.
The parser accepted 58,756,095 bytes. The verifier covered every event
without an unsigned tail. Changing the final checkpoint hash and signing
it again returned `anchor_mismatch` at sequence 115,200 with no coverage.
The temporary cluster was stopped and removed.

To repeat on a disposable superuser test database, set
`SHAPEBOX_TEST_DATABASE_URL` and require an explicit pass.

```sh
SHAPEBOX_TEST_AUDIT_CADENCE=1 go test -tags integration -count=1 -v -timeout=5m \
  -run '^TestCheckpointCadencePostgreSQL$' ./internal/audit
```

Only checkpoint timestamps simulated five-minute intervals. The database
clock supplied event times during the run. This checks record count and
comparison behavior, with no evidence of sustained load or 400-day expiry.
Production signing, export, freshness and retention enforcement remain open.

## Locked teardown comparison on 15 December

S01 and S04 reproduced stale previews during the final authority call.
The [full comparator rehearsal](../../design/teardown-inventory-issuer.md#full-paired-comparator-rehearsal-on-15-december-2026)
passed 15 cases after the fix, alongside 54 separate locked review cases.
The synthetic plan retained both blockers. INS-46 and L14 remain open.

## Timing, lifecycle and restore retries on 15 December

- S12 measured [two heartbeat gaps](../../reports/heartbeat-spacing-2026-12-15.md).
  The longer case exceeded freshness by 4.030 seconds. Both scripted
  helper operations succeeded. Keep installed workload acceptance open.
- S31 reproduced four false passes at `0ce493132`. The updated
  [Android driver](../../../internal/androidacceptance/driver.go)
  rejects retained taps and duplicate taps across cold restart, and
  changed agent epoch or profile after warm resume. A simulated
  100-cycle run passed. Installed M0-10 remains outstanding.
- S23 repeated the [offline restore](../../reports/m4-02-offline-restore-2026-12-14.md)
  with a changed upload source and a lost cleanup response. Both formats
  passed five focused race-enabled runs on an in-memory backend.
  Independent storage and second-host recovery remain unverified.

## Host observation checks on 15 December

- S12 measured [paired disk verification](../../reports/profile-disk-verification-2026-12-15.md#policy-observation-implementation)
  in Linux temporary storage. The [R8 sample review](../../runbooks/r8-fresh-install-drill.md#offline-heartbeat-review)
  checks pre-workload observations separately. Neither establishes sustained
  installed readiness.
- S17 checked [real Unix socket permissions](../../reports/m0-api-socket-observation-2026-12-13.md)
  in five isolated Linux runs. Installed Firecracker checks remain open.
- S16 used the [filesystem sample times](../../reports/release-n-lw8-disk-2026-12-13.md)
  for XFS recovery. Existing observations still satisfy the timing rules.
  No new volume or installed campaign ran.

## Merged build and governance review on 15 December

The [#1145 rehearsal](../../reports/merged-build-2026-12-14.md#paired-observation-candidate-on-15-december)
verified both builds, the exact record and ten public downloads.
The [G2 inventory](../../reports/g2-integration-delta-2026-12-15.md)
records the comparison across all eight areas and the redacted history
scan. A fresh GitHub readback at 04:05 UTC confirmed G1 ruleset 29519131
on both branches. The owner review, production signing and formal release
decision remain open.

## Guest images and process restarts on 15 December

- [Four image builds](../../reports/desktop-rebuild-2026-12-15.md) verified
  the guest agent from `4b4fd2469`. Each pair matched on disks and package
  inputs. Six desktop metadata files differed. Lab02 shut down cleanly.
  Installed L02 acceptance remains open.
- [INS-13](../../reports/oidc-process-restart-2026-12-15.md) exercised login
  across separate processes against an isolated database. Deployment-specific
  provider and MFA checks remain open.
- [CKP-21](../../reports/checkpoint-publication-2026-12-14.md#interrupted-artifact-writes-on-15-december)
  exercised four interrupted artifact writes. The combined branch passed
  three race-enabled repetitions. Installed recovery remains open.

## Audit boundaries and recovery admission on 15 December

- [S37](../../operator/audit.md#compare-the-retention-boundary) now compares
  a signed checkpoint with the final event in the continuous expired prefix.
  The [database test](../../../internal/audit/retention_checkpoint_integration_test.go)
  includes a concurrent commit between pages. Hold status remains unknown.
  Real checkpoint export, custody and expiry enforcement remain open.
- [CKP-26](../../reports/s28-restart-ancestry-2026-12-14.md) refused a
  substituted collection receipt after restart and warm resume. Restoring
  the original receipt permitted retry. Installed histories remain open.
- [SNP-15](../../reports/s23-compressed-admission-2026-12-15.md) verified
  refusal and accounting with a simulated independent backend. Compressed
  admission stays disabled and independent durability remains unqualified.

## R8 renewal and shutdown on 15 December

A [scripted renewal](../../reports/heartbeat-spacing-2026-12-15.md#renewal-with-work-before-the-receipt)
took 133.113 seconds between heartbeats. [Paired checks](../../reports/profile-disk-verification-2026-12-15.md#qualification-and-final-source-checks)
now cover both admission and final source verification. The node records
the [entire smoke call](../../observability.md) separately from the receipt.
The [shutdown regression](../../reports/r8-fresh-install-drill-2026-12-14-fourth.md)
distinguished a canceled third admission from an idle shutdown after two
successful receipts. The actual shutdown cause and installed renewal
timing remain open. No change to execution grants or inventory freshness.

## Register and image evidence on 15 December

At 05:31 UTC GitHub confirmed G1 ruleset 29519131 on both branches and
private vulnerability reporting enabled. The [G2 review](../../reports/g2-integration-delta-2026-12-15.md#dispositions-at-the-same-revision)
at `d11f934e6` accounts for 39 mandatory fixes, 90 sampled fixes and
225 dispositions across eight areas. The remaining 346 fixes fell
outside the sample. GOV-01 still needs final changes, matched test
evidence and the dated human decision.

- The [metadata readback](../../reports/desktop-rebuild-2026-12-15.md#lab-handback)
  ended with lab02 shut down and both inventory checks complete.
  [Unsigned inventories](../../reports/desktop-rebuild-2026-12-15.md#offline-software-inventories)
  cover 126 minimal and 332 desktop packages. Verify the signed release
  and selected images together before installation.
- [SEC-90](../../reports/s38-sec90-journal-coverage-2026-12-15.md)
  passed 196 Linux journal checks. [SEC-82](../../reports/sec82-journal-readers-2026-12-15.md)
  passed seven Linux checks including the privileged case. Remaining
  readers, full policy execution and installed fleet coverage stay open.
- [S29](../../reports/network-manifest-g2-2026-12-15.md) verified both
  inventories at `31dcfb7b2`. The full manifest had 138,856 bytes
  remaining. Repeat on the selected build.
- The [LNX-15 follow-up](../../reports/g2-sample-runtime-2026-12-15.md#lnx-15-follow-up)
  covers query failures and reservation state. The historical M5 release
  root assertion still fails outside its [CI exception](../../../scripts/ci/python-tests.sh).
  At `6ec0b3898` the four new Go unit tests and the two PostgreSQL
  machine tests passed under the race detector. All 36 Python inventory
  tests passed including the retained runtime document digest.

## Offline upgrade, teardown and audit checks on 15 December

- [INS-01](../../design/node-service-upgrade.md) now checks the installed
  memory budget and observed total even with policy alone. Four invalid
  observations passed before the fix. Linux rejected drift under the
  review lock. The installed interruption and rollback drill remains open.
- [INS-46](../../design/teardown-inventory-issuer.md#ordinary-and-warm-forks-under-the-same-lock)
  exercised two histories, including two forks and one warm source.
  All 66 offline cases preserved the blockers. No installed plan was issued.
- [SEC-82](../../reports/sec82-route-suspend-2026-12-15.md) exercised
  retired routes and settled suspend history. Six Linux runs passed.
- [SEC-07](../../design/audit-log.md#8-implementation-status) now has
  offline replay from a signed predecessor. Before `67846971c` the
  verifier accepted a sequence wrapping from the largest to the smallest
  signed 64-bit value in a synthetic chain. The regression now refuses it.
  The PostgreSQL fixture left all events intact. Hold authority, export
  custody and enforced expiry are still outstanding.

## Release and integration evidence on 15 December

- The [real two-build test](../../../scripts/lab/test_release_n_build.py)
  at `85a22a8734a5595e19eb4eda53ebc5c81c9cd1f4` reproduced the archive
  with SHA-256 `917711034ab26abd1fe60f3d9b0f6e7da33e4f5b872aec8ad5b181c3b8f708a2`.
  Matching changes to the product, toolchain, format and archive in
  both builds failed verification. Substituting the disposable public
  key also failed. Restoring the inputs reproduced the original record.
  The test removed the private output and checkout. Production signing,
  delivery and installed qualification remain open.
- At `a1e72b6bd` the audit race suite passed 58 top-level tests and
  skipped two opt-in cadence cases. With `SHAPEBOX_TEST_AUDIT_CADENCE=1`
  all 60 passed on disposable PostgreSQL 16.16. The five-minute cadence
  model used 115,200 events and 58,756,095 checkpoint bytes with no
  unsigned tail. Simulated timestamps do not demonstrate 400 days of
  operation or automated expiry.
- At `1efb03563` six [migration checks](../../reports/s36-migration-confirmation-2026-12-14.md)
  and five audit tests passed with race detection. They included retry
  with populated history across 0099 to 0100, interrupted 0102 with
  0101 committed, and read-only suffix replay from a signed checkpoint.
- [Local alert delivery](../../reports/s34-alertmanager-delivery-2026-12-14.md#envelope-and-webhook-checks-on-15-december)
  passed with stricter envelope and webhook checks. Installed monitoring
  and owner receipt remain open.

## Local acceptance checks on 15 December

These checks use separate source revisions. No installed requirement,
milestone or owner decision changes on this evidence.

| Area | Verified result | Evidence still needed |
| --- | --- | --- |
| Installation | [XFS paired staging](../../reports/heartbeat-spacing-2026-12-15.md#offline-paired-disk-staging-on-15-december) passed. Three [read-only observers](../../reports/format4-lab-payloads-2026-12-15.md) passed fixture checks. | Reviewed observer pins and configured metrics |
| Lifecycle | [Stop replay](../../design/authorized-stop-retry.md#existing-stop-checks-verified-offline) refused mismatched evidence. [Console attribution](../../reports/m2-lifecycle-review-2026-12-14.md) survived an injected cancellation. | Interrupted shutdown recovery and bounded launch cancellation |
| Access | [Local password streams](../../design/identity-access-matrix.md) respected membership and password changes. [HTTP/2 preview retry](../../runbooks/preview-domain.md#reproduce-the-http2-route-retry-on-loopback) required a fresh connection. | Installed browser isolation, real provider and public TLS |
| Storage | [Interrupted transfers](../../reports/m4-02-offline-restore-2026-12-14.md#node-retry-and-abort-threshold) did not trigger a corruption abort. [Linux storage tests](../../reports/s39-storage-memory-2026-12-15.md) passed after an observed memory kill. | Independent provider and host restore with guest boot |
| Suspend | [Synthetic encrypted retries](../../reports/checkpoint-publication-2026-12-14.md#encrypted-object-retry-on-15-december) required the exact staged ciphertext. [Guest probes](../../reports/s28-clock-replies-2026-12-14.md) rejected mixed replies. | Keep remote suspend disabled pending protected transfer, external key management and fencing. Verify installed network resume separately. |
| Android | [Cold preflight](../../runbooks/android-persistent-acceptance.md#cold-admission-before-allocation) checks affinity, RAM and run space twice. | Managed cold reopen, two cycles and 100 installed cycles |
| Recovery | [Fencing evidence](../../reports/s32-restore-evidence-2026-12-15.md) rejected incomplete counts. [Audit replay](../../operator/audit.md) checked retained and restored histories. | Independent recovery, backup binding and automatic expiry |
| Capacity | [Terminal samples](../../reports/m0-interaction-deadlines-2026-12-14.md) require continuous offsets. [Concurrent restore waits](../../reports/s35-soak-evidence-2026-12-14.md) overlapped simulated pressure. | Installed workloads, 72-hour soak and D-06 decisions |
| Release | [Five unsigned programs](../../reports/s09-build-settings-2026-12-15.md) matched across two builds. The [owner packet](human-review.md) records both December lifecycle failures. | Signing custody and owner review |

The [15 December provider check](../../reports/lw18-provider-check-2026-12-15.md)
found four defaults that use every disk. The provider accepted a single-disk
Ubuntu schema for each. The Amsterdam order stopped at one unit and
cleanup passed. Physical admission and two-host recovery remain open.

Further checks on 15 December used local fixtures.

- At `627f54ad1`, [paired inventory](../../runbooks/lw18-preinstall-inventory.md) rejected repeated OS or data drive serials across hosts and compared processor address widths and reported bugs.
- At `28211ba80`, the [Android harness](../../architecture/android-managed-checkpoints.md) rejected changed initrd bytes at profile preparation and noninteger process evidence. No installed candidate changed.
- At `35506e827`, [the loopback receiver](../../../internal/snapshotstore/publication_put_interruption_test.go) closed the socket after reading half of each interrupted data or manifest PUT. Neither failure published a pin. Fresh clients completed both formats and restored the replica. Ten race-detector repetitions passed. Client buffers could already contain the complete request. The installed node crash drill remains open.

- At `44dc0b01e`, PostgreSQL returned the same shutdown receipts after simulated lost acknowledgements. Compute was released only at completion. The machine reservation remained. The [node replay test](../../design/authorized-stop-retry.md) at `9ecc9297a` exercised three restarts separately.
- At `a454431b0`, [demotion during upload](../../runbooks/m3-installed-fault-matrix.md) closed the stream and blocked commit. The user retained viewer access.
- At `e331e2612`, the [400-day audit review](../../operator/audit.md) rejected a conflicting signed boundary across key rotation. It does not delete events.
- The [S29 inventory](../../reports/network-manifest-208a27134-2026-12-15.md) covers `208a27134`. After the [collection checks](../../reports/s29-network-cycle-evidence-2026-12-14.md) at `e56a2ccd8`, a new offline build at `e060b6458` verified 8,456 full and 5,913 filtered entries. Both included all 42 required inputs and rejected a changed source. Regenerate pins for the installed candidate. The joint 100-cycle run remains open.

### Interrupted upgrades, teardown and sweep collection

- At `a4a911b79`, [upgrade replay](../../design/upgrade-interruption-review.md) rejected an intent-only rollback for a helper that the installed retirement policy forbids. Installed interruption and recovery still require a separate drill.
- At `1cfda972a`, [teardown review](../../design/teardown-freshness.md) checked both review keys against active and retained execution verifiers. Both Go packages passed native race tests. Linux ARM64 ran 92 top-level teardown tests successfully on the same package sources in isolation. The comparator requiring a separate hostruntime fixture skipped. Independent authority, custody and installed adoption remain open.
- At `e6a8bbdab`, [R8 sweep collection](../../runbooks/r8-fresh-install-drill.md) and review passed 20 synthetic tests each on Python 3.9 and 3.12. Missing mounts, duplicates and failed collectors prevent publication. Private identifier counts apply to future runs only. The [sixth run](../../reports/r8-fresh-install-drill-2026-12-15-sixth.md) cannot recover the missing backup subtype.

The skipped teardown comparator was subsequently run through its hostruntime
fixture at `3dbf238d7`. Three Linux ARM64 runs covered ordinary and mixed warm
histories. All 78 subcases passed with synthetic authority. The isolated
container and binaries were removed. Installed verification remains open.

At `7fb743484`, three race-enabled PostgreSQL 16.16 tests passed for
[proposed retention cuts](../../operator/audit.md#test-a-proposed-retention-cut)
and checkpoint coverage. The temporary database was stopped and removed.
No data expiry was enabled. At `19844c8fb`, both [Android profile paths](../../architecture/android-managed-checkpoints.md#boot-compatibility)
accepted the validated builder profile and bound the same canonical digest
as the Go host. All 101 Android fixture tests passed on Python 3.12.

The [Android initrd](../../reports/android-initrd-2026-12-15.md) reproduced
from the retained bootstrap and two independent builds. The [format 4
service review](../../runbooks/release-n-format4.md) at `3ed8569f3` and
[registration preparation](../../runbooks/release-n-lab02-install-tooling.md)
at `6ed0200a9` ran together in the synthetic replay at `aa73b7c78`.
It simulated disk sizes, the build runner and the Go plan verifier.
All 47 installer and 43 Android registration tests passed on Python 3.12.
The qualifying node, independent pins and installed cycles remain open.

### Restart and replacement installation checks

At `9959e87d0`, a [Linux test writer](../../../internal/serviceinstall/upgrade_interruption_restart_linux_test.go)
exited while holding the data lock at each of 13 upgrade stages. The
reader reacquired the lock and verified the interruption classification,
ordinary replay refusal and unchanged journal. Three runs covered 78 whole
and torn cases. This tests process exit with signed fixtures. Power loss
and installed recovery remain open.

The [replacement baseline](../../runbooks/release-n-format4.md) at
`7adf5b5e3` binds version 3 evidence to an approved host, boot and default
data mount. It rejects a remaining upgrade journal or legacy tree.
Sixteen offline tests passed. No live collector or replacement host was
approved. Keep the 32 markers intact.

The [replacement collectors](../../runbooks/release-n-format4.md#review-a-default-mount-baseline)
now cover private marker counts, XFS identity and capacity, files-only
account absence, 46 paths and six systemd units with synthetic tests.
Dynamic account sources remain unsupported by the account collector.
No current host observation or installation authority follows.
The [Android service rehearsal](../../reports/android-builder-2026-12-15.md#offline-service-plan-rehearsal)
used the rebuilt disks and a synthetic target. It verified the service
plan offline and repeated the review with the same digest.

The [Android qualification comparison](../../runbooks/android-qualification-review.md)
at `78bdf68fe` checks the accepted receipt against the reviewed smoke
profile, including the qualification workspace, network mode, runtime UID
and retry setting. The [private capture tool](../../../scripts/lab/android_qualification_capture.py)
and verifier then passed three PostgreSQL 16.16 integration runs at
`d03db2e67` with that comparison enabled. A read-only role obtained
the accepted fixture and the tool refused pending and retired states.
No live node was involved. The [release comparison](../../reports/android-initrd-2026-12-15.md#comparison-with-public-main-on-15-december)
found a changed guest agent on public main. Keep the older Android image
pair with its original build.

## Integrated verification on 15 December

At `4be8e8afb` the fresh Node checkout passed 382 tests in 26 files.
The Python runner accepted 3,293 tests with 87 skips and two expected
failures in the historical M3 and M5 installation records. Seven archived
files and the root-only local APT fixture did not run. Both vet targets
passed. The Linux guards passed with serial compilation after memory
pressure interrupted the initial run. Six top-level hostruntime fixtures
skipped. The host path inventory check passed.

At `9b98ffe10` the isolated Linux ARM64 teardown fixture and paired
request checks passed three times with strict profile decoding. Both
installed inventory blockers remain. At `9837bcc57` the citation scan
found no structural errors among 5,692 citations. This check does not
establish the meaning of every cited line.

At `1bc60d0cb` the Linux node client and inventory codec passed 471
top-level tests with one child-process entry skipped on direct invocation.
The parent invokes that entry during crash testing. The Mac node suite
failed on Linux journal requirements. The first Linux container lacked
ownership and device permissions and its race run timed out at 15 minutes.
The ownership-only retry still refused six device fixtures. For the passing
run, use the [isolated storage setup](../../reports/s39-storage-memory-2026-12-15.md#reproduce-the-package-check)
with the candidate revision, add CHOWN, DAC_OVERRIDE, FOWNER and MKNOD
to the container after dropping all capabilities, keep the temporary
filesystem nodev and run the following command inside it.

```sh
go test -p 1 -v -count=1 -shuffle=1797326526356680956 -timeout 110m \
  ./internal/nodeclient ./internal/inventorycodec
```

The same revision's offline network inventories covered 8,467 full and
5,924 filtered entries with all 42 required inputs. The full manifest
used 916,070 bytes. Use fresh pins for any later build.

Repeating the same two packages with `-race` passed the same 471
top-level tests and skipped the same child entry. The container peaked
at 1,959,190,528 bytes with no out-of-memory events.

## Sixth Paris run on 15 December

At `9545c0926` the [installed run](../../reports/r8-fresh-install-drill-2026-12-15-sixth.md)
passed the two-increment heartbeat check, running renewal, orderly stop,
deletion, reboot, diagnostics, reinstall and revocation. Keep L01 and L04
held. This disposable installation did not exercise the retained lab02
history, interrupted launch or shutdown. The [separate native Compose check](../../reports/r8-fresh-install-drill-2026-12-15-sixth.md#native-compose-evidence)
passed on the same build revision. The exact subtype of one frozen
backup journal match remains unverified.

The shared lab window expired. A future dispatch requires new access and
a fresh capacity check. The rental and its temporary key were removed.

## Android staging and receipt checks on 15 December

The [Paris qualification preflight](../../reports/android-qualification-2026-12-15.md)
stopped before enrollment. All six staged digests matched. The paired
diagnostic took 40.907 seconds. The guest, server and key were removed.
No pin or readiness change follows. The [Go timing test](../../runbooks/android-source-timing.md)
at `8f1989a0b` now records full serial and paired validation, including
a changed disk refusal. Both passes succeeded on the original files
in a separate ARM64 container.

At `36451b807`, the [capture and offline comparison](../../runbooks/android-qualification-review.md)
also check the bounds of all seven timestamps and both database
lifetimes. A one-second tolerance covers separately sampled clocks
in this drill. Three synthetic PostgreSQL runs passed. A current
installed Android receipt is still required.

### S08 offline upgrade review, 15 December 2026 UTC

At `ca254b73f`, the [class (ii) review](../../design/node-service-upgrade.md#offline-review-before-intent)
reconstructs the target and file changes under the Linux installer lock.
Nine Linux tests passed, including rejection of a return to a retained
release path. The exercise used disposable fixtures. Installed drain,
upgrade, rollback and interruption recovery remain open.

### Follow-up checks on 15 December 2026 UTC

- S08 at `9df3590df` passed 14 Linux ARM64 tests, including journal
  replay, locked review and refusal to reuse a staged release after rollback.
  Fresh targets and historical replay share the protected plan size limit.
- S04 at `84b9c9335` passed the [mixed inventory handoff](../../design/teardown-inventory-issuer.md#mixed-postgresql-history-and-node-comparison).
  The SQL and filesystem fixtures remain separate.
- S12 at `0ad42a45f` passed [rotation after process death](../../reports/s12-rotation-process-2026-12-15.md).
  The running-process observation leaves installed enforcement open.
- S22 at `89f25b338` refused [contradictory stop records](../../design/snapshot-portability.md#clean-stop-evidence-at-capture).
- [Retained audit review](../../design/audit-log.md#reviewing-a-later-expiry-boundary)
  at `02deac9eb` checks the next proposed boundary. Automatic expiry remains open.

## Local verification on 16 December

- [Membership changes](../../runbooks/project-membership.md) accept an
  optional expected role in the CLI at `24f55fd16`. A changed condition
  requires a fresh request name. Legacy requests keep their original digest.
- The [ordinary teardown review](../../design/teardown-inventory-issuer.md#ordinary-inventory-under-the-installation-lock)
  at `7116e6368` passed three isolated Linux runs. An unblocked plan and a
  successful comparison still grant no cleanup authority. INS-46 remains open.
- [Audit review](../../operator/audit.md) at `252676b8d` checks the retained
  suffix offline against independent pins. Eight CLI tests passed with a
  disposable database. This command cannot prune events.
- At `880bb258a`, the Android panel retries the same APK admission while
  the panel stays open. Cancellation suppresses installation. Changing
  runtimes clears the selected package, draft text and file. A missing
  display disables rotation and text delivery. Managed boot remains open.
- [S29 inventory](../../reports/network-manifest-7116e6368-2026-12-16.md)
  had 123,708 bytes free in the full manifest at `7116e6368`. All six
  binary pairs matched. The same source passed 69 top-level snapshot,
  stop and teardown tests under the race detector with PostgreSQL 16.16.

At `a236c6d94`, ten provisioning, administration and membership tests
passed under the race detector with PostgreSQL 16.16. Both dashboard
tests used Chromium 151.0.7922.34. The separate [Android browser test](../../../scripts/lab/android_recovery_browser_test.mjs)
at `8c12d4184` used synthetic responses. It verified that a lost admission
reuses the original request and bytes, and that only one install follows
commit. It also checked cancellation after a failed local file read.

The [combined teardown fixture](../../reports/ordinary-teardown-2026-12-16.md)
passed 18 cases with the real DATA lock and disposable installation files.
The [running agent measurements](../../reports/s12-rotation-process-2026-12-15.md#revocation-timing-on-16-december)
all exceeded 30 seconds. Three [Android collector runs](../../runbooks/android-qualification-review.md)
rejected inconsistent synthetic database records. At `5601b2853`, an
Android panel without display information also invalidates a desktop
opened independently. A focused rerun passed 99 tests including Chromium.

### Recovery and route checks on 16 December

- [Paired inventory review](../../reports/paired-teardown-2026-12-16.md)
  at `cfdcd82af` passed 24 cases while preserving both inventory blockers.
  The witness is synthetic. The installed mixed history remains held.
- At `fa4af330e`, 42 snapshot tests passed with PostgreSQL and race
  detection. Retrying the first stop after restart returns its historical
  result. A new stop and its retries supply the digest for the next snapshot.
- [Preview renewal](../../runbooks/preview-domain.md) at `234008006` checks
  the admitted origin even when a ticket and its bootstrap URL agree with
  each other. Fifteen JavaScript tests and four Go tests passed.
- [Download recovery](../../file-streaming-implementation.md) at `982d2bacd`
  keeps verified bytes in the open panel after a lost release reply.
  A matching release is required before Save becomes available.
- [Android CLI checks](../../android-limitations-and-fork.md) at `36d39a5c6`
  validate the operation and runtime before reporting a typed result.
  The guest and recorder still check the private upload digest.

### Combined checks on 16 December

At `a4c84699e`, a Linux AMD64 build of the guest agent matched the
[15 December disk build](../../reports/android-builder-2026-12-15.md).
The SHA-256 was
`3ef8ab89a22bc9bb6f79c70878422afb021351fdc603ca3b26d16cef19942567`.
The intermediate CLI revision `36d39a5c6` changed the shared contract.
Revision `e6580703b` restored the original guest code and isolated the
extra CLI checks. This comparison covers only the guest binary. Keep
the original disk evidence tied to its source and require installed
qualification before registration.

At `0d41f67f6`, 70 snapshot, stop and teardown tests passed with race
detection on PostgreSQL 16.16 without skips. The [warm snapshot check](../../design/teardown-inventory-issuer.md#warm-snapshot-sql-review-on-16-december-2026)
binds the capture to the final resume and its completed stop. A single
signed export matched against the physical history is still required.

[Offline browser staging](../../reports/memory-probe-parity-2026-12-16.md)
reproduced the seven files twice. The account bundle in the memory probe
now matches the application. The [PR #1174 executor pins](../../runbooks/m3-loopback-origin.md#historical-executor-pins-for-pr-1174)
include the reviewed probe digest. Recovery of a verified download at
`30de797ea` also retains the Save prompt after release confirmation.

The [isolated browser follow-up](../../reports/memory-probe-parity-2026-12-16.md#isolated-runtime-follow-up)
passed seven wrapper checks and both synthetic memory scenarios with
rebuilt images. The disposable VM was removed. That rehearsal kept the
PR #1123 pins. The [membership controls](../../runbooks/project-membership.md)
now reject ambiguous request fields and recheck session expiry after
waiting for locks. The audit guard also tracks the offline administrator
fixture at `f79d540bf`. The warm-source checks at `2a7965989` and
`5f64865c5` reject inconsistent request digests and database timelines.

### Follow-up on local recovery

- The [archive reload](../../reports/memory-probe-parity-2026-12-16.md#archive-reload-and-package-validation)
  at `55b3704b7` passed both wrapper suites and both memory scenarios.
  PR #1176 (`5d0613b70`) recorded the [post-merge review](../../reports/memory-probe-parity-2026-12-16.md#post-merge-review)
  of the sources at `667b6e234`. W1 and the [BRW-27 package](../../runbooks/m3-cold-navigation.md#historical-cold-package-for-pr-1174)
  each passed seven offline checks. Installed navigation and human
  review of the loaded page remain open.
- At `9cb845476`, the file transfer panel preserves a confirmed filename
  conflict after losing the commit reply. The surfaced refusal requires
  a verified upload receipt. The guest protocol remains unchanged.
- At `ec66d63d7`, both offline publication formats reject a shared cache
  without an explicit backend scope before writing the disk pair.
  Recovery with a physically unavailable source host remains open.

The [joint PostgreSQL and Linux fixture](../../reports/joint-inventory-2026-12-16.md)
passed three times at `9f308b018`. Both an initial start and one restart
passed with the same signed bytes on both sides. A replayed witness
signature and a changed local deletion digest returned no evidence.
The shared restart helper also passed three isolated fork regressions.
Keep INS-46 open for independent custody and installed comparison.

The [paired Linux check](../../reports/paired-teardown-2026-12-16.md#additional-ordering-and-linkage-checks)
passed 30 cases across three runs. The separate [four-owner SQL test](../../../internal/machines/teardown_inventory_four_integration_test.go)
at `2f05cd9a7` covered an ordinary and a warm source with one fork each.
A different [joint run](../../reports/joint-inventory-2026-12-16.md) at
`233904529` passed three times with one stopped source and its fork.
The Linux fixture used byte copies. At `b7061bc71` the [four-owner review](../../reports/joint-inventory-2026-12-16.md#four-owners-in-one-review)
passed three times with one signed export and both histories under the
same DATA lock. Both planner blockers remain.

The [R4 controller rehearsal](../../reports/m1-format4-2026-12-13.md#offline-rehearsal-with-a-real-wait)
at `82409e5c1` separated two simulated inventory reads by 120.004492334
seconds on a monotonic clock. Strict review rejected a one-nanosecond
shortfall and altered evidence. Installed revocation remains open.

### Locked review follow-up on 16 December 2026

- S04 compared [separate planner evidence](../../reports/joint-inventory-2026-12-16.md#separate-candidate-plan-comparison)
  in three complete joint runs. The [output parent tests](../../../internal/nodeteardown/inventory_output_linux_test.go)
  at `59ab41775` passed three times on isolated Linux ARM64 using tmpfs.
  No request was issued or file reserved. Independent authority, transfer
  and installed teardown remain open.
- S08 exercised the [release destination check](../../../internal/serviceinstall/upgrade_destination_linux.go)
  at `4535dc69d` on isolated Linux ARM64. Both locked review suites passed
  three times with 47 subtests per run. A second set at `7048e0c59`
  passed three times with 49 subtests per run, including an installed
  agent and a retained older release. These fixtures used temporary
  directories and synthetic observations. Installed staging, interruption
  and rollback remain open.

The [alias checks](../../../internal/nodeteardown/inventory_output_linux_test.go)
at `2811cb895` passed three times on Linux ARM64. They covered existing
and missing protected roots using directory descriptors and simulated
mount paths. No bind mount was created. The [artifact timing changes](../../observability.md)
at `afd9f0727` passed ten focused Linux tests three times. The source
order test required the complete Go source fixture. This did not exercise
a live launch or identify the earlier interruption. LNX-25 stays open.

### Audit retention rehearsal on 16 December 2026

At `2ae1efeb6`, the opt-in PostgreSQL 16 [cadence test](../../../internal/audit/checkpoint_cadence_integration_test.go)
verified 115,200 events against 58,756,095 bytes of signed checkpoints.
The simulated five-minute schedule covered 400 days of checkpoint times.
Event ages came from the database clock. Starting after sequence 57,601
left 57,599 events. The [proposed cut](../../operator/audit.md#rehearse-a-later-cut-in-postgresql)
through 57,701 flagged all 100 younger events. A conflicting signed head
returned no coverage. The separate input capacity test verified 115,200
synthetic signatures. The [zero timestamp test](../../../internal/audit/retention_time_integration_test.go)
at `d67f9fa88` refused retention evidence. These tests left every row in
place. Automatic expiry, erasure and independent custody remain open.

### Stop and deletion evidence on 16 December 2026

At `ea4b2f01b`, 26 PostgreSQL teardown tests passed with race detection.
The [delete-triggered stop test](../../../internal/machines/teardown_inventory_implicit_integration_test.go)
used the normal writer and rejected a different deletion ID even when
the body, idempotency key and digest agreed with each other. A wrong
key, wrong digest and extra field also failed. Explicit stop checks
covered restarted owners, restored forks and a resumed source without
a snapshot. Spontaneous stops retained their separate treatment.

The four opt-in joint tests ran separately three times with the same
source. All passed, including the combined four-owner case. This remains
a private review with synthetic trust and no teardown authority.
The [nine compression measurements](../../compressed-publications-memory.md)
used separate macOS processes. They leave the installed memory gate open.

### Local release and restore evidence on 16 December 2026

At `8423abe48aabe1c81ff2aa2249bdeebedb4e7e3f`, the macOS ARM64 builder
produced two identical Linux AMD64 format 4 packages for
`v0.0.0-drill.1` with Go 1.27.3. Both builds used the same checkout,
cache and disposable Ed25519 key. This checks repeatability on one
builder. The key and temporary build trees were removed.

| [Build-side comparison](../../runbooks/r8-fresh-install-drill.md#compare-the-transfer-before-installation) | SHA-256 |
| --- | --- |
| Archive | `f5577df7e9c217957f0769059eedd6a785bf1ea52ef8248e43b7a3997765a294` |
| Authenticated manifest | `202385db1c59587442e9b3dcddcd2a3f7073760f5caa106f084c2f541389603e` |

The native CLI verified and extracted the archive. The received-tree
check verified 17 files without executing the Linux companion. Five
[extraction replays](../../../internal/release/drill_replay_test.go)
passed. All 19 Python bootstrap tests passed, including the opt-in check
of this build.
Both implementations refused printable backslash-x-zero-zero in place
of the raw NUL. The offline settings test rebuilt five binaries and
identified 29 distinct components. The guest agent digest matched the
15 December Android disks. No release was published. Owner key custody,
separate Linux transfer verification and installed acceptance remain open.

[Read-ahead measurements](../../compressed-publications-memory.md)
covered six additional cases without a cache. Independently, the
[offline restore test](../../../internal/snapshotpublication/offline_restore_test.go)
at `a6e7514c5` rejected a changed whole-disk digest with every chunk
already cached. Both manifest formats passed the original replay.
These checks do not qualify installed memory or independent storage.

### Mount and Android evidence on 16 December 2026

A real Linux bind mount under a protected directory went undetected
when the source included a nonbreaking space. The old parser treated
part of the source as the mount point. At `6ad6e97bd`, the
[alias fixture](../../design/teardown-inventory-issuer.md) passed all
eight cases three times. It checked the before and after directory
listing and removed the disposable volume. The private check cannot
issue an inventory or remove the lab archives.

At `a07e7a077`, the same path handling changed in installer preflight,
Android storage and soak accounting. Previously the soak fixture returned
a clean result for a leaked mount. Both Android mount checks and the
storage identity test had accepted a bind over protected data. The
regressions now pass. All 22 selected Android guest protocol tests passed
on Linux ARM64. The macOS race runs passed for the installer, guest
protocol, Android runtime and soak packages. The Linux installer run
excluded the privileged loop device test. At `6f1a70d01` the D03, M3
and M5 lab guards passed eight focused Linux ARM64 executions, including
both M3 modes. No installed teardown or purge ran.

At `f88d96f57`, the [Android acceptance driver](../../../internal/androidacceptance/driver.go)
compared the admitted start with the ready machine and checked teardown
coverage of creation, fork, cold restart and each resume. The simulated
100-cycle tests reject missing or substituted operations. The
[lab report check](../../lab-qualification-report-template.md#optional-offline-check-of-cycle-rows)
at `571131e45` passed eight tests on Python 3.9 and 3.12. It keeps
attempts separate and cannot authenticate the original receipts.

At `89d143247`, both restore formats refused a missing or changed
manifest after admission. The [worker tests](../../../internal/nodeclient/publication_restore_failure_test.go)
observed no scratch writes or seals and a refused start. Restoring the
original bytes allowed the retry to seal both disks. The four new cases
and 16 related cases passed on Linux ARM64. Tier 1 still requires a
real restore on A with the source B unavailable and the control plane
running on A.

### Guest build comparison on 16 December 2026

Two local format 4 builds at `70acc5126ff5d30d6c32b3addb0a756fb2d262ec`
matched byte for byte with the same disposable key and Go 1.27.3. The
native verifier checked 17 files, five extraction replays and all 19
Python bootstrap tests passed, and the five binary settings checks found
29 distinct components. Two separate bootstrap builds from fresh caches
also matched. Each initrd contained the corresponding executable as
`init` and only the three directories `dev`, `proc` and `newroot`.

| Diagnostic build | SHA-256 |
| --- | --- |
| Drill archive | `620be5c87127f5beffdcb3d115838b41eee8584a3649ca08c0482e771c8e2d3a` |
| Drill manifest | `7b1005f1610f21453bb0ee8eec9c91b971f935c3b548b867870d61f0e0e99549` |
| Linux AMD64 guest agent | `5214cae0ba696b202422da2e9e34975384a8b8d9f57d165defe4036bf96beb7c` |
| Revision-stamped bootstrap | `9e66aa847f6b4fe55835a170b9645a21fbd16c260eef19a4eb81fe62c244839e` |
| Uncompressed initrd | `d8ea91a6d8245457b314c6898e286e36f8a4387b8f7b54c76a1d11d702c68496` |

The previous guest agent still reproduced at `0c99de862`. The revised
agent differs from the one inside the [15 December Android pair](../../reports/android-builder-2026-12-15.md).
Keep the older artifacts with their own release. Rebuild the disks from
the selected release and recheck all guest inputs before qualification.
No live profile, signing custody or installed acceptance follows.

The separate [B.1 builder](../../../scripts/lab/release_n_build.py)
used a cached Go 1.27.3 Linux ARM64 image, a local module mirror with
networking disabled and a disposable key. Both Linux packages matched.
The build record matched the checker output using a digest taken from
the original stdout. The extracted guest agent, separate bootstrap and
regenerated initrd all matched the Mac results above.

| B.1 laboratory build | SHA-256 |
| --- | --- |
| Build record | `33a780093f3cd153a0d7230589565d3c0f82c128183c78808b768457b9709efb` |
| Lab archive | `c9d02705af423582c8ef25194d16b1cad1f9475fab8dd25b406b8a88c577c088` |

The isolated Linux source and host path checks passed. The privileged
real-boot test remained skipped. The measurements use the source
revision above. They do not update a published installation pin.

### Installer and recovery review on 16 December 2026

At `6df2a4bc4`, the [R3 installer check](../../runbooks/m1-follow-on-release-n.md#pins-of-the-m1-follow-on-files)
compared complete mount records. Three simulated mount moves had passed
the old comparison. The replacement also detects changed roots, IDs and
options. An uncertain final observation retains the objects for review.
The reader matched all 24 records in an isolated Linux process. This
exercised the reader alone. The source merge (#1177, `0857e2bb1`)
precedes the separate [publication of all five pins](../../runbooks/m1-follow-on-release-n.md#historical-pins-from-pr-1178)
(#1178, `54c9bdc08`). Both merges precede the verification
checkout. All five blobs matched at all three revisions. Both pin checks,
the plan digest check, 47 installer tests and 75 fake-tree tests passed
on the pin branch. This does not authorize an installed run.

At `06faa1d43`, the [upgrade interruption cases](../../design/upgrade-interruption-review.md)
checked startup writes, rollback floors, reopen intent and a completion
report without its receipt. All 76 Linux upgrade tests passed without
skips in a disposable fixture. No upgrade or rollback ran on a node.

At `589b2be91`, the [output preflight](../../design/teardown-inventory-issuer.md)
checked the installation lock, registry and allowed recovery parents.
All 19 recovery cases passed three times. The combined checkout at
`70da7544b` passed nine real bind tests three times and repeated the
four [joint PostgreSQL and Linux comparisons](../../reports/joint-inventory-2026-12-16.md).
The fixtures used temporary filesystems and copied the cold test disks
when writable cloning was unavailable. The checks do not prove XFS
device renumbering across boots, grant authority to write an inventory
or establish that retained lab history may be removed.

### Mount observations and Android cleanup on 16 December 2026

The [format 4 observer](../../reports/format4-lab-payloads-2026-12-15.md)
at `8c92db0cd` keeps a Unicode line separator in a bind root from hiding
a mount. The cold disposal and memory fixtures at `de5d23668` preserve
the kernel's record boundaries. The memory check reads to EOF within
its existing bound and rejects duplicate system mount targets. All 41
focused Python checks passed. Both readers accepted the same 25 records
in an isolated Linux container. The systemd probe tests at `273ef9e82`
use mount parent IDs to distinguish a single chain from ambiguous stacks.
Six synthetic tests passed on Linux arm64. No installed systemd probe ran.

The [Android driver](../../runbooks/android-managed-acceptance.md)
previously accepted an observed deletion while the desired state still
said running. A simulated 100-cycle case reproduced this. At `4a19f596e`
the driver checks both states, a current inventory record and the original
source and cleanup identities. It checks retained deletion evidence
without issuing another deletion. The Android workflow keeps its original
disk owner. Other workflows can change disk ownership during cold recovery.
The Android acceptance and machine packages passed locally. M0-10 still
requires 100 installed cycles.

### Follow-up checks on 16 December 2026

At `837f0b143`, the paired review retained the original workspace
descriptors across the private preflight. All 16 paired cases passed
three times. The locked planner, joint SQL comparisons and real mount
fixture retained their existing limits. The joint rehearsal at
`a43623388` passed again, as did all nine mount cases three times.
The SQL fixture has a read-only root and cannot show a successful
output preflight.

The browser had refused a leading U+FEFF in literal Android text and
silently changed invalid workspace file names by trimming them.
At `a43623388` the Android text checks included the 4,096-byte limit
and refusal at 4,097 bytes. All 421 Node tests in 29 files passed in
a clean checkout. At `1adf3c6d3` upload and download refused surrounding
whitespace and U+FEFF without changing the name. The 76 focused Node
tests passed. These checks do not cover a live Android device.

At `664b1a208`, the [rotation warning](../../runbooks/alerts.md#shapeboxpublicationcredentialrotationdue)
passed Prometheus 2.55.1 and 3.7.3 rule tests and the example warning
route check. The warning starts after a minute above zero. The 24-hour
operator deadline starts at revocation. No credential was rotated and
no notification was delivered. Both holder findings remain open.

### Publication credential reports

**S24, SNP-06 and SNP-13.** The [holder inventory](../../reports/s24-holder-inventory-2026-12-14.md)
now supports an optional access key ID digest. Migration 0103 adds a nullable
field without populating historical rows. Local PostgreSQL 16.16 runs with
the race detector passed 17 migration tests and 93 publication tests.
The [upgrade guide](../../operator/upgrade.md) covers the order of deployment.
The managed installer test verified that the plan and generated backend
exclude credential bytes and their digests.

Administrators can compare the latest node report with its reported backend,
role and time. A later poll without a digest clears the value. The report
cannot prove which credential a historical holder used or whether the
provider disabled it. The [rotation procedure](../../operator/publications.md#credential-rotation-report)
still applies. Installed rotation and enforcement checks remain open.

Two disposable PostgreSQL 16.16 clusters passed 106 recovery tests with
the race detector after the harness supplied the physical binary directory.
The first attempt refused a symlink during preflight. The separate history
test backed up 127 tables and 340,610 rows under schema 103. After source
removal, the restored database matched 50,000 operations, 100,000
transitions, 150,000 delivered events and 20,000 project memberships.
Both clusters shut down. This local run does not measure recovery on a
second physical host.

Two additional PostgreSQL tests at `b12729138` passed with the race
detector. A collector received work without the key ID digest in its
handoff. Withdrawal blocked progress and completion and preserved the
remote hold. The administrator still saw the last reported digest after
withdrawal. The audit rows for the holder changes excluded both the
digest and the key ID field name.

At `64376314c` all 112 migration tests passed with the race detector
on disposable PostgreSQL 16.16. With schema 102 the new recovery tool
identified only migration 103 as pending and refused backup verification.
After upgrade the pending list was empty. At `4bef0e36f` all three key
report tests passed. A previously accessible second page was refused
after collector withdrawal. A changed destination and digest appeared
together on active and revoked holder records without granting collection
against the original destination. Both temporary clusters shut down.

The installer and standalone backend now reject ambiguous reporting
options before decoding can discard duplicate or aliased fields.
The local Linux installer regression exercised the plan reader with
explicit false, null, duplicate, case-variant and escaped options.
The lab verifier also rejects a destination change between its namespace
check and reopening the backend. No provider operation ran.

### Integrated restore checks on 16 December 2026

At `56c40552f` the restore tests interrupt a manifest read after one byte
during the first lookup and again in a separate case after scratch creation.
Both formats reported an unreadable store on each of five attempts. No
failure counted toward abort. No disk write, seal or startup was allowed.
Restoring normal reads produced one sealed disk pair.

At `026660032` an isolated Linux arm64 run passed 48 top-level tests
without skips. These covered restore, collection, credential reporting
and backend configuration. The combined source passed register counts,
documentation tests and native and Linux AMD64 vet. This leaves M4-02
open for recovery on another host while the first is unavailable.

At `4a19f596e`, 13 Android cleanup tests and 25 named subtests passed
without skips in an offline Linux arm64 container. The follow-up at
`a2f01c2d6` requires one verified deletion after checkpoint retirement
and before the leak scan. A regression checks that JSON and Markdown
show a failed run when deletion fails after 100 successful simulated
cycles. No installed Android cycle is credited.

The Linux AMD64 diagnostic guest agent at `026660032` was byte-identical
to the one at `70acc5126`. Both retained B.1 archives from the earlier
revision contained the same guest agent. This comparison does not update
the release manifest or qualify a disk pair for a new build.

### Release and qualification checks on 16 December 2026

At `7b0977342`, two diagnostic format 4 builds produced identical files.
The Linux AMD64 archive digest was
`d4246381653a9c0ebac82f26472d6d2eb05ef6b812eec3a76d87a816005d3931`.
The release verifier and extractor accepted the disposable signature.
The received tree check verified all 17 files without executing the Linux
companion. All 19 bootstrap tests passed, as did five extraction replays
and the settings checks for five binaries.

At `78a498bc5`, Go and OpenSSL each exercised eight combinations of
two disposable keys, the signed key ID and the trusted key. Both accepted
the two matches and refused all six mismatches. Refused extractions
published nothing. The bootstrap check never ran the companion.
These tests do not establish custody or distribution of the beta signing key.

At `bff451cef`, the [Android replay](../../runbooks/release-n-format4.md#managed-android-service-inputs)
requires the disk build manifest and profile before qualification.
The retained [15 December transfer](../../reports/android-builder-2026-12-15.md)
matched its recorded archive digest. The metadata check accepted its
original guest agent and rejected the guest agent from `7b0977342` with
those same disk hashes. This comparison read the original metadata and
used recorded disk hashes. No new disk was built or booted.
Registration also refuses a reordered manifest with unchanged parsed rows.
The combined Python replay, registration and campaign suite passed 110
tests. The Go qualification and service plan protocol tests passed.
The campaign checker counts distinct aliases for complete Linux disk
runs. Physical host independence still requires review.

### Harness cleanup and release checks on 16 December 2026

**M0-02.** In a simulation, a host firewall table or link was created
before its command timed out. The driver had no ownership flag and
could incorrectly report verified cleanup. At `1a3109663` the
[boot harness](../../../scripts/lab/README.md#cleanup) records an
unconfirmed creation, leaves that object untouched and preserves network
protection if the link might exist. The boot timing check at `06cdecfad`
and checkpoint and Android smoke tests at `094538a42` also refuse to
credit cleanup on an unconfirmed namespace. A lost deletion reply cannot
authorize a second deletion in the shared checkpoint runtime. Use all
modules from the same reviewed checkout. A network-isolated Linux arm64
run passed 45 tests across the four harness suites. Host operations were
simulated. The clean repeat on dedicated equipment is still outstanding.

**S09 and S31.** At `c5b6da7c1` the [staging tools](../../runbooks/release-n-staging.md)
use the same 4096-byte limit for each Android metadata file before
transfer. The six staging, installation, qualification and registration
suites passed 144 tests in an isolated Linux arm64 container. The local
run including campaign checks passed 153. Python CI on a clean clone
ran 3,431 tests with 87 skips, two listed historical installer failures
and no retries.

**S39.** The macOS race run at `ef421444e` failed 17 host-runtime
tests. Sixteen cases passed on Linux arm64 at `0f57b47f1`
without added capabilities. The remaining desktop smoke test called a
removed reviewer function. After reproducing the error, `03237a073`
switched to the active format 4 profile builder and passed the test
three times with Python 3.12 and the Go race detector. These focused
reruns do not establish a full privileged host-runtime pass.

At `9c6811b8b` the [CI guard job](../../ci.md#the-hostruntime-guard-selection)
requires explicit passes for all four Python interoperability tests.
The proposed step passed locally on Linux arm64 with the pinned Go image,
Python 3.13.5 and no added capabilities. The four tests also passed on
macOS with Python 3.12.13. Hosted execution remains separate.

The full macOS run at `ef421444e` passed 136 packages and failed four
with no race warnings. A restrictive umask made three intentionally
unsafe fixtures private, including one of the 16 host-runtime cases above.
The snapshot export directory (`a7b32ea70`), simulated stream session
(`12bb34a70`) and observer input (`f9d0825e3`) now set the rejected mode
explicitly. Focused race tests passed with both 022 and 077. Both lab
client packages also passed full race runs with 077.

**M1-03.** At `71fa3649a` an offline regression reproduces the
[Paris heartbeat gap](../../reports/r8-fresh-install-drill-2026-12-15-fifth.md).
Fresh reads and two subsequent advances cannot hide the 120.014929-second
interval. Moving only the second heartbeat to one nanosecond below
120 seconds passes. All seven reviewer tests passed on macOS and Linux
arm64. The later advances are synthetic. The [sixth Paris drill](../../reports/r8-fresh-install-drill-2026-12-15-sixth.md)
recorded a real renewal under load. L01 remains open.

At `3853e3c94` the report and witness fixtures also set permissions
explicitly. Their 21 Python tests passed with both 022 and 077 on Python
3.12.13. The checks exercise file modes in temporary directories.

**S39 Linux repeat.** At `71fa3649a` an isolated Linux arm64 run of
`internal/nodeclient` passed 472 top-level tests, including all 330 names
that failed on macOS. The child-only journal retention entry skipped
when invoked directly. The container used a read-only root, no network,
temporary writable fixtures and CHOWN, FOWNER, DAC_OVERRIDE and MKNOD
for permission tests. Earlier runs with fewer capabilities failed during
fixture preparation. This cross-compiled binary ran without the race
detector. Together with the 17 host-runtime checks and the two corrected
lab client tests, focused reruns account for all 349 macOS failures.
The original suite remains a failed run.

**M5-06.** The [encrypted size boundary](../../design/m5-06-durable-suspend-fenced-recovery.md)
at `aac6ff16f` refused a full encrypted synthetic extent before any
credential lookup. At `33ef83ede` two simulated deployments sharing
wrapping material still rejected each other's grants and wrapped keys.
The checkpoint publication package passed locally with the race detector.
Neither test used guest memory or a deployment key service. Remote
suspend remains disabled.

**S31 Android preparation.** At `a7b32ea70` a clean Python CI run
completed 3,447 tests with 87 skips, two listed historical installer
failures and no retries. Subsequent targeted checks covered the changed
files. At `36e2b0b0f` all 45 Android release tests passed, including
refusal of a valid policy receipt replayed with a changed guest agent,
changed initrd or absent initrd. At `83f28f962` all nine disposable
builder and admission tests passed. The [manifest comparison and disk
readback](../../runbooks/release-n-lab02-install-tooling.md#check-the-staged-disposable-build-guest)
are independent. A synthetic ext4 image on Linux arm64 passed readback,
rejected both a different root pin and a different agent pin and retained
its original hash. No real candidate was built, installed or qualified.

### Audit exports and recovery evidence on 16 December 2026

At `6da5942e5` the [offline audit review](../../operator/audit.md#review-a-retained-suffix-offline)
can start at genesis. At `d728ef40c` it streams pinned exports. On macOS
and in a network-isolated Linux arm64 container, the CLI verified
1,000,000 synthetic events in 469,888,903 bytes. At the signed cut of
999,999, one younger event would be removed and one expired event would
remain. The CLI reported both and granted no deletion authority. The
Linux test used a 200 MiB Go memory target. The test did not measure
peak memory. Reproduce in a private temporary directory with space for
the export using

```sh
SHAPEBOX_TEST_AUDIT_MILLION=1 go test -count=1 -v -run '^TestAuditReviewRetainedGenesisMillion$' ./cmd/shapebox
```

Three shuffled race runs covered input handling, changed file metadata,
row framing and both review modes. Neither signing custody nor automatic
400-day expiry was tested. S6 remains open.

At `b58aaad55` the [LW18 review](../../runbooks/lw18-two-host-lab.md)
separates completed host aliases by release, profile and harness. At
`35da3c462` both restore fixtures require the Ed25519 public key format
written by guestbootstrap. Previously an empty key or a changed comment
could pass the managed restore identity check. The new comparison uses
the key bytes. Twenty-two Linux tests passed across the two restore
fixtures and campaign review, including the ext4 test unavailable in
the pinned Go container. No guest boot or physical independence was
established.

### Release rehearsal on 16 December 2026

At `3e5872737307b857324d6bc3af82c4872cef68c8`, two local format 4 drill
builds matched. Twenty bootstrap checks, five Go extraction replays and
five executable settings checks passed. The separate B.1 build used an
offline module mirror, two network-disabled containers and disposable
signing material. The two B.1 outputs matched. The independent build
record, archive and manifest digests were

| Input | SHA-256 |
| --- | --- |
| B.1 stdout | `5cc0fe5975b6ea1df5434e95297f9298657784d21ceec710ef8bc5b143408e61` |
| B.1 archive | `b4c5c0e6906be43f67f6a7f505712ddb0fe2edf3bac9e6e50e8205c191579a53` |
| B.1 manifest | `f4f07cf2824a5d91a8a65338c6c7a2256a812d673666c1da75a7971cb434e5de` |
| Linux CLI | `fba9547be737bbbdd07ff9dd7528556d94319109a11fd5b06f3fbb9e6d00c703` |

Both verification and extraction refused security floor 1 for the
epoch-zero archive. No destination appeared on refusal. With the expected
version and key the received tree check verified all 17 files. LICENSE
and NOTICE matched the checkout. The CLI and guest agent matched the
separate Go build. An isolated Linux arm64 VM ran the extracted AMD64
CLI under emulation against a five-event signed synthetic export. It
reported one younger event at risk, one expired event retained and no
deletion authority. Changed size, row digest and head digest each failed
with empty stdout. This is a local rehearsal, with no production key,
installed service, provider authorization or public availability claim.

Clean Node CI passed all 423 tests without skips. The Linux source and
host-path checks passed at `d728ef40c` with the privileged real-boot
test skipped. The [G2 comparison](../../reports/g2-integration-delta-2026-12-16.md)
records the remaining review limits.

The later Android change at `73329e71f` rejects a deleted machine with
a checkpoint reservation still held. Source deletion, an already deleted
source and fork deletion each passed incorrectly before this change.
Three shuffled race repetitions and an isolated Linux arm64 run passed
afterward. The inventory reports deleted rows as current by construction.
That field alone cannot establish cleanup or freshness. The B.1 build
above predates this change.

The full Android acceptance package passed with the race detector
after the reservation fix. At `ec2115e7f`, two PostgreSQL integration
tests checked the machine inventory used by that reviewer. Both the
ordinary and interrupted commit cases retained the hold after a bad
receipt and showed a deleted machine with no hold and a matching
cleanup command after confirmed completion. No Android device ran.

The clean Python run at `3e5872737` executed 3,452 tests with 87 skips,
two listed historical installer failures (M3 and M5) and no retries.
The CI script returned success. Gitleaks reported zero findings in
each of the range, merge resolution, tracked tree and full history
passes at `f83c0af94`. This scan predates the last database test and
does not replace final checks after integration.

For the same B.1 revision, a separate Go 1.27.3 build with an empty
cache reproduced the 6,440,546-byte guest bootstrap byte for byte.
The source revision matched and the build recorded no modifications.
The [initrd procedure](../../reports/android-initrd-2026-12-15.md)
on macOS and isolated Linux arm64 produced identical 6,441,472-byte
archives with SHA-256
`a39e7a87c5e6967a27d8093cc0efdd81f2a8244dbcd185172439d4b0cdec61d8`.
Readback listed only dev, proc, newroot and init, all mode 0755.
Extracted init matched the bootstrap. Regenerate for the selected release
and compare against the installed node before approval.

At `bd5c277b7` the Android inventory reader distinguishes explicit
release from an absent or null reservation flag on a deleted row.
A duplicate reservation field or duplicate target row also fails.
The focused decoder test passed with the race detector and the full
package passed without it. At `dcf4d30a1` three shuffled CLI race runs
included an exact byte pin on a retained suffix without a final newline
and a 65,536-byte retirement request submitted to a loopback fixture.

### December 16 follow-up on cancellation, access and offline evidence

- LNX-25 at `3c6183ee7` and `89bc7a6db` checks request cancellation
  before admission and before publishing a new route. Five Linux arm64
  fixture cases passed in Colima. An existing reservation survives retry.
  A recorded clean launch failure releases compute, while disk remains
  reserved until a bound deletion receipt. No guest was launched. The
  separate installed artifact delay remains open.
- BRW-16 at `7bb8adecd` passed two PostgreSQL 16 HTTP integration tests
  under the race detector. Foreign and unknown exec and job reads and job
  cancellation receive equivalent denials. After operator removal, the
  same session lost access to those resources without changing persistent
  state and could still list machines in its other project. This covers
  HTTP behavior only.
- INS-01 at `e1cfc2519` covers interrupted rollback after the swap but
  before helper startup. Two shuffled race runs passed. The installed
  interruption and rollback drill remains open.
- Android B.3a at `f2f7bb103` hashes the exact validated manifest bytes
  and checks for changes across disk validation. The synthetic replacement
  test caught a reorder. The related 92 offline tests passed. No rebuilt
  image, installed qualification or cycle count follows from this.
- At `b71506489` the [audit reader](../../operator/audit.md) can compute a
  row digest and byte count in the same snapshot as the signed cut review.
  PostgreSQL 16 and offline reviews agreed for two rows from genesis, one
  retained row and an empty suffix. Removing the final LF failed closed.
  The audit and CLI race suites passed locally. This supplies independent
  verification inputs only. Export authorization, custody, holds and
  deletion remain separate decisions.

### December 16 recovery and Android admission follow-up

- At `16e3d510b` the [scheduler](../../runbooks/control-plane-backup-schedule.md#retention)
  stopped pruning when removal of a sealed file failed after its verification
  record had gone. Before the fix a four-entry fixture continued deleting and
  reported no incomplete entries. The fixed run reported one refusal, one
  deferred deletion and an incomplete entry. Retry kept the newest backup.
  Three shuffled retention race runs and the full local recovery package
  race suite passed. In a separate PostgreSQL 16 run, all three scheduled
  backup tests passed under the race detector. The interrupted run checked
  both the status file and Prometheus textfile. The retained copy restored
  127 tables and 111 rows after the original local entry was pruned.
  The store and database were local. L12 and D-06 remain open.
- At `b3ee6db01` and `408a7e0f8` both snapshot formats refused unsolicited
  partial object replies and recovered on complete retry. Six additional
  loopback cases covered bucket versioning, object lock, absence, manifest
  and chunk listings and multipart cleanup. No deletion was sent on
  incomplete evidence. These tests leave M4-02 independent-host recovery open.
- M2-05 at `6c2d57d61` now reports a short write of the final operation
  snapshot. The local HTTP fixture recovered by reading the operation with
  the saved login after both a broken pipe and a silent short write.
  Six CLI tests passed three shuffled race runs. The writer was simulated.
- M6-03 at `03b6a164d` rejected six previously passing capture fixtures.
  The Android driver requires the discovered artifact policy, Android
  runtime shape and kernel, a 4 GiB root disk and an 8 GiB data disk.
  The fixture also exercises missing writable mount and disk disclosures.
  Actual mounted data, application state and fork identity still require
  installed verification.
- At `5466abfd5` two PostgreSQL 16 race tests exercised running capture
  refusal, clean stop, snapshot publication to local inventory, a 12,288 MiB
  reservation, swapped disk refusal, a missing initrd and a fresh fork
  command with the pinned Android runtime. The node observations and
  filesystem evidence were simulated. No guest ran.
- At `aa00c30d0` the proposed M6-04 sample builder compared signed DEX and
  JNI entries to the compiler outputs. All 13 fixture tests passed, including
  same-size substitution of Kotlin, x86_64 and ARM-only code. This does
  not update historical APK receipts or demonstrate on-device execution.

### Installer, release and alert checks on 16 December

- The [planner recheck](../../reports/android-qualification-2026-12-15.md#planner-recheck-on-16-december)
  records the protected input comparison, Linux read timings and rejection
  of a modified disk. Installed qualification remains open.
- At `dd0ae1b2b` all 61 rules and all three test files passed on both
  pinned Prometheus versions, 2.55.1 and 3.7.3. The added cases distinguish
  incomplete retention from a failed backup and clear the warning after
  successful cleanup. The first local invocation lacked writable temporary
  storage. The passing runs used a disposable tmpfs.
- At `7f3f67a71` the native release CI script requires a passing README
  extraction test. Local verification used the [diagnostic build](../../reports/offline-release-2e0940f22-2026-12-16.md)
  under Linux AMD64 emulation with one Go processor and asynchronous
  preemption disabled. Both real-build tests and a separate replay of
  the new CI step passed. Native execution of that step remains pending.
- The clean Python suite at `2e0940f22` returned success with 3,454 tests,
  87 skips and two listed failures for the historical M3 and M5 install
  pins. Seven archived test files and a root-only script were excluded.
  That run preceded the README test addition.
- A separate [isolated APT run](../../reports/s39-local-apt-2026-12-14.md#reproduction)
  at `7f3f67a71` verified three signed releases and six plain package
  indexes, installed version `1:1` from the local cache and refused a wrong
  signer, modified signature, altered index and absent archive. The
  temporary root was removed, the system package database had no fixture
  and memory event counts were zero. Only test keys and pins were used.

### Identity, installation and recovery checks on 16 December

- [M1-02](../../reports/m1-identity-2026-12-16.md) passed at `26e3ae88b`.
  The installed tenant tests and real provider mapping remain separate.
- At `ab60f750b` the [Android acceptance driver](../../../internal/androidacceptance/driver.go)
  rejected a verified disk capture without an initramfs before restore
  and deleted the test snapshot. The same fixture incorrectly passed
  before the fix. Six targeted tests passed twice with race detection
  and shuffling. All 63 top-level Android driver race tests passed.
  A simulated fork does not establish installed M6-03.
- At `8059bbf37` upgrade preflight and host-stack sanction compared the
  planned SHA-256 with the protected bytes decoded for inspection.
  Appending a newline preserved the decoded profile and reproduced
  incorrect acceptance before the change. Eight Linux ARM64 installer
  tests and three repetitions of two inspection tests passed in isolated
  containers. The macOS ARM64 serviceinstall race suite and targeted
  vet passed. Installed upgrade and sanction remain open.
- At `bcb48a839` eight concurrent compressed publishers used one fresh
  in-memory store and the same publication ID. The digest and bytes
  matched an independent publication. One compressed chunk and one
  manifest remained. Pinned restore matched both disks, including the
  zero-filled data disk. Twenty race-enabled repetitions and the full
  snapshotpublication package passed. Managed v2 admission remains off.
- At `cdfed33c3` seven race-enabled HTTP tests passed together on
  macOS ARM64, Go 1.27.3 and disposable PostgreSQL 16.16. Removing
  membership between socket upgrade and ticket presentation denied
  both uploads and downloads with 4401. The login stayed valid, the
  next ticket returned 403, and there was no lease or node request.
  The preview fixture exchanged a WebSocket frame and streamed HTTP
  with the same cookie. Membership removal closed both connections
  and released both attachments. Cookie reuse returned 409 without a
  new node open. The owner retained access. These tests use loopback
  with synthetic preview TLS metadata. Installed A1–A3, V1/V2 and
  public trust on a separate registrable site remain open.
- The clean Python rerun at `1a61a6016` included the README test
  addition. Python 3.12.13 ran 3,456 tests with 88 skips, zero retries
  and two listed failures. The historical M3 unit name and M5 release
  root expectations predate R8. The runner returned success with those
  two exceptions. Seven archived files and the root-only APT fixture
  were excluded as in the earlier run.

### Snapshot recovery on 16 December

The [M4 review](../../reports/m4-recovery-2026-12-16.md) reproduced and
fixed a deadlock between deletion and restore. Both admission orders
preserved charges and rejected the losing operation. The Linux worker
published and imported mixed raw and compressed disks through a local
S3 service with simulated control-plane and helper responses. M4-02
is in progress. L09 and L18 still require installed proof.

### Recovery and measurement on 16 December

The [operations checks](../../reports/operations-2026-12-16.md) verified
a separate non-superuser database restore, recovery after key installation
failed and Docker cleanup ownership. The soak and latency tools now
reject malformed observations. L07, L11, L12 and L18 remain held.

### Checkpoint readiness on 16 December

The [checkpoint tests](../../reports/checkpoint-readiness-2026-12-16.md)
covered transition directory replacement, concurrent resume and deletion,
and encrypted synthetic extents through loopback storage. The production
object limit remains unchanged. Remote suspend stays disabled. G5 still
requires installed interruption and recovery evidence.

### Launch cancellation and interrupted upgrades on 16 December

The [launch tests](../../reports/launch-cancellation-2026-12-16.md)
covered cancellation before a copy, after exclusive creation, on return
from a clone and during directory sync. Both Linux source and host path
guards passed. LNX-25 still needs an installed interruption and cleanup
drill. The [upgrade fixture](../../design/upgrade-interruption-review.md)
classified 24 combinations of live files and refused 46 inconsistent
cases per run. It used synthetic observations. S04 and S08 remain blocked.

### Terminal access, audit restore and release metadata on 16 December

The [terminal gateway](../../reports/terminal-revocation-2026-12-16.md)
withheld an in-flight reply after removal or demotion and both original
leases expired. The [audit review](../../reports/audit-restore-retention-2026-12-16.md)
checked the restored event ages and signed backup in one database snapshot.
The [release CLI](../../reports/release-metadata-2026-12-16.md) verified
eight documents without an executable archive. Installed access, enforced
expiry, external component coverage and production key custody remain open.

### Reboot, storage and host controls on 16 December

The [reboot regression](../../reports/reboot-collection-2026-12-16.md)
at `d2c63071c` held two requests at the same node lock. One command
won and the other was refused. This prevents a second owner from
starting collection against a graph the first owner will change.
Previously admitted overlaps and installed recovery remain open.

The [MinIO check](../../testing/s3-contract-suite.md#retained-payloads-on-disposable-minio)
at `d2620c3fc` verified five retained versions and two stable delete
markers across replay. The [OOM comparison](../../runbooks/lw7-oom-drill.md#offline-control-plane-comparison-for-b-and-c)
at `355f24979` rejects a changed peer reservation or the wrong exit
class. The ten Python observer and comparison tests passed locally.
No live pressure was applied and no provider was qualified.

Clean clones of `5e9f85d62` passed the Node and Python suite policies.
All 423 Node tests passed. Python reported 3,463 tests, 88 skips and
two listed failures for the frozen M3 and M5 pre-R8 installation names.
Seven archived files and the root-only APT fixture were excluded.

At `89e10451a` both Linux source and host path guards passed. Two
race-enabled [host inventory runs](../../../cmd/shapebox/host_inventory_browser_integration_test.go)
passed in 62.45 and 62.52 seconds on Chromium 151.0.7922.34 with
PostgreSQL 16.16. The [browser](../../../cmd/shapebox/testdata/host_inventory.mjs)
displayed the 60-second enrollment secret once. No URL, cookie or
storage snapshot exposed it. Chromium reported no local or session
storage additions or updates during issuance, dismissal or reload.
The CLI withdrew the ticket. Cancelling host revocation sent no
request and the host remained Ready. After administrator logout,
the viewer saw no host controls. Listing nodes, issuing a ticket
and revoking the node each returned HTTP 403 with `unauthorized`.
The database still contained just the redeemed and withdrawn tickets.
The local HTTPS fixture uses synthetic qualification. Installed R5 and
its screenshot evidence remain open.

### Stream recovery on 16 December

The [stream report](../../reports/stream-recovery-2026-12-16.md)
covers server and CLI interruption at an operation event, file retries
after a lost commit reply and distinct desktop closure reasons.
The gateway expiry test ran separately. Installed proxy, guest and
browser checks remain open. The browser packages require a separate
post-merge review before changing the installed pins.

### Scheduled restore and transfer checks on 16 December

The [recovery rehearsal](../../reports/scheduled-fenced-2026-12-16.md)
started nine control planes from sealed copies after source removal.
The [offline backup plan](../../runbooks/control-plane-backup-schedule.md#offline-format-4-lab-review)
now accounts for concurrent plaintext and sealed storage. Installed
timer, custody and independent host evidence remain open.

[APK upload retries](../../../internal/androidacceptance/upload_api_test.go)
at `1ca93d66b` checked input bytes even when a prior commit removed the
need to stream. Five cases reproduced incorrect acceptance or recovery
before the fix. All eight loopback cases passed ten times under the race
detector, including a lost acknowledgement and reopened client. No APK
was installed. The [desktop runs](../../reports/stream-recovery-2026-12-16.md)
verified synthetic initial, cold restart and deletion workflows on both
Linux browser engines and macOS Chromium.

At `6b42c801e` the [stream driver](../../../internal/streamdriver/file_binding_test.go)
checked the original admission before attachment and after completion.
Four cases previously accepted a changed name, command or descriptor,
or a missing descriptor. At `c815823b6` local persistence errors no
longer count as transfer corruption. If the first pin fails, the driver
attempts cleanup only for a validated fresh admission that the server
explicitly identified as new. Cleanup may fail if the service is down.

At `cfdc02f15` the [soak client](../../../internal/soak/stream_test.go)
reserved transfer slots before sharing a login. Two simultaneous
512-transfer reservations use distinct profiles. Returning unused slots
to a retired profile cannot credit its replacement. A prepared download
continued to use the original login and a changed descriptor was refused.
These tests do not establish installed guest integrity or a 72-hour soak.

### File client recovery on 16 December

The [fault matrix](../../runbooks/m3-installed-fault-matrix.md#procedure)
requires the same issuing session across continuations. The L2 observer
needs separate read-only control-plane access while the profile is locked.
At `9bada2872` and `6b490503b` the fault, integrity and warm clients saved
the prepared identity before streaming. J1 at `c21014e21` required a
unique matching saved download before partial read, replay or release.

At `2435eb3e2` the [warm client](../../../scripts/lab/warm-file-client/release_test.go)
checked the saved upload before release. Replay required an already released
transfer and the same receipt. An unfinished upload has no verified
descriptor in that receipt. The client reconstructs the allocation only
for comparison with the saved hash. Keep the fixture profile isolated
and supply the ID from the matching run.

All four client packages and the shared user client passed three times
under the race detector. Four fault matrix pin checks passed. These checks
used local fixtures. Installed L2, J1 and warm recovery remain open.

### Helper memory and reboot inventory on 16 December

For INS-04, a matching unit limit and PID alone could pass when the
process was outside the limited hierarchy. At `ba275577a`, the opt-in
[readback](../../../internal/serviceinstall/helper_memory_test.go)
requires the ready helper in the delegated supervisor leaf. The earlier
unit-root allowance failed the new regression. The service installation
package passed under the race detector. No live OOM was induced.

For CKP-06, [pinned inventory checks](../../../internal/hostruntime/reboot_inventory_qualification_linux_test.go)
at `20e8ea536` accepted an unchanged graph and returned no graph after
an equal-size edit, identical replacement, late entry or cancellation.
The first container lacked permission to set fixture ownership. With
CHOWN, DAC_OVERRIDE and FOWNER on disposable storage, all five cases
and the service memory tests passed three times on isolated Linux ARM64
at `ba275577a`. No new record family or installed reboot is qualified.

### Restored source review on 16 December

The [read-only audit command](../../reports/audit-restore-retention-2026-12-16.md#restored-source-command)
passed three PostgreSQL repetitions at `6c198a0cb`. It distinguishes later
signed checkpoints from expired events present in the restored database.
SEC-07 remains open for independent export, custody and retention enforcement.
The operator must associate the backup checkpoint with the verified manifest.

### Upgrade, recovery and Android inputs on 16 December

The [locked upgrade review](../../design/upgrade-interruption-review.md#backup-comparison-under-the-installation-lock)
at `d47151839` checked backup and live file observations against six
interruption stages. An independent isolated Linux ARM64 run selected
`^TestUpgrade(Interrupt|Backup|RollbackPhase)`. All 13 top-level tests
passed three times without skips. The file observations were synthetic.
The [recovery rehearsal](../../reports/scheduled-fenced-2026-12-16.md#replacement-enrollment-after-recovery)
at `363c5e4da` verified replacement enrollment and heartbeat after nine
restores. Neither exercise qualifies a production host.

The [Android inventory](../../runbooks/release-n-lab02-install-tooling.md#inventory-android-inputs-before-booking-hardware)
matched all ten inputs against the disposable B.1 build at `2e0940f2`
and the reviewed pins at `ffab6d04d`. These included the kernel,
ReDroid archive, builder, guest agent, BusyBox, text IME, probe and
three sample APKs. The separate streaming check verified the
2,097,311,744-byte AMD64 archive and its layer without loading it.

The Linux AMD64 guest agents built with Go 1.27.3 from clean exports
of public `3f7ad9f89` and queued `ffab6d04d` matched the B.1 binary byte
for byte. SHA-256 was `5214cae0ba696b202422da2e9e34975384a8b8d9f57d165defe4036bf96beb7c`.
The [15 December disks](../../reports/android-builder-2026-12-15.md)
contain the older agent. Build a fresh pair from the selected release
before qualification. This inventory establishes no hardware admission,
APK installation or lifecycle cycle.

The [process evidence checks](../../reports/operations-2026-12-16.md#process-evidence-across-a-soak)
at `82e609e7a` rejected missing readings and ambiguous descriptor counts.
An isolated Linux process verified the real descriptor limit. The installed
72-hour soak and representative baseline remain open.

### Lab ownership and recovery evidence on 16 December

The [timing harness](../../../scripts/lab/boot_timing.py) at `d8dd70437`
and `9f7c6e6dd` reserves each run and checks directory, cgroup and
namespace identity before cleanup. If cgroup removal fails, it retains
the namespace and work files. Fake-host tests exercised collisions,
replacement and unsuccessful cleanup. The installed jailer still needs
a repeat on an admitted host.

At `a5b7c6d0d` the [managed loop](../../../scripts/lab/managed_checkpoint_fixture.py)
compared the suspend and resume manifests and read both current backing
files locally against their SHA-256 values. The previous loop accepted a
same-size edit to either file after predecessor collection in a two-cycle
fixture. The updated loop refused both. The disk and joint network
launchers require this evidence per cycle. Older progress remains
readable as metadata only. The [December disk result](../../reports/release-n-lw8-disk-2026-12-13.md#restore-evidence-review)
is unchanged. No installed interruption or new cycle campaign ran.

The [R2 inventory reviewer](../../runbooks/m1-follow-on-release-n.md#cross-check-r2-workstation-inventory)
at `841f2ac12` checked records from the published writer with simulated
observations. Its heartbeat check covers the two rediscoveries because
the initial record lacks a sequence. An isolated Linux ARM64 container
ran 129 Python tests without skips across the boot, disk, network,
cleanup and inventory suites. No lab machine was powered on.

At `4afff3419` the [relay integration test](../../../internal/httpapi/relay_revocation_integration_test.go)
used disposable PostgreSQL and TLS 1.3 desktop and preview control
connections. Both identities answered pings during overlap. The new
connections survived retirement of the old certificate. Revocation then
released both replacement slots. All denied reconnects returned HTTP 401.
An independent race run observed both old disconnects 4.967 seconds
after acknowledgement began and both new disconnects 13.36 milliseconds
after revocation began. Timer phase affects these measurements. They
are not latency bounds. Credential operations used the enrollment store.
Data channels and installed nodes remain unverified.

### Admission, checkpoint replies and storage cleanup on 16 December

At `225e05a68`, [placement retries](../../scheduling-capacity-evidence.md)
recheck the deadline after backoff. The deadline bounds new attempts.
A completed transaction still returns its result. Eight race-enabled
PostgreSQL 16 tests passed for create and publication restore, including
lock contention, a shared last slot and three rounds of 64 simultaneous
creates. Host observations were simulated.

At `8c10b156e`, [checkpoint network tests](../../../internal/hostruntime/checkpoint_network_test.go)
passed under the race detector. Mixed observation and rebind payloads
are refused before acknowledgement or activation. Optional shutdown
and Android readiness fields must agree with the current boot and
advertised capabilities. Installed guest recovery remains open.

At `f4990bc8e` and `5965931bf`, [storage maintenance](../../../internal/snapshotstore/maintenance_test.go)
rejected 19 malformed HTTP 200 responses before mutation on the
affected page. Independent review reproduced three additional DELETE
attempts in that set, with conflicting input markers or a missing next
upload ID. The collector now requires both multipart continuation
markers and checks supplied cursor echoes. This cannot detect a
self-consistent omission or reverse work on previous validated pages.

Both storage packages passed race tests. Fifteen node-client tests
passed on isolated Linux ARM64 after the Mac refused Linux journal
operations. The first MinIO run hit the local disk reserve. After
reclaiming compiler cache space, all 11 race-enabled contracts passed
on a disposable loopback MinIO instance, including interrupted cleanup,
paired disk recovery, large sweeps, multipart ownership and versioned
rollback. This provides no two-host or production storage acceptance.

### Upgrade interruption and fleet coverage on 16 December

At `e8be60f97`, 60 focused Linux ARM64 tests passed three times for
[release staging](../../design/upgrade-interruption-review.md#release-files-during-interrupted-staging),
issuer history, journal review, inventory and retained evidence. The
mount-alias case skipped in that container and passed three times in its
dedicated fixture. Three [joint SQL and Linux runs](../../reports/joint-inventory-2026-12-16.md#fleet-coverage-at-the-final-comparison)
also passed, including ordinary, paired, warm and four-owner inventories.

The [checkpoint session](../../design/upgrade-issuer-storage.md#restored-checkpoint-session)
drift test and both cross-cluster publication tests each passed three times
under the race detector with local PostgreSQL 16.16. Both publication tests
use separate clusters on the same host. Independent custody, installed
recovery and permission to remove archived records remain outstanding.

### Recovery and Android runtime evidence on 16 December

- A [scheduled recovery](../../reports/scheduled-fenced-2026-12-16.md#reconstructing-published-disks-after-source-removal)
  at `2e30c8d84` reconstructed and rehashed two synthetic 128 MiB disks
  on three runs after source removal. Each retry first refused missing
  chunks without creating the target schema or writing keys or a receipt.
- At `3f7987117`, [Android acceptance](../../runbooks/android-managed-acceptance.md)
  rejected cycle 1 readiness, exposure and clock data replayed at cycle
  100. The observer and driver now check disk ownership and the current
  operation. Seven focused race tests passed three times, including the
  Python adapter. All 20 Python observer tests passed. These were fixtures.
  The [retained root image](../../reports/android-builder-2026-12-15.md#readback-against-the-updated-guest)
  still contains the previous agent.
- At `afc28ff1c` and `ea9fc418d`, the [offline import check](../../../internal/checkpointpublication/import_marker.go)
  required a previously retained version and digest for the oldest protected
  consumer. The local MinIO compliance bucket preserved its version history
  across claim and running-state replay and refused a substituted version.
  Synthetic tests also checked that no write was attempted. After a local
  storage refusal and compiler cache cleanup, 74 integration-tagged tests
  passed with PostgreSQL and MinIO under the race detector. The node
  revocation test again confirmed independent storage access persists.
  Remote suspend remains disabled. No real guest memory was uploaded.

### Two-admin exports and stop verification on 16 December

The owner requires [two active platform administrators](../../design/teardown-inventory-issuer.md#two-administrators-for-each-export)
to approve the same combined history export. At `b1870a286` and
`e95c3ed90`, the requester counts as one administrator. Both signatures
bind the installation, node, inventory and audit tip. The transaction
requires durable PostgreSQL settings before releasing the bytes. Two
concurrent requests produced one event and one release. Trusted administrator
key registration, transport and independent witness refresh remain open.
This approval does not authorize removal.

The owner also requires [fresh control-plane approval](../../design/authorized-stop-retry.md#single-use-approval)
for one disk verification retry by the original helper. At `16d7ce9f2`,
one of sixteen simultaneous deliveries consumed the challenge. A new
signature could not replenish it. No second shutdown is permitted. The
private check has no delivery path. Automatic retries remain disabled
pending physical revalidation, installed timing and recovery evidence.

At `4feda6948`, four PostgreSQL integration tests each passed three times
under the race detector. The audit and execution grant race suites passed.
Ten isolated Linux ARM64 tests covering shutdown, stop, source verification
and challenge consumption passed three times each. These separate fixtures
do not establish installed recovery. INS-46 and LNX-24 remain open.

### Android replacement preflight on 16 December 2026

The [replacement builder report](../../reports/android-builder-2026-12-16.md)
records the ten input matches, reproducible initrd and two failed Ubuntu
installations on a single disposable server. Server and key removal were
verified. M0-10 stays open. Check the installation status independently
of provider completion events before admitting a build host.

### Post-export history and shutdown evidence on 16 December 2026

For S04, the [private inventory check](../../design/teardown-inventory-issuer.md)
requires two independently signed administrator approvals for one node
and installation. The requester counts only by signing. PostgreSQL 16
tests cover revocation and duplicate approvals. The follow-up check
compares two restricted reads with fresh witness responses and requires
the export to be the only new audit event. The fixture supplies the
witness. Production key binding, witness deployment, export transport
and installed verification remain open. No deletion is authorized.

For LNX-24, the [private retry check](../../design/authorized-stop-retry.md)
retains the original exit and filesystem evidence and checks the running
observation again before spending approval. Four Linux ARM64 tests
passed three times, including changes to retained evidence. No second
shutdown or disk verification runs. Installed timing and recovery remain open.

### Inventory handoff, rollback and audit age on 16 December 2026

- At `645138d97`, the [issuer](../../design/teardown-inventory-issuer.md)
  held back inventory bytes through both approvals and the audit append.
  Ordinary histories also required the witnessed successor and a final
  reservation check. Six PostgreSQL tests and five isolated Linux cases
  passed with a simulated witness. Independent publication and L14 remain open.
- At `da675a029`, six [interruption cases](../../design/upgrade-interruption-review.md)
  that previously returned a backup comparison now refuse missing, corrupt
  or replaced agents. All 80 Linux ARM64 upgrade tests passed three times.
  The tests authorize no live recovery.
- At `59e5cd9c3`, the [audit commands](../../operator/audit.md) can require
  an exact 400-day boundary. A future event, removal of a younger event
  or retention of an expired event refuses the requested proof. Three
  PostgreSQL race runs passed. Holds and automatic expiry remain open.

### Revalidation during locked inventory inspection on 16 December 2026

At `f3f8614df`, all five [joint inventory cases](../../reports/joint-inventory-2026-12-16.md#authority-changes-during-locked-inspection)
passed three times. The child refused both administrator demotion and a
restored disk reservation after the first inspection. The witness remained
simulated. The tests leave INS-46 and L14 open.

At `e299ca9fe`, the [issuer](../../design/teardown-inventory-issuer.md)
rechecked both administrators and the witnessed audit tip in the same
snapshot as the final inventory read. Two PostgreSQL race tests passed,
including refusal after a demotion, a later event or a changed tip hash.
This check covers the snapshot only. It grants no deletion authority.

At `0d9f40a6c`, the [upgrade continuity check](../../design/node-service-upgrade.md)
covered stages 5 and 10 with temporary cgroups and synthetic service
observations. The 81 Linux ARM64 upgrade tests passed three times. A real
observer, freeze and drain, service health and installed recovery remain
open. At `8a570587f` the [audit tests](../../operator/audit.md) compared seven
signed cases across PostgreSQL and offline review with the same row pins.
These commands provide no automatic retention enforcement.

### Admission crashes, multipart cleanup and scrape pressure on 16 December 2026

- Five [control-plane crash runs](../../reports/m2-create-crash-2026-12-16.md)
  at `26f8f8d6a` confirmed rollback during admission and replay of the
  committed request after restart. No live node acknowledged the command.
- At `1a4134f36` a [bounded multipart listing](../../testing/s3-contract-suite.md#multipart-cleanup-with-conflicting-ages)
  refused duplicate owned upload identities and zero initiation times
  before sending an abort. At `717b33249` all twelve selected MinIO
  contracts passed. Two stale uploads shared a key with a committed chunk.
  The chunk remained readable after cleanup and replay.
- At `113853ef9` the [metrics pressure check](../../reports/s34-scrape-pressure-2026-12-16.md)
  held four writes open. All 32 further GETs returned HTTP 503 with
  a one-second retry hint and triggered no additional renders. A new
  request returned updated data after the writers exited. The budget
  applies to each registry. The 72-hour installed soak remains open.

### Suspended admission accounting on 16 December 2026

The [reservation tests](../../reports/checkpoint-shape-2026-12-16.md)
at `3a0b328c2` and `fb03e48bb` cover changed machine and checkpoint
charges, incompatible upgrades and lock lifetime through admission.
The local control plane used synthetic checkpoint receipts. M5-06
remains open for encrypted, fenced recovery on a compatible second
host. Remote suspend remains disabled.

### Stop verification journals on 16 December 2026

At `0110242a4`, the [private comparator](../../design/authorized-stop-retry.md)
checked four journal records against the original session. Eight Linux
ARM64 tests passed three times without skips, including 21 journal cases
per run. The fixture used a private writable root directory. Physical
ownership, delivery of the single-use approval and installed timing remain
open. Verification retry remains disabled.

The broader source guard exposed a missing directory sync after the read.
At `ff733f525`, both record files and their directory are synced in each
family. Injected I/O errors at all six barriers refused the comparison.
Ten Linux ARM64 tests including both journal guards passed three times
without skips. No live retry was attempted.

### Android candidate and stopped-node checks on 16 December 2026

At `a5c99d848`, the [disposable builder](../../runbooks/release-n-lab02-install-tooling.md#prepare-a-disposable-android-build-guest-offline)
compared the exact verification output with the independently recorded
candidate name and reviewed manifest. The test exercised the real CLI
formatter with simulated files. All 56 offline builder, admission and
Android release tests passed. The [failed install](../../reports/android-builder-2026-12-16.md)
still has no candidate disks. Disk readback and node qualification remain open.

At `a825b8299`, the [upgrade continuity review](../../design/node-service-upgrade.md)
refused 24 cases that previously accepted unexpected cgroups or freezer
state. All 81 Linux ARM64 upgrade tests passed three times with synthetic
observations. Installed service health, freeze, drain and interruption
recovery remain open.

The [retained receipt replay](../../reports/android-builder-2026-12-16.md#replay-of-the-retained-15-december-receipt)
also matched the 15 December archive and all 14 payload hashes.
It provides no evidence of a current Android installation.

At `62ac40068`, the [stop verification check](../../design/authorized-stop-retry.md)
compared the prepared disks, workspace, work directory and original jail
descriptor. Four Linux ARM64 tests passed three times with 24 ownership
cases per run. The broader suite passed 76 checks and skipped a real boot.
Metadata cannot prove uninterrupted ownership. Retry remains disabled.

### Revocation persistence on 16 December 2026

At `65f07ff25`, the [Linux restart test](../../reports/m1-inventory-2026-12-14.md#revocation-marker-write-interruption-on-16-december-2026)
injected errors before and after the marker rename. A fresh client
received the refusal again when the marker was absent and stopped
locally when it was visible. Three runs of the three selected tests
passed with a simulated control plane. Installed restart policy and
power loss remain unverified.

### Browser packages and lifecycle evidence on 16 December 2026

The [PR 1188 replay](../../reports/memory-probe-parity-2026-12-16.md#pr-1188-package-replay)
passed 27 runner tests, 14 wrapper checks and both synthetic memory
scenarios. The temporary VM was removed. Installed browser gates remain open.

- At `48f5af91f`, [placement retry](../../reports/placement-2026-12-16.md)
  preserved a single winning admission across four interleavings. Four
  PostgreSQL tests passed three times with race detection. Independent
  host placement remains open.
- At `1d9dad9a7`, [stop verification](../../design/authorized-stop-retry.md)
  checked the original session and disk ownership around journal reads.
  Five Linux tests passed three times, including 15 new cases per run.
  The broader suite passed 76 checks and skipped real boot. No retry ran.
- At `a0d5bdbe1`, the [network cycle verifier](../../runbooks/network-checkpoint-witness-controller.md)
  rejected incomplete cleanup and deletion evidence for an earlier
  resume. All 54 isolated Linux tests passed. Installed cycles and
  independent witness acceptance remain open.

### M1 packaging and revocation review on 16 December 2026

[M1-03](../../reports/m1-packaging-2026-12-16.md) met its implementation
criteria at `9545c0926`. The Paris archive reproduced exactly. Interactive
ARM64 Compose, extraction and dashboard asset comparisons also passed
at `9bfc38418`. M1 exit and release signing custody remain open.

At `ebc74b6ae`, the [R4 observer](../../reports/m1-format4-2026-12-13.md)
reduced its pre-exit wait to 200 ms. A simulated 15 ms read now observed
the exit in 214 ms instead of 264 ms. The acceptance limit remains
250 ms. All 36 tests passed three times with race detection. Installed
revocation, status 77 and controlled restart remain open.

### Snapshot capacity and collection on 16 December 2026

At `79a2ffad8`, two [source qualification tests](../../compressed-publications-design.md#source-qualification-review-on-16-december-2026)
passed three times with PostgreSQL and race detection. The private
comparison requires explicit resource pins and a matching helper and
worker. Managed compressed admission remains disabled.

At `dac8fb7c1`, three [collection runs](../../reports/m4-collection-provider-2026-12-16.md)
resumed from a PostgreSQL cursor against disposable MinIO. The protected
publication restored both disks after the interruption. Replayed completion
freed exactly one quota charge. Independent provider behavior, installed
worker recovery and a second host remain unverified.

### Installer observation completeness on 16 December 2026

At `9e029d4c5` and `1dac42ac0`, the [R3 observer](../../runbooks/m1-follow-on-release-n.md#pins-of-the-m1-follow-on-files)
refused truncated or unreadable trees, incomplete systemd reads and
malformed block device metadata. It also compared files inside drop-in
directories. All 85 offline follow-on and pin tests passed with Python
3.12.13 at `6fc1b33ca`. The publication check correctly refused dispatch
while awaiting new hashes. Source merge, separate pin publication,
installed replay and unrelated host configuration checks remain open.

### Reservation drift and Linux templates on 16 December

The PostgreSQL 16 race test at `f884c17f6` rejected changed CPU, memory,
disk and checkpoint disk reservations and an unproven copy release.
Each attempt returned a conflict without an operation or replay. After
the original charges were restored, concurrent admission with the same
key succeeded. Run `TestTransitionAdmissionAtomicReplayAndDebt` in
`internal/machines` with the integration tag and a disposable database.
M2-01 still needs installed host contention and headroom measurements.

The [guest agent comparison](../../reports/m2-image-review-2026-12-16.md)
reproduced both Linux inventories. The current agent differs from the
one in those images. M2-02 still needs fresh builds and installed checks.

The [terminal gateway tests](../../reports/terminal-revocation-2026-12-16.md#revocation-during-input-and-resize)
also covered permission changes during input and resize. BRW-16 still
requires an installed browser and guest.

### Android template and display checks on 16 December

At `5cb25e784`, all 64 Android and desktop UI tests and 34 observer and
sample builder tests passed. The managed driver, its command and the
user client passed their Go suites. The [driver](../../runbooks/android-managed-acceptance.md#local-validation-no-lab)
previously admitted all eight altered limitations in the regression test,
including an unreviewed promotion and a Play Store claim. It now rejects
each before creation. Focused race tests verified that the report uses
only the matched template label and rejects conflicting fork disclosures.
The UI waits for a fresh rotation receipt before allowing text input.
The [sample app checks](../../android-sample-apps.md) cover fixture
inputs and native architecture. These checks do not qualify an installed
Android template, prove writable mount persistence or count as lifecycle runs.

### Launch ownership and export checks on 16 December

At `b7e37ccd6`, 13 race-enabled teardown tests passed using disposable
PostgreSQL 16. The [issuer](../../design/teardown-inventory-issuer.md)
checks both administrators before requesting signatures and checks them
again during approval and handoff. INS-46 still needs independent custody
and installed recovery evidence.

At `84a80061c`, 11 Linux ARM64 tests passed three times in shuffled order.
The first container lacked permission to change fixture disk ownership.
The repeat kept the source read-only and the network disabled and added
CHOWN, DAC_OVERRIDE and FOWNER for the disposable fixture. Six tests covered
[stop verification](../../design/authorized-stop-retry.md), including the
prepared and launched records and the original session. Five covered
[launch timing](../../observability.md), including cancellation and
unwind time. All 76 selected unprivileged source checks passed. The
separate privileged transition boot test skipped. No production retry was
enabled. LNX-24 still needs independent launch provenance and recovery
after an interrupted verification. LNX-25 still needs an installed
cancellation with verified resource release.

### Release provenance and Linux images on 16 December

The [four Linux builds](../../reports/desktop-rebuild-2026-12-16.md)
at `099cfea86` passed the candidate verifier. Each template reproduced
both disks, the package list and APT inputs. The desktop comparison
returned 1 on six metadata differences. The [inventory rehearsal](../../reports/rel12-inventory-signature-2026-12-16.md)
used disposable keys. Lab02 was off by 09:54 UTC with all 32 markers
preserved. Installed workflow and independent two-host checks remain open.

At `501f55a62` the [release builder](../../../internal/releasebuild/supplychain.go)
required the upstream pako attribution in the bundled README. Four
invalid attribution cases and the vendored copy were checked. Release
builder race tests, vet and documentation tests passed. The updated
synthetic fixture changed only the control plane SPDX file under the
prior builder. This does not establish production signing custody.

### Disk and interaction evidence on 16 December 2026

The [harness](../../../scripts/lab/README.md) records staged input
hashes and retains network protection until cgroup removal is confirmed
(`1a3ba6209`, M0-02). The smoke and XFS suites passed 17 tests locally.
The [headroom replay](../../reports/release-n-lw8-disk-2026-12-13.md)
at `1bfc21a16` covers 100 installed cycles and 31 post-exit readings.
They span 60.008448 seconds but do not time reclamation (M0-05).
The [disk review](../../reports/m0-09-disk-review-2026-12-16.md)
at `5a6e66fb6` separates this run from the earlier incomplete resume,
the network campaign and independent-host evidence (M0-09).

The [interaction client](../../runbooks/m0-baseline-measurement-tools.md)
at `8f647057e` verifies desktop receipts offline. It rejects clipped
pointer geometry and checks session lifetime, quiet intervals and
latency ranks. Three shuffled race runs passed 84 top-level test
executions and vet passed. The loopback display supplies no installed
latency baseline (M0-11). All four tasks remain in progress.

[Joint clock checks](../../reports/s29-network-cycle-evidence-2026-12-14.md)
at `3a814389e` passed 39 local tests. The controller and offline
reviewer reject overlapping counter and writer probe intervals or a
backward guest clock between them. Installed correction and session
recovery remain open for M0-08.

### Follow-up checks for boot and resume on 16 December

- M0-02 at `4845fa563` rechecks staged files, runtime pins and cgroup
  absence before launch. The smoke and XFS suites passed 22 local tests.
  Staging still requires exclusive access.
- M0-09 at `effae7a0f` separates [guest activation from packet qualification](../../reports/network-hundred-cycle-d03d-failure-2026-11-17.md#offline-review-of-resume-13-on-16-december).
  Three race runs passed the generation 13 regression. The original
  failure remains unexplained.
- M0-10 at `a41031e7a` checks [viewer receipts](../../runbooks/android-managed-acceptance.md)
  against each read and resume. The Android acceptance package passed
  locally, including invalid frame times at simulated cycles 1 and 100.
  Installed Android cycles remain outstanding.

The [timing replay](../../reports/m0-11-checkpoint-intervals-2026-12-16.md)
at `aa68a8bd5` attributes 33.34% of the measured cycle time to the
interval after observing running. It includes a deliberate guest sleep.
The interval cannot establish downtime or interactive readiness.

The [next-run timing fixture](../../reports/m0-11-verification-probes-2026-12-16.md)
at `991a791bd` separates nine checks without additional guest commands.
The joint replay at `4155e6cd8` also requires distinct guest processes,
ordered start times and evidence of initial network progress. The two
changes passed 66 combined local tests. Neither adds installed readings.

At `4155e6cd8`, an unprivileged Linux ARM64 container with networking
disabled and no capabilities passed 150 Python tests. All 11 selected Go tests passed
twice. Ten Python tests required root-owned launcher bundles and
were skipped. The tmpfs clone probe refused reflinks with EOPNOTSUPP.
This covers the refusal path only. The Go checks exercised checkpoint
clocks, guest handshakes, mixed replies, partial frames and deadlines.

A follow-up at `0b5596b78` passed all 25 tests in
[the disk launcher suite](../../../scripts/lab/test_checkpoint_disk_cycle_launcher.py)
and [the network launcher suite](../../../scripts/lab/test_checkpoint_network_two_cycle_launcher.py)
combined. Ten of these exercise the root-owned bundles skipped above.
The isolated Linux container ran Python 3.12.16 as UID 0 with all
capabilities dropped, networking disabled and temporary filesystems
for the synthetic bundles. No host paths were mounted. The launchers
used fixture entry points. No installed cycle ran.

### Identity, retention and acceptance review on 16 December

- [Login configuration](../../operator/authentication-policy.md) at
  `98cd15f95` rejects issuer spellings that cannot survive account
  binding. The loopback tenant test checks the callback and refuses
  another issuer using the same key. Deployment MFA evidence remains open.
- [Audit retention](../../operator/audit.md) at `02db8a6ac` can warn
  before the 400-day deadline measured from each event. Three PostgreSQL
  race runs passed. This query cannot delete data or enforce expiry.
  The administrator guard at `85c06d122` checks the read-only lookup
  of both export approvers. The export still requires a committed event.
- [Stop verification](../../design/authorized-stop-retry.md) at
  `88933c49a` refused eight changes to the admitted stop or reservation.
  A separate PostgreSQL rehearsal verified eligibility after guest exit
  before a terminal report and refusal after recorded completion.
  No retry was enabled. Delivery and installed timing remain open.
- The [inventory signature rehearsal](../../reports/rel12-inventory-signature-2026-12-16.md)
  at `69de85088` verified four retained records under a disposable key.
  Production key custody remains outstanding.
- The [disk loop](../../runbooks/release-n-linux-100-cycle.md) at
  `ac00be56b` keeps both original backing files open during collection
  and replay. The repeated identical-byte replacement case failed on
  Linux OverlayFS before the fix. All nine historical loop tests passed
  five times afterward. With `ac190afcc` validating the timing breakdown,
  93 combined Linux tests passed using tmpfs for root-owned bundles.
  OverlayFS alone refused the launcher's temporary-file operation.

### Additional recovery and release evidence on 16 December

The [AMD64 Compose inventory](../../reports/rel12-compose-postgres-2026-12-14.md#amd64-image-readback-on-16-december)
at `599d88f5b` matched all 145 packages and the PostgreSQL executable
against an independent read of the stopped container. The
[restore rehearsal](../../reports/release-floor-restore-2026-12-16.md)
at `dfa9f4f2c` recovered the security floor at backup time in three
PostgreSQL runs. Later increases need independent evidence. The
[U1 receipt review](../../runbooks/m3-installed-fault-matrix.md)
at `9b2ac905f` refused 13 altered records. A timeout receipt cannot
prove a pending write at service exit. BRW-25 remains open.

### Snapshot eligibility and recovery checks on 16 December

The [snapshot readback](../../runbooks/m3-05-offline-snapshot-readback.md)
at `83e5d90a9` rejected eight inconsistent start and stop histories.
All 49 selected PostgreSQL tests passed with race detection. At
`1bd18aba4` eight lifecycle tests passed twice, including polling,
signed grants and completion after clean stops following cold restart,
warm resume, local restore and publication restore. The tests supplied
synthetic node receipts. M3-05 still needs installed persistence proof.

At `6bc26cbbb` ten [observer tests](../../../scripts/lab/test_m3_pending_write.py)
checked pending-write sample order around disposable child exit.
They used synthetic probes. BRW-25 requires a real service crash with
a pending write and verified recovery. At `f989e0e48` the
[startup rehearsal](../../reports/release-floor-startup-2026-12-16.md)
checked nine restored control-plane launches. Six starts below the
restored floor warned once each. The other three emitted no warning.
The compiled and restored epochs in the metrics matched the fixture.
Both Go vet configurations passed on the combined source.

### Reservation and inventory checks on 16 December

At `7d126babb` the [combined history review](../../design/teardown-inventory-issuer.md)
checked the requester before either inventory read and verified the audit
attribution after export. Thirteen focused upgrade and teardown tests
passed with the race detector. The upgrade projection now includes the
final validated clock sample. PostgreSQL 16.16 passed 33 teardown tests
under the race detector. Four cases needed a Linux fixture.

At `5ab552c20` all four [joint inventory cases](../../reports/joint-inventory-2026-12-16.md)
passed with the isolated Linux ARM64 runner and host race detector.
The filesystem lacked FICLONE and the cold fixtures copied disk bytes.
No installed history was exported and no archives were removed.
All 17 [desktop comparison tests](../../runbooks/desktop-comparison.md)
passed. The new loader classification requires both raw listings.
It gives no additional credit to the earlier image comparison.

At `f989e0e48` the full-history Python run passed the CI policy with
276 of 284 files run and no retries. The 3,531 cases included 88 skips
and the two listed historical M3 and M5 installation failures. Seven
archived scripts and one root-only fixture were excluded.

At `32c374797` PostgreSQL 16.16 passed 52 snapshot, suspend and
retained-capacity cases under the race detector without skips. The
[offline snapshot review](../../runbooks/m3-05-offline-snapshot-readback.md)
includes a concurrent disk release. The first resume also checked both
current disk limits. Both private clusters used Unix sockets only and
reported zero leftover test schemas before shutdown. Integration vet
passed for machines, service installation and Android acceptance.
The [Linux guest comparison](../../reports/m2-image-review-2026-12-16.md)
reproduced the 7,952,131-byte agent with the same SHA-256 as the
16 December disks. This does not establish installed acceptance.

At `5ffef094d` all 33 [boot timing tests](../../runbooks/m0-baseline-measurement-tools.md)
passed in a network-isolated Linux container, including the cross-mount
case skipped on macOS. These use a fake jailer. No boot measurements
were taken.

The two database outage tests at `f989e0e48` failed with a socket-only
PostgreSQL server. Their proxy connects over TCP. On password-protected
loopback PostgreSQL 16.16 both passed three times with no skips.
The temporary cluster shut down with no remaining test schemas.

The Android acceptance package passed under the race detector at
`32c374797`. This exercised simulated assertions, including missing cycle
numbers and out-of-order timestamps. Managed Android still needs the
installed run. At `69cc9d34f` the three offline persistence review tests
and all 37 Linux boot timing tests passed. Complete boot marks on an
open pipe no longer require a newline. Neither fixture boots a guest.

### Local recovery matrix on 16 December

The [machines integration run](../../reports/machines-recovery-matrix-2026-12-16.md)
at `f989e0e48` had 821 passes, nine skips and two failures. All eleven
exceptions passed with their separate fixtures. At `9b9c1aa41` all 26
publication restore tests passed with PostgreSQL 16.16 and race detection.
The [staging release test](../../reports/m4-recovery-2026-12-16.md)
uses a simulated unavailable source. The [fork confirmation checks](../../reports/m4-03-fork-disclosure-2026-12-16.md)
use desktop and mobile Chromium. At `96ac31398` all 25 Android observer
tests passed. The [Android drill](../../runbooks/android-managed-acceptance.md)
still requires installed mount and app persistence observations.

### Public build and installer checks on 16 December

The [public main rehearsal](../../reports/public-release-87927b25-2026-12-16.md)
at `87927b25b` reproduced the archive, CLI, bootstrap and initrd.
All 17 extracted files and five packaged SPDX documents verified.
Production signing custody remains open.

At `5f21976f3` 17 focused installer, service and diagnostics tests
passed under the race detector. Both vet configurations passed.
At `ac9d17ab3` the integrated tree passed the four M1 publication tests,
four restart inventory tests, integration vet for the CLI and service
installer, and documentation checks. The [R2 and R5 checks](../../reports/m1-inventory-2026-12-14.md#initial-assignment-and-readiness-transitions-on-16-december-2026)
remain local. The [diagnostics guide](../../operator/diagnostics.md)
distinguishes partial reads from empty results. The [installer](../../operator/install.md)
requires exact v1 intent bytes on replay. The isolated Linux test covered
both layouts twice through the service health check. The fixture lacked
systemd. Live service health and installed restart remain open.

At `4d304b1e9`, both [native reconnect cases](../../../internal/httpapi/operation_events.md#verify-native-browser-resume)
passed three times under the race detector in 26.314 seconds with
Chromium 151.0.7922.34, Playwright 1.62.1 and PostgreSQL 16.16. The
dashboard selected an operation from a synthetic catalog and machine
row. The same watch accepted two new frames after revision zero.
Its display stayed pending until the delayed GET confirmed success at
revision two. Both handlers released their slots. The disposable database
stopped. Installed process restart and machine lifecycle evidence remain
separate.

The same `5f21976f3` run passed 429 Node tests across 29 files with
no skips. Python ran 277 of 285 tracked files and reported 3,550 cases,
88 skips and two listed failures across two files. The policy check
passed without retries. At `708361b8c` 80 dashboard tests and nine
Go event stream tests under the race detector passed. At `10a2b9e44`
all six offline account comparison tests passed. At `7eadfd4e9` all
41 source comparison tests passed and the [public release comparison](../../reports/public-release-87927b25-2026-12-16.md#public-source-comparison)
matched all five executables to their dependency inventories.

### Android timing review on 16 December

At `6eb7e1696`, four focused race-enabled timing tests passed in 35.975
seconds. The [clock review](../../../internal/androidacceptance/clock_review_test.go)
used eight synthetic reports covering 463 cycles, including checks on
the final suspend and resume timestamps. The pilot verified the median
of two complete cycles including collection. The Android CLI package,
ten focused diagnostics and fork tests and 19 desktop comparison tests
passed. The full local race run reached its four-minute timeout in
`TestM604IndependentFindingsDoNotSkipLaterSteps`. That test passed
in 15.63 seconds on its own under the race detector. The focused run
does not establish a full package pass. Installed pilot timing and the
100-cycle Android run remain open.

### Android frame timing review on 16 December

The [Android report](../../runbooks/android-managed-acceptance.md) lost
individual frame times above ten cycles. Offline review now checks every
frame against its own resume and app state assertion and recomputes the
summary. Five focused race tests passed, including simulated reports of
1, 2, 10, 11, 19, 20, 100 and 300 cycles. The final cycle regressions
rejected a late frame and collection outside the cycle. The installed
pilot and 100-cycle run remain open.

All 19 [desktop comparison](../../runbooks/desktop-comparison.md) tests
passed. A separate shell check preserved an existing capture and wrote
a fresh file. Historical loader records are still required.

At `b135cb4d4`, all 12 focused diagnostics and fork tests passed with
the race detector. On disposable loopback PostgreSQL 16.16, revoking the
runtime role’s aggregate read permission made required reads fail while
preserving the redacted bundle. Restoring the permission allowed the
same check to pass. The fixture shut down after the tests.

### Stop and recovery verification on 16 December

The [pending stop checks](../../reports/m2-lifecycle-review-2026-12-14.md)
require the admitted operation and reservation before releasing compute.
A resumed machine retained its storage holds and replayed the historical
stop after cleanup. The [local restore repeat](../../reports/machines-recovery-matrix-2026-12-16.md#repeat-with-loopback-postgresql)
passed 830 top-level tests including both database outage cases. All
nine skipped tests passed separately on the same revision, including
the disposable managed restore seed.

At `b1538f398`, 16 stop and recovery tests passed under the race
detector in 12.634 seconds on PostgreSQL 16.16. The [shutdown cases](../../../internal/machines/stop_shutdown_integration_test.go)
refused premature compute release after a successful boot and preserved
the original release timestamp on failed startup and replay. The run
included resumed checkpoint cleanup and concurrent stop and delete.
The disposable database stopped.

At `16e241830`, all seven recovery account tests passed with a temporary
directory containing a space. The restricted-grant inventory ran against
a disposable PostgreSQL cluster with its socket inside the data directory.
All 46 release source tests also passed.

At `72f084342` seven recovery account tests passed, including collection
under restricted PostgreSQL grants. At `35b45c22d` all 46 release source
tests passed. The [offline comparison](../../reports/m7-05-go-notices-2026-12-16.md#offline-build-information)
verified 24 module ZIPs and 28 attributions across 12 distinct texts.
Installed recovery and production signing remain open.

### Android cycle timing, fork observations and soak coverage on 16 December

At `eed8cb74a` the [Android acceptance driver](../../runbooks/android-managed-acceptance.md#reading-the-checkpoint-cycle-measurement)
and CLI passed 78 top-level tests with and without race detection. A
simulated two-cycle pilot accounted for a seven-second suspended wait
per cycle and collection in the second cycle. Its timing cannot establish
a window for installed Android. The 100 installed cycles remain open.

At `79ded1ce8` 13 focused CLI tests passed under race detection, including
[partial diagnostics](../../operator/diagnostics.md) and [fork refusal
guidance](../../fork-semantics.md). At `2cdb94eb7` 20 desktop comparison
tests passed, including [replay of both Linux profiles](../../runbooks/desktop-comparison.md).
The original metadata differences remain unresolved.

At `e695f5395` all 13 paired snapshot and publication restore fixture
tests passed in an isolated Linux ARM64 container with Python 3.12 and
e2fsprogs 1.47.0. Two ext4 images retained the queue after the source
and fork diverged. The [identity checks](../../reports/m4-fork-queue-2026-12-14.md)
used simulated guest reads. Installed boot and restart remain open.

The [soak harness](../../runbooks/soak.md) and CLI passed 157 top-level
tests with race detection on macOS ARM64. Both skipped Linux canary
tests passed twice in the isolated container, as did the pressure command
length test. Two runs of the actual default pressure command on tmpfs
each produced a 268435456-byte file. These logical lengths do not
measure physical disk pressure. The observation tests use synthetic
timestamps. The 30-minute pilot and uninterrupted 72-hour run still
require an installed environment and review.

### Snapshot load, page residency and pending writes on 16 December

At `77d48751f` the [soak budget](../../runbooks/soak.md#snapshot-budgets)
and [client wait measurements](../../runbooks/soak.md#reading-snapshot-concurrency)
passed the combined soak, CLI and capacity latency suites on macOS ARM64.
Race detection recorded 173 top-level passes. Eleven focused cases,
including the two skipped Linux canary tests, passed three shuffled runs
in an isolated Linux ARM64 container. The simulated barrier held two
admitted snapshot waits during a third machine's pressure command.
Cancellation left only one successful wait. Refusal and lost-response
tests retained the spent slot. Individual and combined reports rejected
an over-budget count and missing or extra recorded attempts. Client
overlap cannot establish simultaneous clone operations or a 72-hour soak.

A follow-up race run of `internal/soak` passed after reproducing two
impossible overlaps. Two snapshot waits plus a pressure command now
require at least three machine slots, or five when both waits must
reserve restore forks. Adjacent waits can reuse a slot. Mixed runs
cannot identify which waits reserved forks.

At `92377fa1b`, the first snapshot report includes ownership checks
from admission through readiness. Before the change, four synthetic
reports incorrectly counted a capture starting before steady load or
allowed overlapping admission on a worker, source machine or machine
slot. The corrected report rejects all four and counts only polling
time toward wait overlap. The harness and CLI passed 166 top-level
race tests. Both Linux canaries passed in an isolated ARM64 container.
Ordinary and integration vet passed. The shared 72-hour recording was
synthetic. Installed storage measurements remain open.

At `7ce335b13` all 39 [boot timing](../../runbooks/m0-baseline-measurement-tools.md)
and 16 [pending-write](../../runbooks/m3-installed-fault-matrix.md)
tests passed with Python 3.12 in isolated Linux ARM64. A separate
util-linux 2.38.1 `fincore` check reported 8,192 resident bytes for a
4,097-byte file on tmpfs, exercising the allowance for a final partial
page. Boot tests used a simulated jailer. The pipe exchange does not
establish an authenticated guest observation or an actual service crash.
Both installed drills remain open.

## Snapshot wait duration and terminal observation on 16 December

At `e4e1d4947`, the [soak report](../../runbooks/soak.md) counts
elapsed time with at least two successful client waits after snapshot
admission. It reports each runner's full steady interval and the shared
window separately, including overlap during pressure commands. The
72-hour recording was synthetic. Installed soak and simultaneous
physical copy evidence remain open.

The soak race suite passed after reproducing four invalid reports.
One capture started before the steady phase. Three others reused a
worker, source machine or machine slot during admission. The checks
allow reuse at the exact end of a claim and reject excess occupancy
outside a clipped observation window.

Across the soak, harness and guest protocol packages, 513 tests and
subtests passed with the race detector. Both skipped Linux canaries
passed twice in isolated Linux ARM64 alongside pressure and snapshot
checks. All 13 paired snapshot and publication restore fixture tests
passed there.

The [terminal probe](../../runbooks/m3-installed-fault-matrix.md)
at `241a13890` exercised two challenges against the Python observer.
The same probe passed eight isolated Linux ARM64
runs with a real pending PTY write, including three under the race
detector. Process status was simulated. BRW-25 still needs an
authenticated installed observation and a real disposable service crash.

The [stop verification helper](../../design/authorized-stop-retry.md)
at `0dcf4ce07` compares the original launch receipt with the records
read after exit. Three isolated Linux ARM64 runs used a live test child
and the real launch writer. The timestamp and process identity survived
the journal round trip. A failed preparation check left no retained
launch record. This test did not run Firecracker or authorize a retry.
Automatic retries remain disabled.

## Planning the shared soak and checking installer paths on 16 December

The [offline planner](../../runbooks/soak.md#offline-workload-planning)
at `9d6352664` reproduced all four examples directly from the documented
configuration. A three-minute difference in steady starts leaves only
71h57m of shared coverage for two 72-hour runners. At 72h3m per runner,
three workers with 20-minute think time allow 651 nominal lifecycle
picks per runner. The model adds eight possible drain resumes. The
resulting 659 commands are a scenario, not an observed maximum. Check
actual node placement, retained command counts and pressure overlap in
a pilot. No host window was reserved by this calculation.

The harness and soak packages passed 439 tests and subtests under the
race detector. The two Linux canaries were skipped on macOS. The
[format 4 checks](../../ci.md) at `9e3826617` passed all 53 cases,
including rejection of both obsolete paths with unchanged content.
The two frozen pre-R8 Python exceptions remain listed.

At `2c61a2201`, all 94 [upgrade continuity](../../design/node-service-upgrade.md)
cases passed three times in isolated Linux ARM64 without container
capabilities. The new cases cover supervisor directory replacement,
a change in certificate margin, backward time and ambiguous process
start ticks at stages five and ten. This exercise used fixtures.
Installed upgrade and rollback remain open.

## Linux multipart retry and measurement checks on 16 December

The stacked race run at `46e195359` passed 138 packages on macOS. This
run excluded hostruntime, checkpoint and nodeclient, and skipped the nested
mount case. The separate Linux ARM64 nodeclient run at `573110739` found
a failing multipart retry test. Its provider fixture used the number of
aborts as the page number. A collector that validates the entire bounded
window before aborting saw the same upload twice and refused the sweep.

At `5cafc5c77` the [fixture](../../../internal/nodeclient/publication_multipart_retry_test.go)
advances listings independently, checks the continuation markers, requires
ten pages before the first abort and verifies a fresh listing for the
eleventh upload. The collector stayed unchanged. Ten focused repetitions
passed on Linux ARM64 and ten under the race detector on macOS. The
full isolated Linux nodeclient rerun passed 476 top-level tests. One
child-only entry point skipped direct invocation. No provider storage was
modified by these tests.

The [XFS replay](../../../scripts/lab/checkpoint_xfs_writes.py) at
`a6ecc9fcd` checks 16 writes and eight paired disk digests. The historical
trace has no isolated write times. The five replay tests passed. The
[desktop measurement](../../runbooks/m0-baseline-measurement-tools.md)
and [Android clock review](../../runbooks/android-managed-acceptance.md)
at `5cafc5c77` passed 534 tests and subtests under the race detector
across the measurement client, Android driver and CLI. The desktop
fixture used loopback RFB and the Android reports were simulated.
Installed display measurements and the Android lifecycle run remain open.

## Offline review of measurements on 16 December

The [Android clock reviewer](../../runbooks/android-managed-acceptance.md)
at `c97ca3723` recomputed checkpoint summaries from cycle timings.
Long runs then omitted individual resume-to-frame samples, so review
could only bound published ranks. The CLI and driver passed 447
race-enabled tests and subtests with simulated reports. Revision
`9290e5b20` later retained and checked every cycle's frame time.

At `e5a5cad73` a clean checkout passed all 434 Node tests across 30 files
with Playwright 1.62.1. The [canvas test](../../../scripts/lab/m0_canvas_fps_test.mjs)
used synthetic noVNC drawing in Chromium. It measured frames presented
to a video element from the canvas. A browser receiving real guest
updates still needs a separate measurement. The test does not establish
physical refresh rate or network throughput.

The [paired inventory comparison](../../runbooks/lw18-preinstall-inventory.md)
at `3e7f94ef2` passed 25 offline cases with Python 3.12. The comparison
includes VMX controls where present and validates microcode revisions.
Two independent physical inventories and the joint review remain open.

## Local capacity and release checks on 16 December 2026

Three race-enabled runs on disposable PostgreSQL 16.16 covered
[paired snapshot accounting](../../reports/m2-capacity-admission-2026-12-14.md#restore-queued-behind-another-snapshots-deletion).
A queued restore gained space only when a separate deletion committed.
Rollback preserved the original charges. Old receipts could not release
replacement allocations. These tests used synthetic runtime receipts.
Physical disk reclamation remains open.

At `029925936`, 50 Python source checks passed, including agreement on
the selected revision in both SPDX statements for each of five programs.
All 30 Linux workflow and six offline receipt tests passed. They cover
guest device renumbering, missing paths and failed placement checks.
The [Linux workflow](../../runbooks/linux-user-workflow.md) still needs
reviewed post-merge pins and an installed guest. Browser staging stays on hold.

The [offline metadata replay](../../reports/m7-05-offline-metadata-2026-12-16.md)
compared 13 hashes and checked 63 vendor files. All 40 altered documents
were refused. After adding program identity and namespace checks, all
51 source tests passed at `5110514ec`. Signing remains outstanding.

The [replacement Android disks](../../reports/android-builder-2026-12-16.md#independent-offline-disk-review)
for `099cfea86` passed both builder verification and offline readback.
The temporary server, key and local verification volume were removed.
M0-10 remains open pending qualification and installed cycles.

### Competing restores and package timing on 17 December

At `5255f913e`, [two queued restores](../../reports/m2-capacity-admission-2026-12-14.md#competing-restores-at-the-project-and-node-limits)
could not spend the same disk release twice. Three shuffled race runs
passed on PostgreSQL 16.16 with each of the node and project limits.

At `4f7052122`, the [Linux workflow](../../runbooks/linux-user-workflow.md)
refused a late successful poll and preserved its elapsed time. The
runner accepted a simulated response at 599.9999 seconds and rejected
one at 600. Python 3.9.6 and 3.12.13 each passed 32 runner and seven
receipt tests. The loopback CLI and PostgreSQL lifecycle contract passed
using synthetic node reports. Integration vet for machines and 51 Python
3.12 release source tests passed. Installed persistence, browser checks
and post-merge runner pin review remain open.

## Public source and observer checks on 16 December 2026

The [signed lab source replay](../../reports/m7-05-offline-metadata-2026-12-16.md#signed-lab-release-and-public-sources)
matched all 67 selected files in the public archive and all 63 vendor
checksums in the signed control-plane SPDX document. The disposable
signature covers the lab release only.

At `db70d1372`, five race-enabled runs of the Go pipe tests passed.
The [pending-write observer](../../runbooks/m3-installed-fault-matrix.md#comparing-private-observer-and-probe-records)
compares the two ordered replies retained by the peer with the observer
record. Eight separate Linux ARM64 runs used blocked PTY writes with
simulated process status. BRW-25 still needs an installed service crash
during a pending write, subsequent recovery and cleanup.

At `511de63d0`, [launch cancellation checks](../../reports/launch-cancellation-2026-12-16.md#disconnect-during-preflight-and-disk-handoff)
covered restart handoff, caller disconnect and stop during guest drain.
All 27 selected Linux test executions passed after providing the inventory
fixture with a temporary home. The [Unix socket cases](../../reports/launch-cancellation-2026-12-16.md#unix-socket-disconnect-during-generation-verification)
also passed five race-enabled runs at `2a72c7a66`. Installed acceptance
remains open.

### Retained disks and offline qualification on 16 December 2026

At `13e935495`, the [private stop verification](../../design/authorized-stop-retry.md#syncing-the-retained-disk-pair-under-one-approval)
spent a fresh approval, synced the retained pair, checked both source
digests and synced the operation directory and workspace. All 13 selected
Linux ARM64 stop verification and source tests passed three shuffled runs
in an isolated root container. The disk test covered 22 cases each time.
No second shutdown was requested. The tests used small files and simulated
guest evidence. Approval delivery, installed timing and publication remain
open. Retry stays disabled.

The [Android archive reader](../../reports/android-builder-2026-12-16.md#compressed-artifact-review-on-16-december)
also passed private workflow replay. No installed qualification ran.

### Stop and inventory review on 16 December 2026

The [retained resource checks](../../design/authorized-stop-retry.md#rechecking-the-original-helper-and-released-resources)
passed at `3033d5c3c` in an isolated Linux fixture. Retry remains disabled.
At `0b01a433c` the [paired export review](../../reports/joint-inventory-2026-12-16.md#paired-authority-during-locked-inspection)
required both administrators through three locked observations. The
disposable PostgreSQL and Linux fixtures stopped disclosure after
demotion. This grants no permission to clear retained records.
At `50b5de090`, all 56 offline install tests and seven Android wrapper
tests passed. The truncated header case simulates the Python decoder
error. The pinned private package and its reviewed code remain unchanged.

### Baseline and retention replay on 16 December

At `7156290d2`, three [baseline tests](../../reports/m0-baseline-2026-12-14.md#replay-on-16-december)
reproduced the 12 reported measurements and checked rejection of changed
inputs and tables. At `6424f291c`, ten focused Go tests passed under the
race detector, including [both inventory response formats](../../design/teardown-inventory-issuer.md#review-clocks-on-16-december).

At `f63d24c03`, the [audit reviewer](../../operator/audit.md) computed
both the full comparison digest and the expected retained digest from
one signed snapshot. Four focused tests passed with the race detector
on disposable loopback PostgreSQL 16.16 after the checkpoint fixture
refused a socket-only database. Nine age scenarios covered genesis,
a later cut, keeping all rows, all rows expired, an already empty suffix,
overdue rows, younger rows, a clock correction and a future event.
The strict review withheld both pins on age conflicts and on an unsigned
head. No fixture databases remained. The suffix replay uses synthetic
rows. Independent custody, holds and actual expiry enforcement remain open.

The broader audit run flagged a stale registration for the renamed
owner reader and two unregistered paired checks. Independent review
confirmed that the two SQL transactions are read-only and the node
refresh issues no command. After updating the registrations, both
administrator guards passed with integration tags. The audit and CLI
packages passed under the race detector. Default and integration vet
passed for machines, audit and the CLI. Export still requires the
separately committed audit event.

### Boot, restart and fleet review on 16 December

- At `87f554a93`, 20 [boot harness tests](../../../scripts/lab/test_boot_smoke.py)
  and four [summary tests](../../../scripts/lab/test_boot_summary_review.py)
  passed. The staged config matched the independent calculation for all
  three modes before simulated launch failure. Disk bytes, interpreter
  identity and the L01 and L18 repeats remain unverified.
- At `cb54ee21a`, the [R2 cleanup review](../../../scripts/lab/m1_restart_cleanup_review.py)
  rejected six inconsistencies that initially passed, including a stale
  helper heartbeat sequence and a restart at the prior heartbeat time.
  Three cleanup and four inventory tests passed using simulated records.
  The live writer was unchanged. Keep R2 open for installed observations.
- At `c7d0effb5`, 16 Linux ARM64 tests covering source reads and stop
  verification passed three shuffled runs, including 22 [route cases](../../design/authorized-stop-retry.md#comparing-the-original-fleet-route)
  per run. A final cancellation and closure of the runtime lock had both
  been accepted before the last liveness check. Approval delivery, real
  shutdown eligibility and installed interruption evidence remain open.

The unchanged M1 follow-on suite passed all 81 tests in an isolated
Linux container using Python 3.12. The Mac fixture could not read its
simulated hostname under a temporary path with spaces. The first Linux
setup lacked Python on the fixture PATH. The passing run supplied it
at the expected location. These runs used simulated hosts only.

At `deecf77c0`, six [approval cases](../../../internal/machines/teardown_inventory_approval_integration_test.go)
that previously passed the internal signature comparison now refuse a
missing or conflicting plan, node or generation, or an empty owner list.
The earlier result concerned the private approval comparison alone.
It did not demonstrate disclosure past the later inventory rebuild.
Ten focused Go tests passed with the race detector and disposable
PostgreSQL 16.16. The [owner decision](../../design/teardown-inventory-issuer.md#installation-boundaries-after-reinstall)
requires separate reviews for each installation. The scope supplies the
plan label. Independent attribution remains mandatory even when two
installations use identical plans. Unassigned history blocks teardown.

### Installation attribution, restore placement and stop verification on 16 December

- At `92f90f5ab` the [cold history comparison](../../design/teardown-inventory-issuer.md#cold-snapshot-history-for-one-installation)
  rejected the original fixture without enrollment and matched the copy
  with a synthetic prefix. At `099a7a065` the [installation source](../../design/teardown-inventory-issuer.md#comparing-installation-evidence-at-each-refresh)
  refused ten changes on a second observation and a separate revocation.
  Three Linux ARM64 runs covered the original DATA comparison. The issuer
  used a simulated observer. A witnessed end-to-end review under the
  original lock remains open for each installation. The 32 markers stay held.
- At `d39b14b3f` the [restore target comparison](../../compressed-publications-design.md#restore-target-comparison-on-16-december-2026)
  refused a fully reserved CPU and accepted one spare. Fifteen selected
  tests including installation attribution and restore placement passed
  under the race detector on disposable PostgreSQL 16.16. No test schemas
  remained. At `1117907d4` five [decoder tests](../../compressed-publications-design.md#decoder-observations-on-16-december-2026)
  passed with synthetic observations. The first fixture used a partial
  write that the helper cannot accept. The revised test requires the full
  acknowledgement. Installed memory and independent restore remain open.
- At `15afbbe77` the [fleet and storage comparison](../../design/authorized-stop-retry.md#rechecking-the-same-route-during-storage-verification)
  passed 29 disk sync cases in each of three shuffled Linux ARM64 runs.
  The first combined fixture lacked the private permissions required by
  the network pool. The corrected fixture uses an owner-only workspace.
  The final fleet scan precedes the last disk comparison. No automatic
  retry, second shutdown or terminal publication was enabled.

### Installation review and apply restrictions on 16 December

- At `3af9bc6dc` the [enrolled cases](../../reports/joint-inventory-2026-12-16.md#installation-baseline-before-redemption)
  captured the original journal before redemption. At `487421d67`
  [inventory-backed v1 apply](../../reports/joint-inventory-2026-12-16.md#inventory-backed-v1-apply-refusal)
  refused fresh and interrupted runs while preserving completed receipt
  checks. The [owner decision](../../design/teardown-inventory-issuer.md#binding-and-freshness-before-apply)
  requires the exact signed export, installation and workspace history
  plus a fresh check of both administrators and unchanged history.
- At `15d62065d` the private [plan-specific response](../../reports/joint-inventory-2026-12-16.md#plan-specific-control-plane-response)
  covered the candidate and reviewed pins. At `360263269` the
  [writer exit exercise](../../reports/joint-inventory-2026-12-16.md#reload-after-the-review-writer-exits)
  required another locked review before the final challenge. The SQL
  authority and workspace remain fixtures. INS-46 and L14 stay open.
  No installed archive was changed.
- At `75ccaeb69` a [new reviewer process](../../reports/joint-inventory-2026-12-16.md#reload-after-the-reviewer-exits)
  reopened the same installation and repeated the locked comparison in
  the paired, warm and four-owner fixtures. All seven scenarios passed.
  The SQL supervisor retained the export and digest. INS-46 and L14
  still require independent custody and installed evidence.
- At `816703e9f` the [plan signing tests](../../reports/joint-inventory-2026-12-16.md#authority-changes-during-plan-signing)
  refused loss of either administrator before or during signing. The
  reviewer refused a stale plan response and a simulated disconnect.
  These fixture results do not authorize apply.

### Two dedicated hosts on 16 December

At `feb5d6241` the [Paris inventory](../../reports/lw18-paris-inventory-2026-12-16.md)
compared two physical EPYC hosts. Both rental keys and servers were
verified absent. The owner capped the full two-host window at 24 hours
including cleanup and approved this shorter inventory only. M0-01
remains open for boot differences and installed class evidence.

At `b08f6cf35` all 28 inventory tests passed on both Python versions.
The [boot template check](../../reports/lw18-paris-inventory-2026-12-16.md#follow-up-for-future-hosts)
requires new observations. The Paris boot and firmware differences remain
unresolved.

At `3ec929142` the [L01H sanction candidate](../../runbooks/ckp22-sanction-review.md)
passed 12 offline tests on macOS with Python 3.9.6 and 3.12.13 and in an
unprivileged, networkless Linux container with Python 3.12. The temporary
CLI exercised arm, confirmation, disarm and rearm. Timeout, invalid output,
command failure and missing readback consumed the attempt. Focused Go
tests in `cmd/shapebox` and `internal/serviceinstall` passed, including
refusal of a baseline that appeared during drain. The installer checks the
expected action and digest under its lock. L01H remains held for independent
pins, an eligible installation, change and restore tooling and an approved
drill. No lab command ran.

At `c404a3ccc` the [offline DNS comparison](../../runbooks/preview-domain.md#compare-the-preview-dns-export-offline)
and origin policy tests passed three times. Go vet passed for the new tool.
The built command accepted the documented synthetic wildcard with
`admission=false` and refused a changed gateway address and same-site
origins even with fresh file digests. The proposed sibling origins also
failed the product diagnostic. L17 still requires a separate dedicated
preview site, verified gateway ownership, complete public DNS and TLS
evidence and the approved browser window.

At `285db79a5` all seven joint scenarios passed with the host race detector
and disposable PostgreSQL. [An unassigned fleet owner](../../reports/joint-inventory-2026-12-16.md#fleet-changes-during-plan-confirmation)
blocked confirmation both before a request and during a valid signed
response. Fresh confirmation passed after restoring the synthetic fleet.
INS-46 remains open for complete history checks, independent custody and
installed recovery. Inventory-backed apply stays disabled.

At `cde8d09f1` the [paired history review](../../reports/joint-inventory-2026-12-16.md#rebuilding-the-plan-around-the-response)
refused a reordered snapshot deletion record despite unchanged fleet
terminals and a fresh signature. All seven joint scenarios passed after
the fixture verified the early refusal and independently exercised the
history scan. INS-46 still needs the protected plan file rechecked,
independent custody and installed proof. No archive access was required.

At `c5c1ca755` the [protected installer plan](../../reports/joint-inventory-2026-12-16.md#reopening-the-original-installer-plan)
check refused a byte-identical file replacement during signed review.
Seven joint scenarios and three Linux checkpoint tests passed. INS-46
remains open for independent custody, installed recovery and enforcement
at apply. No archive or installed node was changed.

## L17 domain review on 16 December

The owner selected the existing product origin and a dedicated test
site representing one customer. This replaces the earlier shared-site
candidate. The operator configures previews for each deployment.
The product integration requires customer-owned subdomains. The
[current single-base test](../../runbooks/preview-domain.md#testing-one-customer-domain-with-an-existing-product)
does not establish multi-customer domain selection.

The product diagnostic passed site separation. Route hosts still share
a browser site. Both authoritative servers returned NXDOMAIN for the
base, wildcard and DNS challenge name before configuration. This does
not verify zone contents or domain control. Thirteen focused local tests
passed across previeworigin, previewgateway and httpapi, including
refusal of another base and a customer alias. L17 remains held pending
gateway ownership, DNS, public TLS, renewal and installed browser tests.

## Parallel verification on 16 December

- At `7ae1c4319` the offline [customer domain comparison](../../design/customer-preview-domains.md)
  checked separate project bindings and rejected stale and mismatched hosts.
  The origin package passed three runs. This selector has no live caller.
- At `75a9ec77d` three PostgreSQL 16 preview tests passed three times with
  the race detector. Concurrent redemption through the gateway created
  one session. Revocation refused an outstanding ticket and the prior
  cookie. Node discovery and TLS metadata were simulated. PostgreSQL
  stopped. Public DNS, installed browsers and delegated access remain open.
- At `b35fec08b` all 20 guest inventory tests passed with synthetic disk
  changes and replacements. [Joint disk and runtime verification](../../reports/desktop-rebuild-2026-12-16.md#joint-runtime-and-disk-verification-still-required)
  on the retained images and production signatures remain outstanding.
- At `644729934` all 29 [host inventory](../../runbooks/lw18-preinstall-inventory.md)
  tests passed, including overlaps with spare disks. No new physical
  inventory was collected. G0 still needs installed measurements and review.
- At `e4d067283` the [supervisor commitment](../../reports/joint-inventory-2026-12-16.md#original-plan-commitment-held-by-the-supervisor)
  survived independent process handoff in memory. INS-46 still needs
  durable custody and installed recovery.
- At `f5fbf0f95` the [pending approval checks](../../design/authorized-stop-retry.md#ownership-while-the-approval-is-pending)
  refused seven launch substitutions. LNX-24 remains open and the
  production retry is disabled.

## Android timing and shared snapshot waits

At `e76dc1ebf` the [Android reviewer](../../runbooks/android-managed-acceptance.md)
and live sequence check required the entire measured dwell between
suspend and resume assertions. The Android package and CLI passed.
The 100-cycle synthetic report test also passed after tightening the
excessive interval fixture. Flattened times and an interval one
microsecond short failed review. M0-10 still needs installed cycles.

At `c491e1e77` the [optional replay check](../../runbooks/soak.md#require-overlap-when-reviewing-a-recorded-run)
required positive client wait overlap during pressure for each runner
with a snapshot workload. The soak package and CLI passed. Synthetic
replays rejected an empty workload, incomplete evidence and overlap
outside the shared window. Go vet passed for both packages and both
commands. No host workload ran. M7-04 still needs installed measurements
and an uninterrupted 72-hour run.

All 104 observer tests for the G5 revision at `9bab7e8b3` passed together
on macOS with Bash 3.2 when the relocated fixture used a private temporary
directory without spaces. The observer payload stayed unchanged. This
test result grants no lab access or installed verification.

## Stop completion and customer preview evidence on 16 December

At `f92bd71b6` the first stop completion after a successful boot requires
compute to remain held. The [PostgreSQL regression](../../../internal/machines/stop_shutdown_integration_test.go)
confirmed that a premature release left the operation pending without
transitions or outbox events. Failed startup preserved its earlier
release time. Eleven race-enabled tests passed, including historical
replay, deletion, cold restart and resumed checkpoint cleanup.

The [independent client](../../design/independent-client-review.md#terminal-and-preview-combinations-on-16-december)
passed all four terminal and preview combinations three times. Both
disposable PostgreSQL servers stopped. The [control comparison](../../design/customer-preview-domains.md#offline-control-comparison-on-16-december)
accepted a single matching TXT observation across concurrent callers.
Integration vet passed for machines, httpapi and previeworigin. No public
gateway, customer domain or delegated access was enabled.

## Custody and customer certificate checks on 16 December

The [signed custody fixture](../../reports/joint-inventory-2026-12-16.md#signed-custody-file-after-a-separate-host-writer-exits)
passed the joint run after the writer exited. The live supervisor retained
the verification key and file identity. INS-46 still requires independent
custody and a fresh check under the DATA lock. Apply stays disabled.

The [offline certificate comparison](../../design/customer-preview-domains.md#offline-certificate-name-comparison)
required the exact wildcard for each customer and refused unrelated names.
The previeworigin package passed three times with the race detector and
passed vet. A second three-run race check and vet passed with self-signed
DER certificates. Reissued certificates sharing a key across customers
or with the dashboard failed the comparison. A new customer key passed
at renewal. L17 still needs installed verification and public trust.

### Paired disk and inventory checks on 17 December

At `e07e69127`, all 20 guest inventory tests and 29 host inventory
tests passed. The [paired disk comparison](../../reports/desktop-rebuild-2026-12-16.md#joint-runtime-and-disk-verification-still-required)
used small synthetic files. It rejected hard links across sets, repeated
candidate names, reordered inputs and replacement during either read.
Verification with all eight original disks is still outstanding.

At `c88fad432`, all six [joint inventory tests](../../reports/joint-inventory-2026-12-16.md)
passed with the race detector in 23.788 seconds of Go test time.
PostgreSQL stopped after the disposable Linux fixtures exited.
The supervisor retained the verification key. Independent recovery
and a fresh locked check before apply remain open. No retained data
was removed.

Twelve preview tests passed with the race detector and PostgreSQL 16.16,
including registration separation and concurrent proof consumption.
The independent Python client passed all four combinations of terminal
and preview availability over loopback. Public DNS, TLS renewal and
installed browser checks remain open. At `08f881d66`, seven focused
race tests passed across the soak and CLI packages with snapshot
admission and shared pressure intervals checked together.

## Combined recovery checks on 16 December

At `852bc1965`, all 18 recovery dashboard tests, 25 Android observer tests
and seven CLI fork disclosure and recovery tests passed. The race detector
covered the CLI selection and all 72 top-level Android acceptance tests
(258.996 seconds for the Android package). The
[publication restore selection](../../reports/m4-recovery-2026-12-16.md)
passed all 13 top-level tests with PostgreSQL 16.16 and the race detector
in 12.041 seconds. The disposable server stopped. These results cover the
combined source changes. The observer fixtures cannot establish installed
Android cycles, and the restore tests still need an independent host for
the M4-02 boot and disk checks.

At `795b2cb0b`, the [customer proof tests](../../design/customer-preview-domains.md#postgresql-proof-consumption-on-16-december)
passed three times with PostgreSQL 16.16 and the race detector in 9.849
seconds. Both ordinary and integration vet passed for previeworigin.
The disposable server stopped. The database comparison exercised one
current row across independent sessions. L17 still requires the installed
binding lifecycle and public gateway tests.

## Pending preview reservations on 16 December

At `b651a0a63` previeworigin passed three race-enabled runs. At
`71dbeb0d1` the administrator inventory tracks the existing check in
`refreshBound` after the paired teardown helper split. The audit package
and migration unit tests passed with the race detector.

[Schema 104](../../operator/upgrade.md#customer-preview-reservations-0104)
at `0d047caba` passed the populated 103 upgrade, rollback, replay, prior
migration plan refusal, runtime privilege and history drift tests on disposable
PostgreSQL 16.16. The role-split backup and fenced restore preserved two
generations and refused runtime edits. The transfer and reboot inventory
checks passed. This was a local restore with synthetic records.

At `25710794b` the [reservation test](../../../internal/machines/preview_customer_reservation_integration_test.go)
passed three times with the race detector in 8.637 seconds. Two projects
competed for a registration, then one project raced two rebinds. Only
one transaction won each race. Expiry during a site lock wait and an
audit failure each left no claim. The disposable servers stopped. Both
vet configurations passed for the affected packages. L17 remains open.
The [pending store](../../design/customer-preview-domains.md#pending-reservations-on-16-december)
has no public entry point and the installed gateway remains unverified.

## Customer proof history on 16 December

At `2f39b6cea` the previeworigin tests passed three times with the race
detector. [Migration 0105](../../operator/upgrade.md#customer-preview-proofs-0105)
at `0c3666f5a` passed the 104 upgrade, interruption, replay, prior plan
refusal, retention, time bounds and role checks. A local role-split backup
and fenced restore retained one consumed challenge and one pending challenge
on separate generations. This synthetic history makes no claim about
current DNS ownership.

At `9bd1fb55f` the [reservation proof test](../../../internal/machines/preview_customer_proof_integration_test.go)
passed three times with PostgreSQL 16.16 and the race detector in 16.110
seconds. Only one of two concurrent verifications committed. Rebinding
the same origin invalidated the previous challenge. Expiry during the
audit write rolled back issuance and verification in separate cases.
Audit and migration unit tests and both vet configurations passed. The
disposable servers stopped. [L17 still needs installed evidence](../../design/customer-preview-domains.md#reservation-proof-transactions-on-16-december)
including authoritative collection and gateway behavior.

## Direct preview TXT checks on 16 December

At `092071633` the previeworigin package passed three race-enabled runs
using in-memory DNS servers. The reader rejected conflicting, malformed,
cancelled and stalled responses. At `132ae9d68` the
[observation test](../../../internal/machines/preview_customer_observe_integration_test.go)
passed three times under the race detector with PostgreSQL 16.16 in
10.723 seconds. A rebind, administrator demotion or session revocation
during the lookup prevented a receipt. A database wait through challenge
expiry prevented the lookup itself. PostgreSQL stopped and both vet
configurations passed for previeworigin and machines. No public DNS
traffic or changes occurred. The [live checks](../../design/customer-preview-domains.md#direct-txt-observation-on-16-december)
remain open for L17.

## Offline certificate coverage on 16 December

At `b15252745`, three race-enabled previeworigin runs passed in 2.206
seconds, including [TestCustomerCertificateWindow](../../../internal/previeworigin/customer_certificate_window_test.go).
Synthetic chains covered expiry at each level, split trust intervals,
wrong names, key reuse and extra or reordered issuers. Both ordinary
and integration-tagged vet passed. L17 remains open pending live
[certificate and gateway evidence](../../design/customer-preview-domains.md#certificate-coverage-for-a-planned-window).

## Preview review and recovery on 17 December

At `9fa2e03f2`, 27 top-level race tests passed across preview origins,
machines, migrations, role-separated recovery and audit. PostgreSQL
16.16 restored the reservation and proof history, then stopped.
All 12 campaign checks passed on synthetic ledgers.

At `7d178588d`, the preview origin package passed three race-enabled
runs. Before the fix a dashboard certificate could name a customer's
registration, and a leaf restricted to key encipherment passed the
[window check](../../design/customer-preview-domains.md#certificate-coverage-for-a-planned-window).
Both cases now fail. A leaf without the optional Key Usage extension
still passes with a valid chain and server authentication usage.
The fixtures establish no public trust, key possession or installed
gateway behavior.

## Selected host coverage on 16 December

At `e1c8393ec`, all 12 [campaign checker tests](../../../scripts/lab/test_lw18_campaigns.py)
passed. A pair from an older release counted as zero for the selected
release. A substitute host, a repeated alias or two partial runs could
not supply missing coverage. The legacy array report stayed unchanged.
These synthetic ledgers establish no physical independence or installed
results. G0 still needs the two reviewed hosts and original receipts.

## Internal customer assignments on 16 December

At `7e3acd088`, three race-enabled PostgreSQL 16.16 runs covered
[assignment refusals](../../../internal/machines/preview_customer_assignment_integration_test.go),
reservation, proof, observation and the staging release race in 42.672
seconds. Expiry during a blocked site insert left no site, reservation
or audit event. The restore race exercised both commit and rollback.

At `f42076707`, three further proof and observation runs passed under
the race detector in 31.908 seconds. A sibling assignment prevented
lookup. A reply at the assignment deadline yielded no receipt. Both
machines vet configurations passed and the temporary databases stopped.
The [static assignment limits](../../design/customer-preview-domains.md#reservation-proof-transactions-on-16-december)
keep L17 open. No live DNS or gateway changes were made.

## Customer assignment continuity on 16 December

At `2dafdcf30`, [migration 106](../../operator/upgrade.md#customer-preview-assignments-0106)
passed the upgrade, rollback, replay, prior-reader and runtime-role checks
with PostgreSQL 16.16. Four race-enabled migration tests took 3.365
seconds. The role-split backup and restore run took 4.018 seconds and
preserved both the legacy null and the assigned digest. Migration unit
tests passed.

At `1b2aea121`, five preview tests passed three times with the race
detector in 47.018 seconds. The [legacy case](../../../internal/machines/preview_customer_legacy_integration_test.go)
retained the original claim but refused issuance and verification.
Changing the assignment revision, operator origins or expiry by even
one nanosecond prevented proof use. The fixed commitment vector and
both vet configurations passed. Temporary PostgreSQL servers stopped.
These checks do not establish live operator approval, revocation during
lookup or gateway activation. L17 remains open.

## Customer preview withdrawal on 16 December

The [schema 107 migration](../../operator/upgrade.md#customer-preview-withdrawals-0107)
at `abcd4a928` passed seven focused race-enabled PostgreSQL 16.16 tests
in 4.484 seconds, including the runtime grants and both fence inventories.
The role-split backup and restore run passed in 3.791 seconds. It retained
the original withdrawal actor, reason, binding and timestamp.

At `00947317b`, six preview integration tests passed three times with
the race detector in 52.774 seconds. The [withdrawal test](../../../internal/machines/preview_customer_withdraw_integration_test.go)
committed a withdrawal during a simulated lookup. The correct answer
produced no receipt and a later attempt never reached the reader.
Withdrawal after verification preserved the old receipt. An audit failure
or session expiry during audit rolled the withdrawal back. Audit and
migration unit tests and both vet configurations passed. All temporary
PostgreSQL servers stopped. Live gateway removal, browser session closure
and operator integration still require [separate evidence](../../design/customer-preview-domains.md#withdrawing-proof-authority).

## Customer TLS selection on 16 December

At `65b36200b`, three race-enabled previeworigin runs passed in 2.423
seconds. The [TLS fixture](../../../internal/previeworigin/customer_tls_test.go)
used two projects, in-memory connections and a private test CA. It checked
the actual leaf served before and after renewal. Invalid names, stale
selections, a mismatched key and a delayed competing publication were
refused. Withdrawal of one project left the other available. No client
ticket was cached. The dashboard name checks refused overlapping DNS names.

The existing single-base listener passed 16 focused control-plane and
10 gateway tests under the race detector. Both previeworigin vet
configurations passed. L17 remains open for the [installed checks](../../design/customer-preview-domains.md#customer-tls-handshakes).

## PostgreSQL and TLS preview rehearsal on 16 December

At `28f9c98c8`, [TestCustomerPreviewWithdrawal](../../../internal/machines/preview_customer_withdraw_integration_test.go)
passed three race-enabled runs against PostgreSQL 16.16 in 16.202 seconds.
A verified in-memory TLS handshake failed while a writer held the project
lock and succeeded again after rollback. Subsequent handshakes failed
after withdrawal, after a new pending generation on the same origin and
after proof expiry with an otherwise valid certificate. Mismatched receipt
and revision checks failed as expected. The database stopped and both vet
configurations passed. The [fixture limits](../../design/customer-preview-domains.md#checking-proof-history-during-a-handshake)
leave L17 open.

## L17 open connection rehearsal on 16 December

At `d71b79d73`, three race-enabled PostgreSQL 16.16 withdrawal runs
passed in 16.286 seconds. A writer caused refusal before the caller's
one-second deadline. An expired proof remained stored while the assignment
was still valid. The database stopped and both vet configurations passed.

At `110a9a71d`, three race-enabled previeworigin runs passed in 2.514
seconds and vet passed. The [connection tests](../../../internal/previeworigin/customer_tls_test.go)
checked two projects and refused mismatched ports, routes and generations.
A withdrawal affected only its own project. Publication changes between
accept and handshake, during review and after handshake all invalidated
requests on the older connection. The [remaining gateway work](../../design/customer-preview-domains.md#checking-each-request-on-an-open-connection)
keeps L17 open.

## L17 retained TLS connection on 16 December

At `657e0f6ae`, three race-enabled PostgreSQL 16.16 withdrawal runs
passed in 16.768 seconds. Both vet configurations passed and the database
stopped. The [fixture](../../../internal/previeworigin/customer_tls_contract_integration.go)
sent HTTP/1.1 requests through the first verified TLS connection and
checked each parsed authority against the route and current proof.
A writer blocked admission until rollback. Withdrawal, replacement by a
pending generation and proof expiry each prevented admission on an open
connection and prevented a new handshake. The fixture sends no HTTP
responses. Installed forwarding, idle stream closure and browser evidence
remain outstanding.

## L17 idle connection rehearsal on 16 December

At `866ff0db2`, three race-enabled previeworigin runs passed in 5.951
seconds. Both vet configurations passed. The [idle fixture](../../../internal/previeworigin/customer_idle_test.go)
used a verified TLS connection with concurrent reads and writes. It
checked withdrawal on the second review, a stale generation, expiry,
parent cancellation and a stalled callback. In the stall case the test
withheld the callback result until the socket operations ended and the
attachment was cancelled. The two-second test bound checks eventual
closure. Precise installed latency and the [gateway checks](../../design/customer-preview-domains.md#monitoring-a-dedicated-connection-while-idle)
remain open.

## L17 idle connection and PostgreSQL on 16 December

At `436feb8e3`, three race-enabled [withdrawal runs](../../../internal/machines/preview_customer_withdraw_integration_test.go)
passed in 17.168 seconds with PostgreSQL 16.16. Both vet configurations
passed and the temporary database stopped. A separate idle TLS connection
observed an accepted proof and then a refusal during withdrawal while
the simulated attachment was still active. The attachment was cancelled
and the client saw EOF. The refusal may occur while the writer holds the
project lock. After commit, the retained HTTP request and fresh handshake
also failed. This fixture has no installed gateway, node or browser.

## Preview attachment checks on 17 December

At `9e7ad3b9b`, 35 focused race tests passed across preview origins,
machines, schema upgrades, role-separated recovery and audit. PostgreSQL
16.16 stopped after the run. The fixtures covered assignment changes,
proof expiry, withdrawal and idle connection closure.

Before the [gateway change](../../design/interactive-client-transport.md#preview-attachment-checks)
a second WebSocket message reached the client after the fixture revoked
the attachment during a guest read. The new check refused that message.
A separate request test sent the first 32 KiB and refused the next byte.
A replacement relay could not release the original owner's lease.

At `9df6499dd`, the gateway and relay packages passed with the race
detector. Three shuffled runs of the focused tests and vet passed.
Thirteen PostgreSQL attachment and HTTP tests passed with the race
detector and the disposable server stopped. The WebSocket test used a
loopback guest, a fake authority and a simulated node. It did not measure
database throughput or verify public routing. L17 remains open.

At `952396551`, a blocked write ended at the acknowledged lease deadline
despite a later socket deadline and a newer expiry reported by the store.
The earlier implementation kept the write open. A saturated relay had
also retained the owner record after an unsent terminal close. That case
now retires the record without releasing the database lease. The gateway
and relay race suites passed again, including three shuffled runs of
the focused cases. Both ordinary and integration vet passed.

### Customer preview batches and relay renewal

At `1d0e2f559`, the [withdrawal test](../../../internal/machines/preview_customer_withdraw_integration_test.go)
delivered one marker over TLS. After PostgreSQL 16.16 committed withdrawal,
the next guest read completed and the current proof check refused the
binding. Attachment authorization remained positive to isolate the proof
decision. The attachment was cancelled and the client read zero bytes
and EOF. A timeout would fail the test. The disposable database stopped.

The dedicated connection cases also exercised a full 32 KiB batch,
an attachment refusal, a changed generation, cancellation, a stalled
check and a blocked write. The shared gateway renewal test passed three
times with timely and late acknowledgements. Both preview packages and
the two focused integration tests passed with race detection. Integration
vet passed for the gateway, origin and machines packages. These fixtures
use in-memory transports. L17 still needs installed traffic, browser
isolation, certificate renewal and coordinated withdrawal across replicas.

At `7a1b69bf2`, a second TLS connection independently exercised admitted
client input. The first request marker reached the simulated guest. The
client finished writing the second marker after withdrawal, but the
gateway forwarded zero bytes to the guest and cancelled the attachment.
The client saw EOF. Both focused PostgreSQL and TLS tests passed under
the race detector. The origin package passed three shuffled race runs,
including cancellation during a blocked guest write. Ordinary and
integration vet passed for origin and machines. HTTP admission and an
installed gateway remain separate requirements.

### Snapshot timing and local clocks

At `b717dc519`, the [soak report](../../runbooks/soak.md) exposed the
largest difference between local wall and monotonic elapsed time for
successful timed waits and pressure commands. The earlier combined test
reused timestamps from a third start time, shifting elapsed time by one
and four minutes. The corrected fixture reports zero for both runners.
Synthetic shifts of one second in either direction were visible even
when the pressure event ended before the shared window. The existing
72-hour replay retained its one minute of shared wait overlap.

The harness and CLI passed 173 top-level tests with race detection on
macOS ARM64. Both skipped Linux canaries passed in an isolated Linux
ARM64 container. Ordinary and integration vet passed. The diagnostic
cannot detect a constant offset between hosts. Independent clock
measurements and an uninterrupted installed soak remain outstanding.

### Dedicated preview stream withdrawal

At `4c21c5bb0`, the [dedicated stream](../../../internal/previeworigin/customer_duplex.go)
ran the idle monitor and both traffic directions together. In the first
implementation, attachment refusal, generation mismatch and expiry
could close TLS before attachment cancellation. Probes on both transports
now check cancellation at close. Six cases passed five shuffled race
runs, including blocked writes in both directions and idle withdrawal.

The [PostgreSQL fixture](../../../internal/previeworigin/customer_duplex_integration.go)
exchanged request and response markers over one TLS connection. It waited
for withdrawal to commit before the next proof lookup so a competing
writer alone could not explain refusal. The lookup denied the binding,
the attachment was cancelled, both workers exited and both peers read
EOF without pending bytes. The TLS and withdrawal tests passed twice
with the race detector on PostgreSQL 16.16. The disposable server stopped.
The origin race suite and both vet configurations for origin and machines
passed. This in-memory stream does not exercise installed HTTP framing,
WebSocket negotiation, relay release or withdrawal across replicas.

### Paired review freshness and release inventory

At `95e4f9bd1`, all six [joint tests](../../reports/joint-inventory-2026-12-16.md#authority-changes-during-custody-reads)
passed with the host race detector. A fresh reader verified the record
and plan commitment after the writer exited. The three paired scenarios
refused both administrator and installation drift during the last custody
read before signing and the last read before returning the signature.
Five separate PostgreSQL and clock tests passed under race detection.
Ordinary and integration vet passed for machines and teardownproof.
INS-46 remains open for independent custody, recovery after supervisor
loss and fresh verification under the original DATA lock before apply.
No retained history was accessed.

At `491fe0dc9`, all 21 guest inventory tests passed. The [runtime
comparison](../../reports/rel12-inventory-signature-2026-12-16.md)
checked four package records against the companion and both image
inventories. Seven altered records failed comparison. The check used
recorded metadata. Joint runtime and disk verification remains open.

### Custody recovery and binary metadata

At `220539fbe`, all six [joint tests](../../reports/joint-inventory-2026-12-16.md#recovery-after-the-custody-supervisor-exits)
passed after separating the custody supervisor from the recovery reader.
The reference, custody, paired plan and observation tests passed under
race detection, as did both audit checks. Ordinary and integration vet
passed for machines and teardownproof. The harness retained the reference
digest. Independent custody and installed recovery remain open.

At `32138fc8e`, 53 release source tests passed, including comparisons
of SPDX binary sizes and licence text for five synthetic programs.
The [offline readers](../../signed-release-archives.md) compare the
byte count with the manifest or staged program. No release archive was
built or authenticated in this run.

### M7-05 retained releases on 17 December

At `8196ed693`, the [two retained archives](../../reports/m7-05-go-notices-2026-12-16.md#archive-and-browser-replay-on-17-december)
passed streamed inspection. Each release matched five programs, 24 Go
modules and 63 browser payloads. Ten public inputs per commit matched
local Git. The 66 release source tests passed on three Python versions.
This evidence covers the two named builds only. Distribution remains held.

At `2b2d9cdf3` both [archive input reports](../../reports/m7-05-go-notices-2026-12-16.md#replay-input-evidence-on-17-december)
matched the pinned compressed digests, byte sizes and 17 entries per
release. The extracted comparison for `87927b25b` matched all fields
outside the input description. All 67 source comparison tests and
21 guest inventory tests passed on Python 3.11 through 3.13.

### L01H observer comparison on 17 December

At `9b970b5a4`, [both format 4 observers](../../reports/format4-lab-payloads-2026-12-15.md#l01h-report-presence-and-baseline-reads)
distinguished missing and invalid host stack reports in PostgreSQL 16.16.
Two control-plane tests passed. Each of two Python interpreters passed
nine fixture tests and six pin tests. The original observer stays frozen.
L01H still needs independent pins, stack-change and restore tooling,
an approved installation and an isolated window.

### Custody file comparison on 17 December 2026

At `f91cbeec5` the [recovery reader](../../reports/joint-inventory-2026-12-16.md#changes-during-custody-recovery)
refused four changes that passed with its final file comparison omitted.
The stable control, four refusals and six joint inventory tests passed.
Disposable resources were removed. The witness was simulated. Installed
review under each original DATA lock and fresh authorization before
apply remain open. No retained archive was changed.

### Qualification review integration on 17 December

At `5418809e5`, the [Android reviewer](../../runbooks/android-qualification-review.md)
passed ten top-level race tests, including a PostgreSQL 16.16 capture and
the Python-to-Go comparison. The test overlay redirected the disposable
database directory only. The database held synthetic qualification
records. Python 3.12 passed 56 format 4 tests, seven qualification tests
and seven pending-write pipe tests. Three start and authorized stop
boundary tests passed with race detection and simulated managers.
Live qualification, installed cancellation and pending-write recovery
remain open.

### Stop verification across processes on 17 December 2026

At `398e82b86`, the [joint test](../../design/authorized-stop-retry.md#one-approval-across-processes)
passed with a race-enabled PostgreSQL 16.16 parent and an isolated Linux
ARM64 helper. All 40 disk cases passed, including refusal of a signature
predating the challenge. Three shuffled race runs passed the approval
suite and eight transaction interleavings. The disposable database and
container were removed. The guest and timeout were simulated. No second
shutdown occurred, no terminal was published and all reservations stayed
held in the joint test. LNX-24 remains open and retry stays disabled.

## Legacy preview withdrawal on 17 December

At `0f6b47f0a` the [legacy claim test](../../../internal/machines/preview_customer_legacy_integration_test.go)
passed three shuffled race runs on disposable PostgreSQL 16.16. An
administrator withdrew the current claim without assigning it. The
registration stayed with the original project and a new generation
received a separate challenge. Before adding this case the combined
branch passed the schema 106 and 107 migration checks, runtime grant
checks, preview store tests and role-split backup and restore. The
temporary databases stopped. Eleven selected gateway, origin and relay
tests passed three race runs. No public DNS change, live gateway or
browser qualification was involved. L17 remains open.

## Selected Android campaign evidence on 17 December

At `5f36441fe` the [cycle checker](../../lab-qualification-report-template.md#optional-offline-check-of-cycle-rows)
reported the selected host B pilot separately from a later complete
100-cycle run. The old checker rejected the new optional selection.
All 14 tests passed on Python 3.9 and 3.12. Runs on another host, a
different mobile configuration, a later pilot and two partial runs
could not establish the ordered pair. The fixtures used synthetic rows
and opened no receipts. Android node qualification, registration and
installed cycles remain open.

## Linux archive dependency checks on 17 December

At `dd619cbf6` the [CI extraction check](../../ci.md#linux-amd64-archive-test)
requires the same manifest bytes in both companion receipts before it
compares embedded Go dependencies and licence text. Ten extraction tests
and 66 release source tests passed on each of Python 3.9 and 3.12.
The shell script passed syntax checking. The new comparison function
also streamed the retained archives from `099cfea86` and `87927b25b`
against their previously recorded manifest digests. Each matched five
programs, 24 module ZIPs and 28 licence attributions across 12 distinct
texts. This replay used retained metadata. The native Linux CI run on
the change, production signing and public distribution remain separate.

## Dashboard operation replay on 17 December

Before `63223d6b8`, the dashboard accepted a date without a time on the
first event. The [dashboard tests](../../../internal/httpapi/assets_test.mjs)
now cover malformed timestamps on both initial delivery and replay.
The stream closes, the dashboard requests the operation snapshot and
manual refresh reconnects. Valid leap days, offsets and nanosecond
fractions still pass. All 82 tests in that file passed, along with
selected HTTP asset tests. Separately, `TestOperationSSEDashboardReplay`
passed in Chromium against disposable loopback PostgreSQL 16. The
database stopped cleanly. That test used normal server timestamps and
a replacement handler. M2-05 still needs installed recovery evidence.

## Network campaign selection on 17 December

At `4e208fdb5` the [cycle checker](../../lab-qualification-report-template.md#optional-offline-check-of-cycle-rows)
reports a selected host’s network pilot and subsequent full run independently
of disk and Android results. The old reader refused the new selection.
All 17 ledger tests passed on Python 3.9 and 3.12. The 18 network count
tests passed on Python 3.12. These synthetic checks and the
[default observation windows](../../reports/g0-decision-inputs-2026-12-16.md#default-observation-windows-reviewed-on-17-december)
supply no installed run or admission evidence. G0 remains open.

## Stop verification cancellation on 17 December

At `96aa09e23`, the approval suite and all 11 interleavings passed
three times under the race detector on disposable PostgreSQL 16.16.
The [three cancellation cases](../../design/authorized-stop-retry.md#caller-cancellation-during-approval)
returned no approval during a confirmed lock wait. The same pending
request subsequently received a valid signature. Compute, memory and
disk remained reserved. The database stopped cleanly. LNX-24 still
requires an installed interruption and recovery test. Production
retry remains disabled.

## Terminal ticket recovery on 17 December

At `00cab92a8` the [terminal controller](../../operator/stream-close-reasons.md#terminal-ticket-errors-before-attachment)
distinguishes an exhausted relay retry or unavailable service from
an access failure. Both new tests reproduced incorrect sign-in advice
before the change. All 58 controller and UI tests passed afterwards.
The controller fixture verified explicit reconnect to the original
shell with the same unconfirmed input frame. Its 401 and 403 cases
exercise the controller alone. The dashboard separately clears project
state on access loss. Four HTTP tests passed covering terminal assets,
relay rotation, reconnect and revocation, and unconfirmed outcomes.
Installed gateway recovery remains separate.

## Restore cancellation and collection on 17 December

At `052cf3682` the [source loss test](../../../internal/machines/publication_abort_collection_integration_test.go)
made A’s heartbeat stale and assigned B the restore and then collection.
Each poll rescheduled collection while the target held its restore
reference, including after a rolled-back cleanup. After a successful
commit with a lost acknowledgement, collection could proceed before the
target replayed its receipt. Remote quota remained charged until the
collection report. Late replay preserved the target release time and
left remote quota released. This case, the last-receipt test and the
delete versus restore race passed three times with the race detector
on disposable PostgreSQL 16.16. Both temporary servers stopped.
The fixture used synthetic receipts and reports. M4-02 and M4-04 still
require independent host and storage evidence.

## Operator review and issuer recovery on 17 December

At `541f2ca1c` the [DNS observation check](../../design/customer-preview-domains.md#local-operator-review-during-dns-observation)
rejected a stale review before lookup and refused replacement, withdrawal
and identical republication during lookup. A separate PostgreSQL lock
held the proof insert after the answer. Withdrawal while the insert
waited left no proof or verification event. The first audit timeout
masked the expected commit-window refusal. The revised transaction
budget preserved that refusal. The tests used an injected reader.
No public DNS, certificate or gateway change was made.

At `2d678fd14` a [paired reviewer](../../design/teardown-freshness.md#paired-histories-without-ordinary-assignments)
reconstructed the original observation with fresh store instances over
the existing pools. It refused a different installation, changed witness
or successor, missing or duplicated approvals, administrator demotion
and a restored reservation. A fresh challenge succeeded after the caller
modified its original input buffers. The disclosure count stayed at one.
This requires separately retained material and does not prove durable
custody or authorize teardown.

All ten selected preview and paired review tests passed with the race
detector on disposable PostgreSQL 16.16. The server stopped. L17 and
INS-46 remain open.

## Paired responder process restart on 17 December

At `16e982d80`, the [restart test](../../design/teardown-freshness.md#paired-reviewer-process-restart)
passed on a private PostgreSQL socket. It then passed three shuffled
race runs with the assignment reader and paired revalidation tests on
loopback PostgreSQL 16.16. All nine tests ran without skips. Each restart
test launched eight responders. Each of four successful answers required
ten fresh witness challenges and four custody reads. The other four
responders refused a changed graph, a changed commitment after signing
or demotion of either administrator. The parent retained custody and the
export count remained one. The disposable databases stopped.
INS-46 remains open. No retained archive was used or changed.

## Customer preview check deadlines on 17 December

At `fb94548bd`, the [preview origin tests](../../../internal/previeworigin/customer_deadline_test.go)
passed three times with the race detector. Both checks saw the same deadline.
An earlier deadline or parent cancellation interrupted the proof lookup,
and a late positive answer was refused. Cancellation during publication
preserved the old snapshot and cancellation during selection returned
no TLS configuration. Seven selected integration and connection tests
passed under the race detector with disposable PostgreSQL 16.16, including
withdrawal on an open connection. The server stopped. L17 remains open
for installed gateway integration and public browser evidence.

## Failed create settlement on 17 December

At `1fc18c34d`, the [PostgreSQL test](../../../internal/machines/create_settlement_cancel_integration_test.go)
interrupted the stopped report and later deletion receipt after each
reservation update. PostgreSQL confirmed each lock wait. Both calls
returned empty results on cancellation. Retrying the stopped report
released compute only. Retrying deletion released the entire reservation
without changing the original compute release time. Exact replays returned
the same receipts and left event and transition counts unchanged.

All three selected tests passed three shuffled runs under the race detector
on disposable PostgreSQL 16.16. The server stopped. The 37 R8 review tests
passed on Python 3.9.6 and 3.12.13, including the new
[step 6 checks](../../../scripts/lab/test_r8_create_review.py).
These tests used synthetic observations. LNX-25 still needs an installed
interruption, measured timing and independent resource checks.

## Offline executor and rollback review on 22 December

At `14e77d05b` the [executor reviewer](../../../scripts/lab/m3_executor_review.py)
disabled Git transports and lazy fetching. It counted parents in the
raw commit headers. A parent line in the message failed to supply a
missing parent. All ten tests passed on Python 3.9.6 and 3.12.13.
The local history comparison matched the ten published sources. The
fresh package matched all nine staged files. No live configuration
was created and the executor did not run.

At `00abe2062` the rollback procedure specified restoring verified
copies so every original backup remains available after interruption.
Five portable rollback tests and the CI compatibility declaration test
passed with the race detector. All 13 extraction tests passed. A Linux
ARM64 container passed the locked backup comparison and both forward
and rollback interruption tests without skips. Installed rollback,
service health and the native Linux AMD64 archive round trip still
require separate evidence.

At `b8618a827` eight focused PostgreSQL 16.16 tests passed under the
race detector, covering assignment reads, paired records, issuer
restart, revalidation and changes to either custody file during reads.
Three child entry points skipped direct invocation as designed.
All six scenarios in the [joint runner](../../../scripts/lab/teardown-joint-test.sh)
passed under the race detector with disposable Linux processes.
Eight Linux ARM64 tests covering helper processes, stopped resources
and upgrade forms passed three shuffled runs without skips.

These fixtures do not establish continuous custody through signing,
independent verification of DATA identity or executable continuity
across observations. Installed apply remains unverified. No retained
history was changed.

At `21fd95427` all six joint scenarios passed again with PostgreSQL
16.16 and the race detector after the reviewer began comparing the
original locked DATA identity and holding the plan file across the
signed check. In a disposable Linux ARM64 container, five helper
client tests and six teardown tests passed with the reboot contract
fixture. Four service installation tests passed three shuffled runs
without skips. They exercised the node account socket probe, helper
start time, executable identity and stopped resource comparison.

The socket probe and comparison ran separately. The installed command
still needs verification. The signer also needs the independently
retained review digest and continuous access to the pinned custody
files through the final witness reply and signature.

At `712179ef6` eight focused PostgreSQL 16.16 tests passed under
the race detector, including issuer restart and custody replacement
during the final witness observation. The fixture still needs to
check the original review digest and reject changes before signing.
Installed apply remains unverified.

A new workspace regression test at that revision accepted a probe
after the profile's parent directory became group-writable. The file
itself was unchanged. At `addff7dd3` the reviewer checked each
protected path again and returned no observation in that case.
Two CLI tests and eleven service installation tests passed three
shuffled runs on Linux ARM64 without skips. The node account test
used a freshly built CLI with the fixture helper. This leaves an
installed service interruption and recovery drill outstanding.

At `5aff49745` eleven issuer, assignment and custody tests and all
six joint scenarios passed with PostgreSQL 16.16 and the race detector.
The responder compared the original review digest and checked the four
held files before signing and again before releasing the response.
The supervisor supplied the anchor digest and scope in this fixture.
Independent installed custody and authorization at apply remain open.

Six Linux ARM64 tests covering thread inventory, group membership,
freeze sequencing, DATA lock continuity and the workspace probe passed
three shuffled runs without skips. The fixtures used simulated freezer
operations. No installed service was frozen.

At `91b2fae51` the post-thaw workspace review repeated a successful
drain scan after the service check returned. Before the change the
fixture accepted both a nested runtime and a checkpoint created during
the last service observation. Both now require recovery. Eleven Linux
ARM64 tests passed three shuffled runs without skips. The simulated
service checks leave continuous exclusion and installed recovery open.

At `681acd008` twelve tests passed with PostgreSQL 16.16 and the race
detector, including a separate signed custodian challenge and paired
issuer restart. The reader accepted the original anchor and refused
one missing the locked review even with a matching file digest.
The fixture supervisor still supplied the initial trust and current
scope. Installed authorization under the DATA lock remains unverified.

At `91c4f3c07` twenty focused issuer, custody and assignment tests
and all six joint handoff scenarios passed under the race detector
with PostgreSQL 16.16. Fourteen upgrade tests passed three shuffled
Linux ARM64 runs, including cancellation during ownership verification,
a writable profile parent and changes during the final service check.
These exercises used disposable fixtures and simulated freezer writes.

At `266756335` the [dashboard](../../../internal/httpapi/preview.go)
stopped admitting new customer preview management and relay requests
when the relay context ended. The dashboard still served its page
without the extra form destination or cross-origin referrer policy.
Ten migration, gateway and HTTP tests passed under the race detector,
including both active stream withdrawal paths. At this revision the command had yet to bind
this context to the [customer publication lifetime](../../design/customer-preview-domains.md#customer-publication-lifetime-on-22-december-2026). Installed
operator approval, public TLS and guest traffic remain unverified.

## Custody and receipt review on 23 December

At `b31bd020e`, ten tests passed in shuffled order with PostgreSQL 16.16
and the Go race detector. The [custody window tests](../../../internal/machines/teardown_inventory_paired_challenge_test.go)
rejected a future or expired export and expiry during signing or transit.
The [enrollment history cases](../../../internal/machines/teardown_installation_audit_test.go)
accepted an unrelated qualification and rejected a second node claiming
the same receipt. The run covered paired issuer restart, enrollment
history and two-admin review in fixtures. Independent installed custody
and the final locked control-plane check remain open.

After integrating `93e56922c`, all ten tests passed again at `f4c47c4f0`
with PostgreSQL 16.16 and the race detector (shuffle seed
`1798030574276144000`). The run included the [paired issuer restart](../../../internal/machines/teardown_inventory_paired_process_integration_test.go)
and [two-administrator export review](../../../internal/machines/teardown_inventory_approval_integration_test.go).
The disposable database shut down cleanly. The run used synthetic
history and left the retained archives untouched.

## Pre-staging checks on 17 December

At `061e93986`, the [fresh-cycle procedure](../../runbooks/m3-lab02-fresh-cycle.md#e-step-3-rerun-on-the-fresh-installation-rerun-9)
passed 104 operator helper and 77 fresh-cycle tests on macOS with
Python 3.9.6. Both browser and signal suites passed all 13 Node tests
on v22.22.3. These were offline tests. They do not authorize staging
or establish the installed runner result.

At `6eba94464`, seven tests passed under the race detector. The
[qualification capture](../../../scripts/lab/android-qualification-review/capture_integration_test.go)
used a private PostgreSQL 16.16 cluster and a synthetic receipt. A Go
overlay changed only the temporary directory used for that cluster.
The Python receipt review, synthetic pending-write pipe exchange,
pipe refusals and three launch and stop grant tests passed without
skips. No Android node was qualified and no installed service was
interrupted. BRW-25 remains open.

## M3 executor review on 17 December

At `40e940c31`, the [offline package review](../../../scripts/lab/m3_executor_review.py)
matched the ten executor sources to the published SHA-256 values and
the Git blobs from the #1188 merge. Python 3.9.6 and 3.12.13 each passed
eight tests and produced identical private packages in fresh directories.
Both packages matched all seven payload hashes and both generated hashes.
The fixtures created no live configuration. The review runs before the
staged validator. It does not replace the seven validation cases, memory
probe or installed browser drill.

## Interrupted rollback evidence on 17 December

At `00a9ba994`, eight portable upgrade tests passed three shuffled runs
under the race detector. Each run checked 96 combinations of live files
and 188 invalid inventories for [interrupted rollback](../../design/upgrade-interruption-review.md#interrupted-rollback).
At the three stages before helper quiescence, a raised local data floor
blocked settled rollback even though diagnostic inspection was still
possible. Equal version precedence with build metadata passed.

The first Linux ARM64 container could not set fixture ownership. A
disposable container with CHOWN, DAC_OVERRIDE and FOWNER, no network or
host mounts and temporary in-memory storage passed four locked tests
three times without skips. The tests included loss of the DATA lock,
replacement of the intent and a missing backup. The container was removed.
Go vet passed on macOS and Linux, including the Linux integration build.
INS-01 remains open for settled rollback evidence, service ownership,
health and installed interruption drills.

## Settled rollback with retained intent on 17 December

Before `d723998f2`, the offline reader refused all four valid placements
of a retained rollback intent. The [settled reader](../../design/upgrade-interruption-review.md#settled-rollback-with-retained-intent)
now checks the complete chain through that record. Fourteen portable
tests passed three shuffled runs under the race detector. A distinct
authorized successor passed. Unsafe helper writes, a raised rollback
floor and reuse of the retained target failed as expected.

Four Linux ARM64 tests passed three shuffled runs without skips in a
disposable container. Each run checked 13 forward prefixes with and
without a retained intent, including missing and torn records and a
pending marker. Both Linux vet configurations passed. No live upgrade,
service health check or rollback ran. INS-01 remains open.

## Helper startup observations on 17 December

At `f74f6a173` the [fleet startup checks](../../design/upgrade-interruption-review.md#helper-startup-observations)
passed three shuffled runs on Linux ARM64 without skips. The first run
changed the empty workspace. The initialized fleet stayed unchanged
during restart and after shutdown. A synthetic signed declaration of
no writes rejected the first observation and accepted the second.
The helper refused unprotected fixture inputs before the root ownership
and permissions were corrected. Both Linux vet configurations passed
and the disposable container was removed. No guest or installed release
ran. INS-01 and U1 remain open.

## CI compatibility declaration on 17 December

At `896cd4885` the [CI archive test](../../ci.md#linux-amd64-archive-test)
requires a signed version 2 record for the disposable CI version. Six
focused Go tests passed three shuffled runs with a fixture builder,
including signature verification and extraction. The 22 Python tests
covered receipt checks, the existing lab inventory and source comparison.
The checker rejected a changed write flag even with matching replacement
receipts and file digest. Shell syntax passed. The native Linux AMD64
round trip with this input still needs CI evidence. INS-01 remains open
for the actual release declaration and installed startup rehearsal.

## Custody files across paired issuer restarts on 17 December

At `4d082f568` each [restart test](../../design/teardown-freshness.md#paired-reviewer-process-restart)
launched eleven responders after the custody writer and supervisor
exited. Five verified the plan. Six refused a changed graph, wrong
reference, substituted commitment, unavailable envelope or demotion
of either administrator. The single export remained unchanged in count.
Three tests passed three shuffled runs under the race detector on
disposable PostgreSQL 16.16. The server stopped. The parent still held
the approvals and trust pins. INS-46 remains open for independent custody
and installed review under the DATA lock. No retained archive was touched.

## Paired issuer recovery record on 17 December

At `2378322d2` two [record tests](../../../internal/machines/teardown_inventory_paired_record_test.go)
and three PostgreSQL integration tests each passed three shuffled runs
under the race detector. Each restart test launched fourteen responders.
The [new checks](../../design/teardown-freshness.md#paired-issuer-record)
rejected a wrong file digest, overly broad file permissions and a changed
administrator signature even with a recomputed file digest. Five valid
responses still used a single export event. The disposable PostgreSQL
16.16 server stopped. Independent custody and installed verification
remain open for INS-46. No retained archive was used.

## Issuer recovery during locked review on 17 December

At `914efc4eb` the [joint Linux review](../../reports/joint-inventory-2026-12-16.md#issuer-recovery-during-locked-review)
recovered the original paired inventory and two approvals from disk
after the reviewer restarted. All six joint tests and nine separate
race-test executions passed. The parent retained trust and database
connections. INS-46 remains open for independent custody and installed
verification. Inventory-backed apply stays disabled.

## Fresh issuers for locked Linux plans on 17 December

At `d4bff9526` the [joint review](../../reports/joint-inventory-2026-12-16.md#fresh-issuer-processes-for-linux-plan-challenges)
verified 21 plan responses from separate processes. Three further
processes refused recovery after an administrator demotion. All six
joint tests and nine separate race-test executions passed. Independent
custody and a final installed check under the DATA lock remain open
for INS-46. No retained archive was used.

## Helper identity during upgrade on 17 December

At `63b8c1db3` the [stopped-node review](../../design/upgrade-interruption-review.md#stopped-node-and-running-helper-on-17-december-2026)
rejected a byte-identical executable replacement in a Linux process fixture.
Nine executions passed, including synthetic forwarding checks at both stages.
S08 remains blocked pending installed startup, interruption and rollback
evidence. S04 still requires independent custody and installed review.

## Upgrade backup and live files on 17 December

At `3a3a84b1f` the [Linux file reader](../../design/upgrade-interruption-review.md#reading-backup-and-live-files-on-17-december-2026)
checked disposable files during forward and rollback review. All 15 test
executions passed. Installed interruption and rollback remain open for
S08. No retained installation was accessed.

## Original issuer record during plan review on 17 December

At `7a1ef7a98` the [responder](../../design/teardown-freshness.md#issuer-record-continuity-on-17-december-2026)
refused a changed, missing or replaced record after signing. Eighteen
race-test executions and six joint tests passed. Both disposable databases
stopped and the Linux test containers were removed. INS-46 still needs
independent custody and a fresh installed check of each installation and
both administrators under the DATA lock before apply.

## Custody reference checks on 17 December

At `e913219dc` the [Unix reader](../../design/teardown-freshness.md#custody-reference-continuity-on-17-december-2026)
refused a byte-identical reference replacement during verification. All
21 race-test executions and six joint tests passed. Both disposable
databases stopped and no fixture container remained. INS-46 stays open
for independently retained evidence and installed verification.

## Upgrade process continuity on 17 December

At `075c1c7fa` the [helper comparison](../../design/upgrade-interruption-review.md#helper-identity-between-observations-on-17-december-2026)
retained the executable identity across both observations. Independent
review confirmed the correction and nine Linux executions passed.
No service was restarted.

## Paired installation identity on 17 December

At `e7f5d5196` the [joint review](../../reports/joint-inventory-2026-12-16.md#paired-installation-identity-on-17-december-2026)
refused a wrong DATA identity even with a matching commitment and file
digest. All six joint tests passed. INS-46 remains open for independent
custody and installed verification. The existing apply refusal remains.

## Paired file continuity on 17 December

At `adbc338f8` [joint review](../../reports/joint-inventory-2026-12-16.md#holding-the-paired-review-file-on-17-december-2026)
refused a byte-identical file replacement during a signed challenge.
Nine Linux checks and six joint tests passed. INS-46 remains open for
independent custody and fresh installed checks under the DATA lock for
each installation. Apply remains blocked.

## Locked plan and helper observations on 17 December

- INS-46 at `eefb6990d` [reopened the record under lock](../../reports/joint-inventory-2026-12-16.md#reopening-the-plan-under-lock-on-17-december-2026).
  Six joint tests passed. Independent custody and installed apply remain open.
- S08 at `336a9fa33` [checked the helper listener PID](../../design/upgrade-interruption-review.md#checking-the-helper-socket-on-17-december-2026).
  Thirty Linux test executions passed. The installed node-UID probe,
  interruption and rollback remain unverified.

## Node account probe on 17 December

At `7190b9e4e` the [helper observation](../../design/upgrade-interruption-review.md#node-account-and-observation-window-on-17-december-2026)
passed under UID 61002. The stopped-node comparison exercised 24 probe
refusals across two stages. Twelve Linux executions and both vet checks
passed. S08 remains blocked on installed ownership and recovery evidence.

## Node probe launcher on 17 December

At `8a751432a` the [compiled CLI](../../design/upgrade-interruption-review.md#launching-the-node-probe-on-17-december-2026)
queried a disposable helper as the node account. Eighteen Linux test
executions passed. S08 still needs an installed caller, exclusive service
ownership and interruption and rollback evidence.

## Stopped upgrade review under lock on 17 December

At `ecd7ad052` [26 cases](../../design/upgrade-interruption-review.md#stopped-observation-under-the-data-lock-on-17-december-2026)
checked eligibility and evidence continuity across a test observer.
All passed three times. S08 remains blocked on installed service ownership,
interruption and rollback verification.

## Workspace and custody continuity on 17 December

- S08 at `cd1a3e57b` checked [workspace drain](../../design/upgrade-interruption-review.md#workspace-drain-around-the-node-probe-on-17-december-2026)
  before and after the probe. Fourteen cases passed three times.
  Exclusive ownership and installed recovery remain open.
- INS-46 at `d27f9b645` checked [custody across the final witness reply](../../design/teardown-freshness.md#custody-through-the-final-witness-reply-on-17-december-2026).
  All 21 race-enabled executions passed. Independent custody and installed
  revalidation under the DATA lock remain open.

## Helper task inventory on 17 December

S08 at `60b515f44` passed 21 [descriptor inventory cases](../../design/upgrade-interruption-review.md#helper-descriptor-inventory-on-17-december-2026)
three times in a synthetic Linux fixture. The installed freeze, ownership,
interruption and rollback checks remain open.

## Frozen helper observations on 17 December

S08 at `732780dc9` passed 25 [synthetic hierarchy checks](../../design/upgrade-interruption-review.md#frozen-helper-observations-on-17-december-2026)
three times. The real process and device checks, exclusive freeze ownership,
thaw and installed recovery remain unverified.

## Upgrade cleanup and review identity on 17 December

- S08 at `a36b517bc` passed [51 sequencing and lock cases](../../design/upgrade-interruption-review.md#forward-freeze-sequence-on-17-december-2026)
  three times. Installed freeze ownership, cleanup and rollback remain open.
- INS-46 at `0ec14874a` compared the [original locked review digest](../../design/teardown-freshness.md#locked-review-digest-on-17-december-2026)
  on every custody read. All 21 PostgreSQL race executions and six joint
  tests passed. Independent custody and installed apply remain open.

## Issuer checks at signature boundaries on 17 December

INS-46 at `b664d4784` refused [file changes during witness replies](../../design/teardown-freshness.md#issuer-checks-at-signature-boundaries-on-17-december-2026)
before signing and before returning the result. The restart regression
failed before the pre-sign check and passed afterward. No archive or
installed teardown authority changed.

## Issuer anchor on 17 December

INS-46 at `751ff7ab2` loaded [the original issuer pins](../../design/teardown-freshness.md#issuer-anchor-on-17-december-2026)
from a protected file and checked the current installation independently
on each witnessed read in the fixture. All 24 race executions and six
joint tests passed. Independent custody of the external digest and
installed apply remain open.

## Freeze intent file on 17 December

S08 at `f0aebfc0a` passed [25 file persistence and refusal cases](../../design/upgrade-interruption-review.md#freeze-intent-file-on-17-december-2026)
three times in a disposable Linux fixture. Installed durability, exclusive
ownership, interruption and rollback remain open.

## Forward freeze binding on 17 December

S08 at `5d1fa0310` passed [26 forward cases](../../design/upgrade-interruption-review.md#forward-freeze-binding-on-17-december-2026)
three times with locked Linux fixtures and simulated freezer callbacks.
The tests include changed history during publication and loss of the
intent during a drain refusal. Installed freeze and recovery remain open.

## Binding drain on 17 December

S08 at `ea39b75cb` passed [24 workspace cases](../../design/upgrade-interruption-review.md#binding-drain-on-17-december-2026)
three times. The forward adapter retains the installed profile and
workspace through the drain and repeats the scan after revalidation.
Live freeze and installed recovery remain open.

## Separate custody challenges on 17 December

INS-46 at `05fca40f0` passed [signed custody challenges](../../design/teardown-freshness.md#signed-custody-checks-on-17-december-2026)
across reviewer restarts. All 27 race executions and six joint tests
passed. The custodian survived reviewer exits. Retention across loss of
the supervisor and installed apply remain unverified.

## Forward observations on 17 December

S08 at `0e2ccb420` passed [41 observation and 26 workspace cases](../../design/upgrade-interruption-review.md#forward-observations-on-17-december-2026)
three times. The independent host preflight and original helper checks
are wired into the private adapter. Exclusive freezer control, installed
recovery and full post-start generation evidence remain open.

## Enrolled cold plan on 17 December

INS-46 at `5700ee54c` passed [six joint tests](../../design/teardown-freshness.md#enrolled-cold-plan-on-17-december-2026).
The cold pair now carries a consumed ticket through reviewer restart
and plan challenges. Certificate changes before and after signing both
blocked disclosure. Installed identity, independent custody and locked
apply remain open.

## Linux client identity on 17 December

INS-46 at `3f31ebf4b` passed [client enrollment and both reviewer starts](../../design/teardown-freshness.md#linux-client-identity-on-17-december-2026).
All six joint tests and 21 Linux executions passed. The fixture used
loopback TLS and disposable PostgreSQL. Installed service execution
and a continuous locked check through apply remain open.

## Forward freezer control on 17 December

S08 at `5ffd73ad6` passed [42 Linux executions](../../design/upgrade-interruption-review.md#forward-freezer-control-on-17-december-2026).
The controller refuses a changed request and rechecks authorization
after ownership observations. Exclusive control and live recovery
remain open. No installed service was changed.

## Locked client review on 17 December

S04 at `8f536adac` passed [six joint tests](../../design/teardown-freshness.md#locked-client-review-on-17-december-2026).
The initial client identity stayed pinned through signed plan checks.
The cold fixture rejected an identical replacement during a response.
A running client's accepted heartbeat, independent custody and installed
apply remain unverified.

## Loss of freezer ownership on 17 December

S08 at `3ca93ed8e` passed [42 Linux executions](../../design/upgrade-interruption-review.md#loss-of-freezer-ownership-on-17-december-2026).
A matching request after observed ownership loss no longer permits thaw.
Continuous exclusion of other writers still requires installed evidence.

## Cold assignment receipt on 17 December

S04 at `48699d1f5` passed [six joint tests and 24 Linux inbox executions](../../design/teardown-freshness.md#command-receipt-on-17-december-2026).
The client saved the command before SQL acknowledgement and retained
the receipt across reopen. Execution and installed apply remain open.

## Qualified client comparison on 17 December

S04 at `ddaebec88` passed [local and PostgreSQL qualification checks](../../design/teardown-freshness.md#qualified-client-comparison-on-17-december-2026).
An accepted heartbeat during signing invalidated the response. The
issuer and local reader used separate fixture inputs. Independent custody
and the installed comparison through apply remain open.

## Locked qualification comparison on 17 December

S04 at `78d723998` passed [six joint tests and the locked comparison](../../design/teardown-freshness.md#locked-qualification-comparison-on-17-december-2026).
The Linux reviewer compared synthetic saved state with signed helper
records and a fresh issuer response. Actual client persistence, installed
review and apply remain open. No retained history was changed.

## Client qualification restart on 17 December

S04 at `42f8e1873` passed [three Linux persistence runs and six joint tests](../../design/teardown-freshness.md#qualification-restart-on-17-december-2026).
A second process resumed the saved challenge without another ticket.
The locked comparison used actual client bytes from private fixture
storage. Installed custody, fresh helper authorization and apply remain open.

## Qualified issuer restart on 17 December

S04 at `46a01c60e` passed [the restarted issuer comparison](../../design/teardown-freshness.md#qualified-issuer-restart-on-17-december-2026).
The issuer recomputed the enrollment digest in the snapshot that checks
both administrators. Missing original custody stopped the comparison
even with a qualified envelope. Independent installed custody and apply
remain open.

## Retained issuer selector on 17 December

S04 at `9899435b8` passed [selector and restart checks](../../design/teardown-freshness.md#retained-issuer-selector-on-17-december-2026).
The issuer refused incomplete inputs before requesting custody and
withheld the response after file replacement. Independent recovery
after supervisor loss and installed apply remain open.

## Custodian digest on 17 December

S04 at `2c218f9e1` verified [issuer restart after the publisher exited](../../design/teardown-freshness.md#custodian-digest-after-publisher-exit-on-17-december-2026).
An independently republished file passed its local check and failed
against the original custodian digest. The harness and custodian
remained live. Installed recovery and apply remain open.

## Stopped services during rollback on 17 December

S08 at `7cadeb3fd` passed [three Linux runs of the rollback checks](../../design/upgrade-interruption-review.md#stopped-services-during-rollback-review-on-17-december-2026).
A changed service transition or cgroup invalidated the file comparison.
On 24 December the serviceinstall package passed on macOS. The Linux
AMD64 integration build included separate helper cgroup UID and GID
refusals with mode 0755. Both Linux vet configurations passed. These
two new cases still need execution as root on Linux.
Exclusive ownership and installed interruption and rollback remain open.

## Customer preview recovery on 17 December

At `292788c32` the [independent approval check](../../design/customer-preview-domains.md#checking-restored-preview-history)
refused a withdrawn generation that still matched the stale database.
Seven PostgreSQL 16.16 tests passed with race detection. The restore
and withdrawal cases passed three additional shuffled race runs.
The TLS fixture refused operator withdrawal while SQL still matched
and rejected the old publication after an identical reload. Message and
signing tests passed three shuffled race runs. The preview origin race
suite and both machines vet configurations passed.

On 24 December all ten selected preview tests passed with race detection
and PostgreSQL 16.16. A zero nonce or receipt prevented signing. A
63-byte signature yielded no approval. At the retained generation floor
the gateway refused the request without contacting the operator.

The two schemas modeled divergence. The signer and its independent
generation record were fixtures. L17 still requires deployed custody,
replica coordination and installed browser and gateway qualification.

## Installation history review on 17 December 2026

INS-46 at `c357e517b` tightened [cold history exclusions](../../design/teardown-inventory-issuer.md#cold-history-exclusions-on-17-december).
The focused PostgreSQL 16.16 race suite passed 42 executions. Five Linux
ARM64 tests passed three times, along with both vet checks, four audit
guards, the paired message test and five decoder evidence tests.
Installed review and apply remain open. No retained history changed.

## Inventory and customer isolation on 17 December

At `83a3ebcc7` the [two-host comparison](../../runbooks/lw18-preinstall-inventory.md)
rejected ambiguous top-level device types. Four spare drive cases had
passed without a serial comparison. All 29 inventory tests passed after
the change, including the loop device checks. No physical independence
or admission decision follows from an offline comparison.

At `189c99f98` the [certificate comparison](../../design/customer-preview-domains.md#offline-certificate-name-comparison)
refused overlapping dashboard names that previously passed with separate
keys. Preview origin tests passed three shuffled race runs. Four
PostgreSQL 16.16 race tests passed for proof consumption, HTTP session
boundaries, discovery and revocation, and the [independent client](../../design/independent-client-review.md#terminal-and-preview-combinations-on-16-december).
Installed DNS, TLS and client qualification remain open.

## Service account qualification on 17 December

At `46e4bf70e` the [paired restart](../../design/teardown-freshness.md#service-account-restart-on-17-december-2026)
ran under the service account and rejected a different identity inode
before the issuer challenge. Six joint tests passed in 57.025 seconds
with race detection on the PostgreSQL side. Linux ARM64 integration vet,
four administrator guards and two paired message tests passed. S04 still
requires a fresh installed review and independent custody.

## Fresh qualification review on 17 December

At `daa13b41b` the [saved identity comparison](../../design/teardown-freshness.md#fresh-review-of-the-saved-identity-on-17-december-2026)
passed under one DATA lock. It required five builds and ten drain
checks. The six joint tests passed in 57.985 seconds with race detection
on the PostgreSQL side. Linux ARM64 integration vet, four administrator
guards and both paired message tests passed. S04 remains open for
independent custody and installed review before apply.

## Rollback review completion checks on 17 December

At `980836be6` the [final comparison](../../design/upgrade-interruption-review.md#final-rollback-comparison-on-17-december-2026)
rechecked the stopped services, cgroups and backup files between
journal and release reads. Twelve Linux ARM64 tests passed three
shuffled runs. Both vet configurations passed. S08 still requires
exclusive service ownership and installed evidence. No service state
was changed and no rollback was attempted.

## Linux rollback readers on 17 December

At `50021eb7d` the [read-only Linux checks](../../design/upgrade-interruption-review.md#linux-host-observations-on-17-december-2026)
passed three times with systemd 255 and cgroup v2. The isolated
entry test refused unavailable service observations after four issuer
reads. Twelve fixture tests passed three shuffled runs and both Linux
ARM64 vet checks passed. S08 still needs an installed interruption and
rollback. No live service was changed.

## Customer preview withdrawal on 17 December

At `8d1078ab6` the [stream cases](../../design/customer-preview-domains.md#independent-withdrawal-during-a-stream),
customer withdrawal and browser attachment tests passed three shuffled
runs with PostgreSQL 16.16 and race detection. The preview origin,
gateway and relay suites also passed with race detection. The fixture
kept the unaffected authority valid in each case. L17 remains open.

## Customer route preservation on 17 December

At `ec192cfe5` eight PostgreSQL 16.16 tests passed with race detection,
including the [binding migration](../../../migrations/preview_customer_route_integration_test.go),
shared preview exclusion, host retention and role-separated restore.
The first restore rejected a catalog mismatch. Moving the comparison
into the trigger function preserved the catalog across restore and kept
the original verification in place. Both hostname guards and the CI
release compatibility test passed. The [route identity checks](../../design/customer-preview-domains.md#durable-route-identity)
leave customer issuance and installed L17 verification open.

## Pending customer routes on 17 December

At `b155c377d` the [private issuer](../../design/customer-preview-domains.md#issuing-a-pending-customer-route)
passed a focused run of 13 tests with race detection and PostgreSQL
16.16. Coverage included both writer inventory checks, shared and
customer replay, withdrawal during approval, stale backup approval,
attachment revocation, project ownership, Android access and host
retention. The hostname guards and integration vet passed. No public
handler, DNS record or installed gateway changed. L17 remains open.

## Forwarding exclusion on 17 December

At `6d4884f7d` the [stopped rollback diagnostic](../../design/upgrade-interruption-review.md#excluding-forwarding-recovery-during-rollback-review)
and both forwarding entry points excluded each other in an isolated
Linux fixture. Thirteen Linux ARM64 tests passed three shuffled runs
without skips. Normal and integration vet passed. The fixture lacked
systemd and verified refusal. S08 still needs exclusive control of
service transitions and an installed interruption and rollback.

## Qualified custody after restart on 17 December

At `0b3d6f95e` eight [custody and selector tests](../../design/teardown-freshness.md#reopening-qualified-custody-on-17-december-2026)
passed three shuffled race runs. Four separate PostgreSQL 16.16 race
tests covered issuer restart, enrollment digest, paired enrollment
history and ordinary handoff. Linux ARM64 integration vet passed.
The restart fixture retained an external signer in the supervisor.
S04 remains blocked on installed custody and review. No apply ran.

## Joint restart on 17 December

At `87e8923dc` all six Linux and PostgreSQL joint tests passed with race
detection on the supervisor. The [locked service review](../../design/teardown-freshness.md#joint-issuer-and-custodian-restart-on-17-december-2026)
used two fresh issuers and twelve fresh custodian processes. Separate
controls refused demotion and accepted the unchanged plan after role
restoration. Eight custody tests passed three shuffled race runs and
four PostgreSQL 16.16 restart and enrollment tests passed with race
detection. Linux ARM64 integration vet, four administrator guards and
both paired message tests passed. S04 remains open.

## Customer discovery on 17 December

At `fe249694e` 17 shuffled tests passed with race detection on PostgreSQL
16.16. They covered [customer discovery and node results](../../design/customer-preview-domains.md#customer-discovery-and-node-results),
withdrawal during approval, expiry during writes, restore, shared routes,
Android checks and both transfer writer inventories. The two SEC08 unit
guards, transfer grant review and integration vet for machines passed.
L17 remains open. The operations are internal and no public routing changed.

## Customer browser bootstrap on 17 December

At `46647400d` 24 shuffled tests passed with race detection on PostgreSQL
16.16. [Customer ticket checks](../../design/customer-preview-domains.md#customer-browser-bootstrap)
covered simultaneous redemption, withdrawal during approval, deadlines,
quota refusals and isolation from shared previews. The run included
discovery, shared commit confirmation, Android gates and both transfer
writer inventories. The SEC08 unit guards, transfer grant review and
integration vet for machines passed. L17 still needs installed evidence.

## Customer attachment leases on 17 December

At `3299e1626` 35 shuffled tests passed with race detection on PostgreSQL
16.16. [Customer attachment checks](../../design/customer-preview-domains.md#customer-attachment-leases)
covered grant signatures, withdrawal during approval, admission and
release. The [duplex fixture](../../design/customer-preview-domains.md#independent-withdrawal-during-a-stream)
used a durable customer session and verified EOF at both ends after
either withdrawal. Shared commit failure, quota, reboot and Android
cases passed. Six audit guards, two SEC08 guards, transfer grant review
and integration vet for machines passed. L17 remains open. The TLS
fixture used a test CA, simulated operator and guest pipe.

## Customer preview wake on 17 December

At `8b0234c6d` 37 shuffled tests passed with race detection on PostgreSQL
16.16. [Wake admission](../../design/customer-preview-domains.md#customer-authorization-before-wake)
checked access before resolution, coalesced two wake requests and
rejected changed ports and revoked routes. Membership loss and proof
withdrawal preserved the idle suspension. The run covered the shared
idle audit and capacity waits, hostname retention and transfer writer
inventories. Six audit guards, two SEC08 guards, transfer grant review
and integration vet for machines passed. The resolver was a fixture.
L17 remains open.

## Customer start and replay on 17 December

At `6f9494ad1` the [combined start](../../design/customer-preview-domains.md#one-assignment-from-wake-to-creation)
passed five shuffled PostgreSQL 16.16 tests with race detection.
Wake, exact replay, withdrawal and duplex closure used a single
assignment per request. A broader run reported 38 passing tests before
a storage check failed during database shutdown. The five focused
tests completed with clean shutdown. Six audit guards, two SEC08 guards,
transfer grant review and integration vet for machines passed.
L17 remains open pending HTTP integration and installed verification.

## Customer HTTP management on 17 December

At `16cc50df0` 14 shuffled tests passed with race detection on PostgreSQL
16.16. [Customer HTTP management and bootstrap](../../design/customer-preview-domains.md#customer-http-management-and-bootstrap)
covered discovery through a simulated relay peer, exact replay, read,
concurrent redemption, withdrawal, cleanup and revocation. The gateway
refused mismatched dashboard, preview host and port policies. The shared
management, idle access and transfer writer tests also passed. Six
focused HTTP and gateway tests passed with race detection. Six audit
guards, two SEC08 guards, transfer grant review and integration vet for
machines, HTTP and gateway passed. Only the fixture constructs a customer
binding. L17 still requires live operator and installed browser evidence.

## Installation identity during fresh review on 17 December

At `50590eb0d` the [joint fixture](../../../internal/nodeteardown/joint_fresh_linux_test.go)
changed only the supplied DATA identity. The locked reviewer rejected the
retained record before requesting a fresh plan signature. The original
identity then passed with the same record and pin. All six PostgreSQL
and Linux scenarios passed, including refusal after administrator
demotion and verification after restoration. Linux ARM64 integration vet,
four administrator guards and two message tests passed. This exercises
the [installation rule](../../design/teardown-inventory-issuer.md#binding-and-freshness-before-apply)
with synthetic inputs. Installed verification remains open under INS-46.
No archive was changed.

## Reopening a paired review on 17 December

At `6bc89c5a0` all six joint PostgreSQL and Linux tests passed in
52.368 seconds with race detection on the supervisor. The [retained
record comparison](../../design/teardown-freshness.md#reopening-a-retained-paired-review-on-17-december-2026)
required three new history challenges and refused a later authority
outage under the same DATA lock. Linux ARM64 integration vet, four
administrator guards and two message tests passed. INS-46 remains open
for installed comparison and authorization before apply.

## Stopped services after file confirmation on 17 December

At `8900ddd91` the [fourth observation](../../design/upgrade-interruption-review.md#service-checks-after-file-confirmation-on-17-december-2026)
refused a service transition, a changed cgroup, lock loss and cancellation.
Thirteen Linux ARM64 tests passed three shuffled runs without skips.
Both standard and integration vet passed for serviceinstall. S08 remains
open for exclusive control and installed rollback.

## Shared unit directory on 17 December

At `9bfb8177d` the [service coordination tests](../../design/upgrade-interruption-review.md#cooperating-service-operations-on-17-december-2026)
passed in disposable Linux ARM64 containers. Thirteen service installer
and eight teardown tests each passed three shuffled runs without skips.
Both packages passed ordinary and integration vet. The isolated rollback
entry test passed with no service manager. S08 remains open for external
service control and installed verification.

## Browser recovery after a malformed duplicate on 17 December

At `6fb95c14d` the [dashboard replay fixture](../../../internal/httpapi/testdata/operation_dashboard_replay.mjs)
passed three times with Chromium 151.0.7922.34 and disposable loopback
PostgreSQL 16.16. Playwright supplied the first event stream with a
valid leap-day timestamp and a duplicate cursor dated 30 February.
The dashboard closed the native EventSource after two frames, showed
the history warning and obtained a new pending snapshot after rejecting
the duplicate. Manual refresh cleared the warning and reopened the
stream against the Go server. Chromium then resumed from revision zero
through a replacement handler and displayed success only after the
operation GET confirmed revision two. Both handlers released their
stream slots. The database stopped cleanly.

The catalog and machine row were synthetic. The replacement handler ran
in the same process. M2-05 still needs installed recovery evidence.

## Customer preview cancellation and withdrawal on 17 December

At `2d2faaab6` two [TLS fixture cases](../../../internal/previeworigin/customer_tls_test.go)
reproduced a cancellation during the final clock read after proof lookup.
Before the fix, selection returned a TLS configuration and the request
check accepted the route. Both now reject the cancelled context. The
preview origin suite passed three shuffled runs with the race detector.

At `1f0519502` the [observation test](../../../internal/machines/preview_customer_observe_integration_test.go)
blocked the audit write in PostgreSQL and confirmed that local withdrawal
queued behind verification. Rejecting the audit left no proof, event or
receipt. Reusing the challenge committed one matching proof and audit
event. Withdrawal finished in both cases. Both outcomes passed three
race runs on disposable PostgreSQL 16.16. The server stopped.

The reader supplied a synthetic DNS answer and one process held the
review. L17 still requires provider, replica, gateway and browser evidence.

## Dashboard startup for customer previews on 17 December

At `27569378e` the [HTTP fixture](../../design/customer-preview-domains.md#customer-http-management-and-bootstrap)
used the customer relay initializer with a synthetic HTTPS dashboard.
It refused a different store, mismatched origins and ports, missing
bindings and attempts to replace an active relay. Only the reviewed
wildcard and port were added to the dashboard form destinations.

Six HTTP checks passed with the race detector on disposable PostgreSQL
16.16. The startup and customer management tests then passed three
shuffled runs. Both databases stopped. The HTTP preview unit tests,
gateway race suite and integration vet passed. L17 remains open.
The binding came from the fixture. The installed control plane still
needs an independent assignment source and live approval service.

## Retained owner evidence on 17 December

At `db45edbfc` the [locked review](../../design/teardown-freshness.md#rebuilding-local-history-on-17-december-2026)
reconstructed local owner evidence and refused another installation,
a different receipt and changed decision bytes before authority refresh.
The six joint inventory and handoff tests passed with isolated Linux
ARM64 fixtures and disposable PostgreSQL 16.16. The server stopped.
Linux integration vet, four administrator audit checks and two paired
message tests passed. INS-46 remains open. No retained archive was used.

## Customer assignment reload on 17 December

At `f1bac8832` the [record loader](../../../internal/machines/preview_customer_record.go)
refused a withdrawn generation in a restored database. A reconciled
assignment loaded with a new approval challenge. A stale withdrawal
floor, replayed signature, unavailable authority, cancellation after
signing and withdrawal during approval returned no binding. Changing
expiry by one nanosecond failed even with a recomputed record digest.

Six focused tests passed three shuffled runs with the race detector
on disposable PostgreSQL 16.16. The server stopped. Integration vet
passed for the machine store and HTTP handler. The fixture supplied
the trusted scope, record digest, DNS answer and approval service.
Independent custody and installed gateway verification remain open for L17.

## Qualified issuer inputs on 17 December

At `a3d013e02` the [issuer](../../design/teardown-freshness.md#qualified-issuer-inputs-on-17-december-2026)
refused a replacement selector or anchor and a cancelled opening
context even with a separately bounded refresh. Nine tests passed
three shuffled runs under the race detector. Six joint Linux tests,
integration vet, four administrator audits and two paired message
tests passed. The disposable PostgreSQL 16.16 servers stopped.
INS-46 still needs installed custody and a fresh check of both
administrators and unchanged history under each installation's DATA
lock before apply. The tests used no retained archives.

## Customer assignment file on 17 December

At `540ba9bdd` the [private reader](../../design/customer-preview-domains.md#private-assignment-reload-on-17-december-2026)
refused identical content under a replacement file or directory during
signed approval. A wrong pin, loose permissions, links and oversized
records stopped before operator lookup. Seven focused tests passed
three shuffled runs with the race detector. Integration vet passed for
the store and HTTP handler. The disposable PostgreSQL 16.16 server
stopped. L17 still requires an installed authority, gateway and public
browser evidence.

## Customer preview operator exchange on 17 December

At `0538ba683` the [Unix client](../../design/customer-preview-domains.md#local-operator-approval-on-17-december-2026)
refused a wrong nonce, invalid signature, invalid or regressed withdrawal
floor, short or extra response, cancellation and stalled EOF. The HTTP
fixture loaded the private assignment twice with distinct challenges and
refused a withdrawn record before the operator lookup. Nine tests passed
three shuffled runs under the race detector on disposable PostgreSQL
16.16. The server stopped. Integration vet passed for the machine store
and HTTP handler. L17 remains open for installed operator and gateway
verification, DNS, TLS and public browser evidence.

## Customer TLS approval on 17 December

At `be5ee9326` the [handshake test](../../design/customer-preview-domains.md#customer-tls-approval-on-17-december-2026)
refused a wrong site, missing dedication and a different port. Two
TLS 1.3 handshakes verified the exact leaf without resumption. A
withdrawn binding refused a new handshake and publication. Fourteen
tests passed three shuffled runs with the race detector. Integration
vet passed for the origin, store and HTTP packages. The disposable
PostgreSQL 16.16 server stopped. The fixture used a test CA, simulated
DNS and operator, and no public listener. L17 remains open.

## Gateway handshake limits on 17 December

At `0a99927b7` the [gateway](../../design/customer-preview-domains.md#gateway-handshake-limits-on-17-december-2026)
checked admission limits and refused a pending ticket after withdrawal
on a reused TLS connection. Twenty focused tests passed three shuffled
runs with the race detector. Integration vet passed for the gateway,
origin, store and HTTP packages. The disposable PostgreSQL 16.16 server
stopped. L17 still requires deployed DNS, trusted certificates, an
independent operator and browser and guest traffic evidence.

## Customer preview in Chromium on 17 December

At `0e74a6e34` Chromium 151.0.7922.34 completed the
[customer form and cookie checks](../../design/customer-preview-domains.md#chromium-form-submission-on-17-december-2026)
three times. The receiving gateway checked the cross-site header.
All twelve shuffled browser, handshake and management test executions
passed under the race detector. HTTP integration vet passed and the
loopback PostgreSQL 16.16 server stopped. L17 remains held for public
DNS, certificate trust, installed authority, browser and guest evidence.

At `3e654ecb3` Chromium selected the project and opened Web preview
from the machine row. It entered port 8080, retried the fixture's
route through Prepare preview, opened the new tab and dismissed the
panel after ticket cleanup. All twelve shuffled executions passed
under the race detector. HTTP integration vet passed and the disposable
PostgreSQL 16.16 server stopped. The fixture still supplies the login
session and pending route key. L17 remains open.

## Customer relay in Chromium on 17 December

At `823314642` Chromium 151.0.7922.34 loaded the
[loopback guest through the gateway and relay](../../design/customer-preview-domains.md#customer-relay-in-chromium-on-17-december-2026).
The test checked attachment release and refused the same browser cookie
after withdrawal, before route revocation. All twelve shuffled browser,
management and handshake executions passed under the race detector.
HTTP integration vet passed and the disposable PostgreSQL 16.16 server
stopped. L17 remains open for installed and public evidence.

At `2b1bb16a4` the loopback node presented its registered test
certificate on the control and data WebSockets. The server verified
both TLS 1.3 handshakes and refused a client without a certificate
before HTTP. The browser, management, handshake and terminal reconnect
tests passed 15 executions across three shuffled race runs. HTTP
integration vet passed. The PostgreSQL 16.16 fixture stopped. L17
still requires installed identities and public browser evidence.

## Customer stream interruption on 17 December

At `f1043c5ef` both [withdrawal cases](../../design/customer-preview-domains.md#withdrawal-during-an-active-response-on-17-december-2026)
passed three shuffled race runs. The six loopback intervals from starting
the withdrawal checks to confirming client truncation were 228–238 ms
rounded to milliseconds. The guest disconnected and the gateway released
the attachment before expiry in each case. All 18 top-level executions
passed, including Chromium, handshake, management and terminal reconnect.
Integration vet passed for HTTP and machines. The disposable PostgreSQL
16.16 server stopped. L17 still requires installed and public evidence.

## Customer preview integration on 22 December 2026

At `bd2e713ce` all 20 selected integration tests passed without skips
under the Go race detector with PostgreSQL 16.16. Chromium 151.0.7922.34
verified the [customer form and cookie boundary](../../design/customer-preview-domains.md#chromium-form-submission-on-17-december-2026)
and both operation replay paths. The two open-response tests separately
withdrew SQL and operator approval. Each closed the stream. The same run
covered customer and shared management, [commit deadlines](../../design/customer-preview-domains.md#customer-route-commit-deadlines-on-22-december-2026),
the operator exchange, TLS checks, listener cutoff, command startup
and [customer renewal](../../design/customer-preview-domains.md#customer-renewal-rehearsal-on-22-december-2026).

The browser and command tests used separate loopback fixtures. The
database stopped after the run. L17 remains held for an approved gateway,
independent approval and assignment services, public DNS and TLS,
installed guest traffic and public browser evidence.

## Local verification on 23 December 2026

The following database fixtures used PostgreSQL 16.16 and the Go race
detector. They do not establish installed acceptance.

- INS-46 at `74cd83865` passed ten checks covering the original selector,
  export lifetime through signing and transport, issuer restart and
  two-administrator review. At `989b2f095` the assignment digest and object
  tests passed. Two nodes cannot claim one qualification receipt under
  different challenges. Each installation still needs separate review
  and a fresh check under its original DATA lock. Unassigned history
  blocks teardown. The retained archives remain unchanged.
- At `06ee3d034` seven checks passed after keepalive renewal began locking
  the lease before checking its deadline. The regression previously
  renewed an expired lease while the session was still valid.
- At `5907f0060` all six idle row-wait cases passed after failing
  before the fix. Expired sessions left policy, reporter and activity
  state unchanged. Expired terminal input advanced neither the sequence
  nor the activity timestamp. Five related tests passed, including
  activity replay and commit confirmation.
- X13 at `2a1aecf77` exercised operation event replay and cursor handling
  with an independent Python client across four combinations of preview
  and terminal settings. At `b6037bc19` both inventory compatibility and the
  client matrix passed. The client followed three history pages, checked
  the active view separately and required the final cursor to be absent.
  Standalone installation, upgrade and recovery remain open.

The L17 [offline checks](../../runbooks/preview-domain.md) at `aa6627b1e`
and `9de1025ba` covered customer registration and DNS comparison scope.
At `2a8646b6d` customer tests in the control plane and preview origin
packages passed. Startup refused a mismatched browser site and a generation
at or below the withdrawal floor. These tests made no public DNS changes.

For S08 at `55019763f`, the Linux AMD64 integration tests cross-compiled
and integration vet passed. The forward upgrade review checks pending
systemd jobs and transition observations. Linux execution and exclusive
ownership of the installed service remain unverified.

## Snapshot recovery on 23 December 2026

At `7d22bdc5c` the [recovery view](../../../internal/machines/snapshot_recovery.go)
reported the same [journal refusal](../../operator/publications.md#a-cancellation-the-node-cannot-journal)
as the individual publication. The PostgreSQL fixture observed two refusals
in one project and none in the other. Drain cleared the refusal while
staging remained held. Export release freed staging and the source
reference, leaving the remote reservation charged.

Thirteen recovery and cancellation tests passed with PostgreSQL 16.16,
and six CLI recovery tests passed. Both runs used the Go race detector.
The dashboard asset and recovery suites passed 101 Node tests without
skips. These checks cover separate fixtures. Installed queue progress
and recovery after an interrupted node reply still require L02 and L09.

## Android fork observation and restore prerequisites on 23 December

At `dd75181da`, all 27 Python observer tests and the Go Android acceptance
package passed. Synthetic fixtures distinguished a missing optional file
or parent directory from a failed read. They also checked platform identity
reset, copied identifiers and optional files absent on both sides. The
[observer procedure](../../runbooks/android-managed-acceptance.md) still
requires verification on an installed guest. These fixtures provide no
cycle or sample app credit.

At `5c8cf61c9`, `TestSnapshotRecoveryHTTPProjectIsolation` passed with
PostgreSQL 16.16 and the Go race detector. Both local and publication
restore reported the missing initramfs prerequisite to an authorized
caller. The viewer received no placement detail. Repeated refusals left
the reservations and restore references unchanged.

## Restore eligibility and cancellation charges on 23 December

The [disk mismatch fixture](../../../internal/machines/snapshot_recovery_receipt_integration_test.go)
changed the exported root digest and kept the publication, command and
verification receipt consistent with each other. Recovery previously
offered restore. At `3c400d380` both recovery and admission compared the
exported pair with the original capture. Admission refused the mismatch,
the existing holds survived and restoring the fixture data made the
action available again. Fourteen machines tests and the HTTP recovery
test passed with PostgreSQL 16.16 and the Go race detector.

At `f20317235` all eight CLI recovery tests passed under the race
detector and 103 dashboard asset and recovery tests passed. The clients
show when cancellation leaves a remote reservation and when collection
is pending. The dashboard used the refreshed state after cancellation
and retained the original request key across a lost reply and a failed
refresh. These local fixtures do not establish installed collection or
independent-host restore.

The forward service review at `84b69ea6b` also has cancellation cases
for the last service read with and without managed forwarding. The
Linux AMD64 integration test binary cross-compiled and vet passed on
the rollback branch at `cc6d37b0b`. Linux execution remains open.

## Publication retention and checkpoint retry on 23 December

At `2c4d24dac` the [collector wait fixture](../../../internal/machines/publication_collection_pick_integration_test.go)
passed four cases that previously failed. A deferred, rescheduled,
replaced or revoked deletion produced no work from the stale selection.
At `d79173076` recovery withheld deletion when a cancellation release
receipt was absent. Restoring the fixture evidence made the same request
eligible again. An [Undo request](../../operator/publications.md#delete-a-publication)
bound to an earlier deletion could not undo its replacement.

Eleven machines tests and three HTTP tests passed with PostgreSQL 16.16
and the Go race detector. The selected CLI and user client race tests
and all 105 dashboard asset and recovery tests passed. These checks cover
local scheduling and accounting. Independent provider collection and
installed interruption evidence remain open.

At `b27b389b0` the checkpoint retry fixture accepted a source at generation
1022, retired attempt 1023 and retry 1024. Changing only the source
generation invalidated the history. The [reboot procedure](../../runbooks/release-n-reboot-replay.md)
separates the initial inventory from the final pre-fault capture. L13
remains held and no power action was taken.

## Recovery guidance and acceptance boundaries on 23 December

At `d66c5906c`, the [recovery CLI](../../../cmd/shapebox/user_recovery_test.go)
withheld Undo for a missing or malformed deletion ID and after collection
started, even when the response advertised eligibility. The new regression
failed before the fix. The focused CLI tests and full user client package
passed with the race detector. Older callers can still omit the optional
deletion ID when submitting a request.

At `985e3fc1d`, three Android report tests passed. A probe-only run of
100 simulated cycles included no sample app credit. A two-cycle sample
run claimed no 100-cycle credit. Installed qualification remains open.

At `72009868a`, the Linux AMD64 service installation integration test
binary cross-compiled and vet passed. The new final service read cases
cover command failure with valid output, with and without managed
forwarding. Execution on Linux remains open.

## Initial paired journal review on 23 December

At `b748c21df` the [initial service identity comparison](../../../internal/nodeteardown/joint_fresh_linux_test.go)
and [reopened review](../../../internal/nodeteardown/inventory_retained_linux.go)
use the same owner reconstruction under the original DATA lock. Both
derive deleted snapshot source and fork owners from the workspace. The
initial fixture requires a different DATA identity or qualification
receipt to fail before any authority request or plan rebuild. Checkpoint
ownership still requires its separate evidence.

The Linux AMD64 integration test binary cross-compiled and vet passed.
The new joint cases still need execution with the isolated Linux fixture
and PostgreSQL. Installed custody, the final check of both administrators
and unchanged history under DATA before apply, and archive disposition
remain open. The comparison cannot authorize teardown.

At `1e33259b9` all 28 Android observer tests passed. A shell fixture with
an empty search path reproduced the failed optional file read before the
fix. The observer now selects the absolute executable for each guest.
The Go Android acceptance package passed on `35045ea58` with the same
observer and tests. Installed guest verification remains open.

## Hosted joint inventory and upgrade service locks on 23 December

The [hosted joint inventory run](https://github.com/Shapehost/shapebox/actions/runs/51332215128/job/158582066099)
on PR #1241 at `377f5a3c9` passed all six top-level tests on PostgreSQL
16.16. Both ordinary subcases, paired, warm and four-owner inventory,
and both enrolled handoffs passed. The race-enabled parent finished in
66.779 seconds and the temporary database stopped. This run used the
fixtures from `93e56922c`. It predates the new locked journal comparison
in `b748c21df` and supplies no installed teardown approval.

At `3b700aeaf` the [service locks](../../../internal/serviceinstall/upgrade_service_roots_linux.go)
cover forward freeze, stopped interruption review and stopped rollback
review. Each path requires an existing exclusive DATA lock, then takes
the system unit and configuration locks in order. Only initial journal
creation can refresh the DATA stamp during publication. Observed lock
loss invalidates the attempt even after reacquisition.

The Linux AMD64 integration test binary cross-compiled and vet passed
here and on the earlier branch at `4259a2927`. The twelve new root
fixture cases still require Linux execution. These private adapters
require independent service and freezer control. Installed interruption
and recovery remain unverified.

On the updated #1241 branch at `aeb856b00`, the [hosted joint inventory run](https://github.com/Shapehost/shapebox/actions/runs/51337911936/job/158601480546)
again passed the six top-level tests and the ordinary single and restart
cases. The race-enabled PostgreSQL 16.16 parent finished in 46.605 seconds
and the server stopped. This run still predates the locked journal change.

At `f339fc01f` the [isolated rollback fixture](../../../internal/serviceinstall/upgrade_rollback_entry_linux_test.go)
also calls the stopped interruption and forward freeze entry points.
The Linux AMD64 integration binary compiled with both entry points and
passed integration vet. The runner accepted simulated complete output
and rejected a missing parent or a skip in any of the three subcases.
Linux execution of those subcases is pending. The stopped control
checks issuer calls under both locks. The fixed grant can expire before
service observation. The forward control refuses before freezer access.
Neither control establishes an installed service transition.

## Enrollment and stop verification on 24 December

At `9ae4b5016`, twelve custody, assignment, enrollment and administrator
tests passed without skips on PostgreSQL 16.16 with the Go race detector
and shuffle seed `1798123546261319000`. The disposable database stopped.

At `d9b058e0d`, the [identity fixture](../../../internal/nodeteardown/joint_client_identity_test.go)
accepted the original client and rejected all eleven changed identities
on macOS. Before the fix it accepted trailing data on either the private
key or the issued certificate. The Linux AMD64 comparator and host
fixture cross-compiled and passed integration vet. This revision still
needs the joint Linux run. The fixture checks initial enrollment only.
Separate reviewer starts do not establish continuous DATA lock ownership
through installed apply.

The [hosted custodian run](https://github.com/Shapehost/shapebox/actions/runs/51618358084/job/159547690399)
at `a01bf9908` passed all six inventory and handoff tests, both ordinary
scenarios, stop disk sync and joint approval. Both PostgreSQL 16.16
databases stopped. That run predates the new client bootstrap fixture.

After merging that baseline, `63cfd6b9c` passed ten selected machine
tests with PostgreSQL 16.16 and the initial identity test with all eleven
refusals under the race detector. No tests skipped. Hosted Linux coverage
of this enrollment revision is still pending.

The [hosted enrollment run](https://github.com/Shapehost/shapebox/actions/runs/51624416597/job/159568004468)
at `cb27e01a0` passed the Linux bootstrap, all eleven initial identity
refusals, all six inventory and handoff tests, both ordinary scenarios,
stop disk sync and joint approval. Both disposable databases stopped.
This run predates the command receipt check.

On the assignment branch, both portable identity tests and eleven
assignment and handoff tests passed under the race detector with
PostgreSQL 16.16 available. The command inbox run failed on macOS
because journal directories require Linux openat2. The Linux unit job
runs the node client package. The joint runner now requires confirmation
of the original receipt and empty delivery after reopen.

Linux AMD64 compilation of the service tests and integration vet passed.
The service runner rejected synthetic skips of all three freezer suites
and each of their 81 cases individually. Hosted execution remains pending.
These checks cannot establish exclusive freezer control or installed apply.

The [hosted stop run](https://github.com/Shapehost/shapebox/actions/runs/51606699391/job/159508507829)
at `211967986` passed the disk sync case `issued_before_challenge` and
the cross-process approval test. The six inventory and handoff tests
also passed on that revision. Both disposable databases stopped.
The stop remained pending with reservations held. LNX-24 still needs
installed interruption recovery and a durable terminal result.

## Qualification renewal review on 24 December

At `72fa32292`, the [PostgreSQL comparison](../../../internal/machines/teardown_qualified_client_integration_test.go)
still matched the selected acceptance after a new challenge in the same
epoch. Once the renewal was accepted the old comparison failed. The new
one passed until revocation. Thirteen PostgreSQL 16.16 tests passed
without skips under the race detector (shuffle seed `1798124152750747000`).
The disposable database shut down cleanly.

Ten portable client, plan and review tests passed with race detection,
including all eleven changed identity cases. The Linux AMD64 test
binaries compiled and integration vet passed for the client, issuer,
reviewer, helper and proof packages. The [CI job](../../ci.md#the-hostruntime-guard-selection)
now requires an explicit pass for the signed acceptance reader. Execution
on Linux for this revision remains pending.

The [hosted custody run](https://github.com/Shapehost/shapebox/actions/runs/51607343317/job/159510668219)
at `e37d78d92` passed six joint tests and the ordinary single and restart
cases. Its race-enabled PostgreSQL 16.16 parent finished in 48.382 seconds
and the database stopped. This earlier revision cannot verify the new
qualification comparison or installed apply under continuous DATA lock.

## Enrollment digest during renewal on 24 December

At `6681bf586`, sixteen tests passed without skips on PostgreSQL 16.16
with race detection and shuffle seed `1798124426136798000`. The
[qualification comparison](../../../internal/machines/teardown_qualified_client_integration_test.go)
accepted the original enrollment digest while renewal was pending.
After acceptance it rejected the old observation and the new observation
with the old digest. It accepted the new observation with a reconciled
digest until revocation. The run included the selector file, matching,
custody and paired issuer restart tests. It did not exercise the separate
publisher process in the Linux joint test. Installed custody and the
fresh control-plane check under the original DATA lock remain open.

## Service identity restart checks on 24 December

At `9f78abba2` ten portable tests passed with race detection, including
the eleven identity rejection cases. The Linux AMD64 integration build
included the service worker and paired comparator. Integration vet passed
for the client, reviewer, host runtime, machines and proof packages.

The [fixture runner](../../../scripts/lab/teardown-joint-test.sh) now
requires both the fresh service plan after stale selector refusal and
refusal of both plans after administrator demotion. Removing either line
from a synthetic log failed the check. The integrated Linux run remains
pending. Independent custody and installed apply remain open.

## Rollback read errors on 24 December

The non-forwarding backup fixture now returns unchanged cgroup IDs
with a read error on the third observation. It requires refusal with
no backup forms. The [Linux unit step](../../../scripts/ci/service-lock-tests.sh)
also requires explicit passes for both helper ownership checks and the
changed-ID case. Substituting a skip for each of the ten new required
passes in turn failed the synthetic log check.

The macOS serviceinstall suite, Linux AMD64 integration build and both
Linux vet configurations passed. Linux root execution of these new cases,
exclusive service ownership and installed rollback remain open.

## Customer discovery deadlines on 24 December

On `371a5f521` a [deferred trigger](../../../internal/machines/preview_customer_issue_integration_test.go)
held commit past the discovery deadline. Both insertion and replay
returned the expired pending route. After bringing the writer check
from `633697eb9` into this branch, both returned conflicts and empty
results. A ready route with simulated completed discovery still replayed.

On PostgreSQL 16.16 the focused race runs passed 20 machines tests,
eight migration and writer checks, the role-separated backup and restore
round trip and the release compatibility test. The deadline and issuance
tests passed again with the ready control. Integration vet passed for
machines, migrations and control-plane recovery. The stream fixture used
a shared session. Customer traffic admission and installed L17 browser
and gateway checks remain open.

## Forwarding exclusion in CI on 24 December

The [joint workflow](../../../.github/workflows/teardown-joint.yml) now
selects service installation changes and invokes the isolated rollback
runner. The macOS serviceinstall suite, workflow lint, script syntax
and image pin checks passed. The Linux AMD64 integration build included
`TestRollbackEntryUnavailable` and both Linux vet configurations passed.
Execution of this revision on hosted Linux remains pending. Refusal
without systemd cannot establish installed service ownership or rollback.

## Custodian restart and late selector changes on 24 December

Twelve focused tests passed without skips under the race detector with
PostgreSQL 16.16. In the [late change case](../../../internal/machines/teardown_inventory_reopen_change_test.go)
the fifth digest read changed after two scope checks and one signature.
The reply returned a conflict, zero proof and no signature. Linux AMD64
integration vet passed for machines, node teardown and host runtime.

The joint runner now requires restart and administrator restoration
evidence alongside selector refusal and demotion. Removing each of the
four messages separately failed the synthetic log check. The integrated
Linux run remains pending. The supervisor still holds the selector digest
and signing key. Independent installed custody and apply remain open.

## Customer admission integration on 24 December

At `a3f76482f` the [admission path](../../design/customer-preview-domains.md#one-assignment-from-wake-to-creation)
passed 16 shuffled machines tests under the race detector. Both transfer
inventories passed. The first run failed a storage measurement during
shutdown. A repeat on PostgreSQL 16.16 passed all 18 tests plus the
shared HTTP origin and management tests without skips. The database
stopped cleanly and integration vet passed for machines and migrations.

The [stream fixture](../../design/customer-preview-domains.md#independent-withdrawal-during-a-stream)
now exercises a bound customer session. It supplies the operator, DNS
evidence, test CA and guest connection. The HTTP tests exercised shared
routes. L17 still requires customer HTTP integration and an approved
deployment for browser, renewal and gateway revocation checks.

## Customer management revalidation on 24 December

The [read and revocation test](../../../internal/machines/preview_customer_issue_race_integration_test.go)
used one database connection. A different binding could not revoke the
route. The original owner then revoked it during operator approval.
Despite a valid signature, the read returned a conflict and no route.

Sixteen focused race tests passed without skips, including customer and
shared HTTP management, gateway checks and both transfer inventories.
Integration vet passed for machines, HTTP and the preview gateway.
PostgreSQL 16.16 stopped cleanly. The fixture supplied the customer
binding and simulated the relay. Installed customer configuration and
browser qualification remain open.

## Retained review and authority loss on 24 December

The [paired review regression](../../../internal/nodeteardown/inventory_paired_revalidation_test.go)
returned an unchanged authority value with a timeout on observation
three. The context remained active. Only two history challenges and
two walks completed, and the reviewer returned no verified inventory.
The portable runner checks and focused race tests passed. The Linux
AMD64 integration build included the retained reviewer. Integration vet
passed for node teardown, machines and host runtime.

The runner rejected seven synthetic logs, each missing one required
message. A hosted joint run on this revision remains pending. The
fixture supplies owner evidence. It does not establish installed
collection, independent custody or authorization to apply.

## Unit directory exclusion and fourth observation on 24 December

The [backup comparison](../../../internal/serviceinstall/upgrade_backup_forms_linux_test.go)
now covers matching IDs with a cgroup read error on either side of file
confirmation. The [isolated runner](../../../scripts/lab/rollback-entry-test.sh)
requires explicit passes for both busy directories and the available
control. Each of nine synthetic skips failed the corresponding CI check.

The macOS serviceinstall suite, workflow lint, image pin checks, Linux
AMD64 integration build and both Linux vet configurations passed.
Execution of these cases on hosted Linux remains pending. The fixture
stops before freezing and cannot verify control of independent service
writers or an installed rollback.

## Browser replay and relay shutdown on 24 December

Both [browser replay tests](../../../internal/httpapi/operation_events_integration_test.go)
passed under the race detector with Chromium 151.0.7922.34 and PostgreSQL
16.16. Native EventSource and the dashboard reconnected through a replacement
handler, observed revisions 0, 1 and 2 and confirmed terminal state by GET.
The handlers shared a process. Installed recovery remains open.

The [HTTP tests](../../../internal/httpapi/preview_integration_test.go)
cover cancelled startup with a valid binding and relay cancellation during
create and revoke uploads. Before the second lifecycle check these returned
503 and 403 respectively. Both now return 404. Eleven HTTP tests and the
proof observation and TLS handshake tests passed under the race detector.
These fixtures do not establish public DNS, TLS or customer browser isolation.

## Retained history and qualification selection on 24 December

Fourteen selected machine, HTTP and teardown tests passed without skips
under the Go race detector with PostgreSQL 16.16. They include separate
installation approvals, refusal during the final authority outage and
[qualification history](../../../internal/machines/teardown_qualified_client_integration_test.go)
with overlapping anchors or an older selection after newer acceptance.

The [locked fixture](../../../internal/nodeteardown/joint_fresh_linux_test.go)
now changes the decision bytes before the initial review and requires
an empty result without an authority read, history walk, rebuild or answer.
The [Linux runner](../../../scripts/lab/teardown-joint-test.sh) rejected
each of eleven synthetic omissions independently. Linux AMD64 compilation
and integration vet passed. Hosted execution of the new assertions remains
pending. Installed revalidation under the original DATA lock before apply
and independent custody of retained history remain open.

## Customer ticket and handshake withdrawal on 24 December

Ten customer preview and shared management tests passed without skips
under the race detector with PostgreSQL 16.16. The [Chromium fixture](../../../internal/httpapi/testdata/customer_preview.mjs)
compared the posted token with the ticket held by the panel before the
click in Chromium 151.0.7922.34. The [TLS test](../../../internal/previeworigin/customer_tls_test.go)
withdrew one binding after selection without changing the TLS revision.
Certificate retrieval and connection verification both failed for that
selection while a second project continued to work.

The browser used loopback, test certificate pins and a simulated guest.
Public DNS, trusted TLS, installed operator and gateway behavior and
withdrawal during real guest traffic still need independent evidence.

## Active preview relay on 24 December

At the first listener cancellation the stream ended before the test
observed the node close. After synchronizing on handler return, all
[three interruptions](../../design/customer-preview-domains.md#listener-cancellation-during-an-active-response-on-24-december)
passed three consecutive runs under the race detector. Each run checked
the unexpired attachment, live route and session after release.

All fifteen selected tests passed without skips with PostgreSQL 16.16
and the race detector. Chromium 151.0.7922.34 submitted the panel ticket
through the dashboard and reached the loopback guest via the relay.
A separate HTTP client exercised active interruption. The node and guest
were simulated. Installed enrollment, public trust, real guest traffic
and public browser isolation remain open.

## Integrated recovery checks on 24 December

At `42093dfc5`, twelve customer tests passed with the race detector,
including command startup, publication recovery, three active stream
interruptions, certificate selection and offline DNS evidence comparison.
Fourteen more tests covered publication retention, the delete and restore
race, sweep reassignment, recovery receipts, project isolation, reviewed
undo and customer origin diagnostics. Neither group skipped tests.
Both disposable PostgreSQL 16.16 instances stopped.

These results cover local integration of the recovery branches.
The [Chromium relay run](#active-preview-relay-on-24-december) was on
the earlier relay branch. Public trust, installed recovery and exclusive
service ownership still need separate evidence. No milestone gate closed.

## Qualified identity and joint evidence on 24 December

Twelve focused tests passed under the race detector with PostgreSQL
16.16 available. The [client review](../../../internal/nodeclient/qualified_review_test.go)
accepted completion exactly five seconds after acceptance and a smoke
duration of exactly two minutes. Both returned the expected pins without
changing the input. The longer intervals were refused.

The [joint runner](../../../scripts/lab/teardown-joint-test.sh) selected
the six joint fixtures and the SQL qualification comparison. Each of
twelve synthetic omissions failed its evidence check independently.
Both workflow files passed actionlint. Linux AMD64 compilation and
integration vet passed. The new restart and heartbeat checks still need
hosted execution. Historical qualification cannot establish current
readiness or authorize installed teardown.

## Publisher and installation separation on 24 December

Nine focused tests passed without skips under the race detector with
PostgreSQL 16.16. The [publisher test](../../../internal/machines/teardown_inventory_selector_publish_integration_test.go)
ran separate child processes. Noncanonical input left an empty directory.
A different valid selector could not replace the first publication.
The original file retained its identity, mode and exact contents.

With the export and history held constant, the [two-admin test](../../../internal/machines/teardown_inventory_approval_integration_test.go)
refused complete and mixed approval transfers between installations in
both directions. The SQL qualification comparison refused overlapping
anchors and an older selection after a newer acceptance. These fixture
results leave independent selector custody and installed revalidation
under the original DATA lock open.

## Rollback freezer file checks on 24 December

The [stopped-service reader](../../../internal/serviceinstall/upgrade_rollback_groups_linux.go)
now rejects untrusted freeze request and event files even with the expected
contents. Five new cases cover helper ownership, node group, writable
slice controls and an extra link to the helper event file.

At `2b4b9730b`, the [command output test](../../../internal/serviceinstall/account_test.go)
accepted exactly 16 KiB and rejected both an additional byte and a
single oversized copy. Before the fix, the copy accepted the extra byte
because the embedded buffer offered its own read method. The service
command and stopped helper probe now share the bounded writer.

The macOS serviceinstall suite, Linux AMD64 test build and both Linux
vet configurations passed. The runner rejected each synthetic skip
among four rollback parents and twenty named subtests.
The [hosted unit job](https://github.com/Shapehost/shapebox/actions/runs/51647038088/job/159643440916)
passed on `49d1b93b4`. Its mandatory service lock step requires all
four parents and twenty subtests, including the five freezer file
cases. This run predates the subsequent service recheck and isolated
entry fixture. Installed cgroup behavior and exclusive service
ownership remain open.

## Separate restore servers on 24 December

At `528896faa`, five race-enabled tests passed using the
[restore runner](../../../scripts/ci/restore-tests.sh) with its larger
disaster recovery case excluded. The two PostgreSQL 16.16 clusters had
distinct system identifiers. The tests checked audit ages, actor
removal, seeded and restored customer approval, and upgrade history
before and after a report. No restore target database remained and
both servers stopped.

Three negative controls supplied a missing pass, a skipped subtest
and an extra target database. Each failed and stopped both servers.
After resolving client tools beside the selected `initdb`, the five
tests passed again. The runner accepted a complete synthetic log and
rejected each of 45 individual omissions. Ten of those passes belong
to the larger disaster recovery test and its subcases.
Actionlint passed with ShellCheck disabled. The full hosted run,
including interrupted restore, fencing and takeover, remains pending.

## Customer approval after a fenced restore on 24 December

Five shuffled, race-enabled machines tests passed on PostgreSQL 16.16.
The [logical restore](../../design/customer-preview-domains.md#fenced-logical-restore-on-24-december)
used two independent clusters. The copied administrator session failed
and the operator refused the withdrawn proof despite its presence in the
backup. Reconciliation succeeded with a fresh session and a new proof at
a higher generation. Both restore tests rejected signed replies returned
with errors. No target database remained. A separate negative run rejected
a shared cluster and integration vet passed. Durable operator recovery and
live gateway qualification remain open.

## Joint worker reporting on 24 December

The worker keeps its own diagnostics private. The supervising command
now reports resumed provenance only after a successful worker exit,
a second qualification check and the final locked identity check.
Both Linux AMD64 integration packages compiled and passed vet. The
runner accepted a complete synthetic log and rejected all fourteen
single omissions. The combined worker still needs hosted execution.

[Linux inventory job 159587276364](https://github.com/Shapehost/shapebox/actions/runs/51630186721/job/159587276364)
on `13cf2f984` passed the six earlier joint tests, both ordinary
subcases and both stop tests. It reported the matching enrollment
receipt after reopen without redelivery and stopped both databases.
That run predates the service worker.

The service worker reader now reserves a byte to distinguish EOF from
the one MiB limit. Six race-enabled cases passed, including an exact
fit and a trailing frame hidden beyond the limit. The isolated runner's
portable checks passed and require each case. The Linux AMD64 reviewer
test binary compiled and integration vet passed.

## Worker completion checks on 24 December

At `90b2a4a3a`, the [worker reader](../../../internal/nodeteardown/joint_worker_frames_test.go)
required the exact JSON encoding of the completion body. An absent
field, a duplicate field, a short certificate array and a completion
from the other phase all failed. The parent discards child diagnostics
and reports the exchange and exit status on failure.

Four portable tests passed with race detection, including all fourteen
completion cases and six frame boundaries. The Linux AMD64 reviewer
compiled and passed integration vet. The isolated service worker still
needs hosted execution. This fixture grants no teardown authority.

## Service recheck after helper verification on 24 December

The [forward reviewer](../../../internal/serviceinstall/upgrade_process_linux.go)
compares all managed units again after checking the helper executable.
The runner now checks 168 distinct passes. Synthetic logs with any
one of the five new cases skipped failed. The cases cover a stable
observation, a pending node job and changed transition times for the
node, helper and forwarding service.

The serviceinstall suite passed on macOS. Linux AMD64 compilation
and both vet configurations passed. Actionlint ran without ShellCheck.
Execution of the new Linux cases and the isolated rollback entry check
is pending. The second sample cannot establish exclusive control.

## Rollback and freezer evidence on 24 December

The merged [service runner](../../../scripts/ci/service-lock-tests.sh)
reports distinct required passes after checking every name. Before the
five additional forward helper cases, a synthetic log produced 12 top-level
tests and 151 subtests. At `db8ea2a88` a new synthetic log confirmed
168 required passes across 12 top-level tests and 156 subtests. Both
counts include 31 freezer pin, 31 control and 19 binding cases. Five
separate substitutions of a skip for a pass each failed with the
missing name.

The runner now requires all 11 final backup comparisons. Their names
matched the Go fixture table. With the nine additional checks, a
synthetic log produced 177 distinct passes across 12 top-level tests
and 165 subtests. Replacing each final comparison with a skip in turn
failed the runner and identified the missing case. The macOS service
suite passed. The Linux AMD64 integration package compiled and vet
passed with and without integration tags. The later hosted run on
`b9943abea` confirmed these 177 required passes. Installed rollback
remains open.

## Scheduled recovery and split roles on 24 December

At `6430ff3fb` the seven new required passes in the
[restore runner](../../../scripts/ci/restore-tests.sh) passed in a
focused run with the race detector on PostgreSQL 16.16. The split-role
test used one cluster. The runtime role could not restore and the
non-superuser with CREATEDB completed the restore check.

After source removal, scheduled takeover verified 132 tables and 116 rows
on a second cluster. The fenced startup test opened two encrypted points
in order 1, 0, 1. Each loopback control plane refused the old ticket and
certificate and accepted fresh enrollment and a heartbeat. At compiled
epoch zero, restored floors 1, 0, 1 produced 1, 0, 1 warnings respectively.
Neither cluster retained temporary databases or test roles. Both stopped.
The complete hosted job and installed recovery remain outstanding.

## Pending route recovery on 24 December

The [paired archive check](../../../internal/machines/preview_customer_route_restore_integration_test.go)
passed on two PostgreSQL 16.16 clusters with schema 108. The route
replayed before backup. Restored copies on either side of withdrawal
rejected the copied session and refused fresh-session replay without
a signer call. The complete route row stayed unchanged. No target
database remained and both clusters stopped.

The separate-cluster runner now requires an explicit pass for
`TestCustomerRouteFencedRestore`. Six restore tests passed under
the race detector with the larger takeover case excluded. A separate
run passed the migration and six route and stream tests without skips.
Both runs stopped their disposable servers.

Eleven machines tests and two migration tests passed with race
detection and shuffling. Integration vet passed for both packages.
All 13 Python release extraction tests passed. The independent
generation floor was in memory. Installed recovery, durable operator
state and public gateway qualification remain open.

## Combined forwarding workflow on 24 December

At `deb40af70`, forwarding preparation and recovery acquire the
configuration lock before reading the DATA path and configuration
digest. The [entry test](../../../internal/serviceinstall/upgrade_rollback_entry_linux_test.go)
checks contention before a file exists and at both issuer challenges
with a valid file. Each refusal must preserve the exclusive lock and
leave the separate forwarding directory empty. The macOS service suite
passed. The Linux AMD64 build contained the entry test and both vet
configurations passed.

On 25 December both PostgreSQL other runs at `c7623e553` failed the
freezer timeout assertion. A disposable simulation delayed cancellation
notification until after cleanup and reproduced the failure. The
[fixture](../../../internal/serviceinstall/upgrade_freezer_control_linux_test.go)
now recognizes expiry at the deadline and requires independent ownership
verification before the thaw write. The same simulation passed after
the change. Ten race-enabled repetitions of the extracted freezer
control cases passed, as did Linux AMD64 integration compilation and vet
for serviceinstall. At `4c988e616` the [PostgreSQL other job](https://github.com/Shapehost/shapebox/actions/runs/51682113396/job/159759825592)
passed serviceinstall in 93.065 seconds. The [unit job](https://github.com/Shapehost/shapebox/actions/runs/51682113396/job/159759825202)
reported 177 distinct service passes including 31 freezer control cases.

The joint job compares the pinned image in all three runners before
pulling it. Shell syntax, workflow paths and pins matched. The rollback
runner accepted a synthetic pass and refused a skip. The Linux AMD64
integration binary contained `TestRollbackEntryUnavailable` and both
vet configurations passed. The [isolated Linux job](https://github.com/Shapehost/shapebox/actions/runs/51682113383/job/159759824510)
at the same revision passed the rollback entry test and paired
inventory fixture. Installed forwarding exclusion remains open.

## Custody files and expiry at the final lookup on 24 December

At `fe05371a9`, the [final lookup test](../../../internal/machines/teardown_inventory_reopen_window_test.go)
used a simulated clock with a live caller deadline. The proof passed
one nanosecond before export expiry. At expiry the custodian returned
a conflict, zero proof and no signature. Replacing either the selector
or anchor during the fifth digest read also withheld the reply after
two scope checks and one signing call. Each file had its own directory.

Four race-enabled tests passed twice. The runner rejected each of 32
individual substitutions of a skip for a pass. Five focused tests
passed without skips on PostgreSQL 16.16, including paired issuer
restart, publication and installation separation. Integration vet
passed and the server stopped. Independent installed custody remains
open.

## Custody lookup errors after signing on 24 December

The [restart fixture](../../../internal/machines/teardown_inventory_reopen_change_test.go)
returned the matching scope or selector digest together with an error
after signing. Both attempts returned a conflict, zero proof and no
signature. The checks reached two scope observations and one signing
call, with four digest reads for the scope error and five for the
digest error.

Twelve race-enabled tests passed without skips on PostgreSQL 16.16,
including the publication test that launches the one-shot publisher.
Linux AMD64 integration vet passed for machines, node teardown and host
runtime. The joint runner refused each of sixteen single omissions in
a synthetic log. Hosted Linux and installed custody remain open.

## Customer access after restore on 24 December

All three [archive checks](../../design/customer-preview-domains.md#fenced-logical-restore-on-24-december)
passed under the race detector on two PostgreSQL 16.16 clusters. The
ready route retained a matching proof and a live, unused ticket. The
restore receipt counted three revoked login sessions and one revoked
browser session. Neither a copied login nor a fresh login for the same
operator could issue another ticket. Both ticket redemptions and the
browser attachment failed before operator lookup. No target database
remained and both servers stopped.

The separate-cluster runner now checks for an explicit pass for
`TestCustomerAccessFencedRestore` alongside the route and approval
restores. Seven race-enabled restore tests passed with the larger
takeover case excluded. A separate run covered eleven admission tests
and both transfer inventories. Neither run skipped a case. The servers
stopped and the target cluster had no leftover restore databases.

Sixteen admission tests and both transfer inventories passed with
shuffling and race detection. Integration vet passed for machines and
migrations. The fixture used store calls and simulated discovery.
Installed browser and gateway recovery remain open.

## Preview wake deadlines and restore coverage on 25 December

A PostgreSQL 16.16 audit lock held a wake past proof expiry while the
session stayed valid. The prior code returned an authorization error.
The [regression test](../../../internal/machines/preview_customer_wake_audit_integration_test.go)
now observes a conflict in that case and an authorization error at
equal deadlines. Both cases retain the suspended checkpoint and its
reservation without a resume operation or audit event. Ten shuffled
wake and start tests passed under race detection without skips.
Integration vet passed for machines.

A focused run on two independent PostgreSQL 16.16 clusters passed
split-role restore, scheduled takeover, scheduled fenced startup and
both customer route and access restores under race detection. All
nine required results for those cases passed. Neither cluster retained
test roles or temporary restore databases. Both servers stopped.
The runner also rejected each of those nine skips and each missing
result separately in synthetic output. This run omitted the larger
disaster recovery suite. Installed recovery remains open.

## Customer management read ordering on 24 December

The [management read test](../../../internal/machines/preview_customer_issue_race_integration_test.go)
refused a foreign user, a second session for the original operator and
a different binding. Each read returned an empty route before operator
lookup. The original session still read the route and a subsequent
revocation during signing blocked the reply.

After integrating admission checks, six machines tests, both HTTP
management tests and both transfer inventories passed with race detection on PostgreSQL 16.16. Integration
vet passed for machines, HTTP and the gateway. The database stopped.
The HTTP test used a simulated relay and does not qualify public access.

The [Linux host runtime job](https://github.com/Shapehost/shapebox/actions/runs/51635340808/job/159604515912)
on `16a49df07` explicitly passed `TestVerifyAcceptedQualificationGenerationAt`.
This covers the signed records in a disposable workspace.

## Preview management cancellation on 25 December

The prior gateway returned a cookie in all five simulated cancellation
cases. The [updated gateway tests](../../../internal/previewgateway/bootstrap_cancel_test.go)
cover cancellation of either the request or the gateway before and
during redemption, plus shutdown while recording a session hint.
All 57 gateway tests passed with race detection and shuffling.

Nine machines tests, two HTTP management tests and both transfer
inventories passed with PostgreSQL 16.16 and race detection. Invalidating
the caller session during approval blocked issue, replay and read
without changing routes. After withdrawal, cleanup distinguished the
original binding from a different project or binding. Both HTTP cases
checked the revoked route ID, phase and timestamp against the database.
The relay and operator were fixtures. Public access remains unverified.

## Retained review after a failed final challenge on 24 December

The [paired reviewer](../../../internal/nodeteardown/inventory_paired_revalidation_test.go)
received an unchanged, correctly signed reply with a timeout on its
third challenge. The caller context stayed live. The reviewer completed
only two history walks and returned no verified inventory. The separate
observation timeout stopped before sending the third challenge.

All four portable runner tests passed with race detection. Both Linux
AMD64 integration binaries compiled and vet passed. The combined runner
rejected all nineteen single omissions from a synthetic result log.
This fixture still needs hosted execution.

After integration, a separate timeout on the qualified plan challenge
also returned no authority despite a valid signature and a live caller.
All five reviewer and worker tests and four custody tests passed with
race detection, including all eight qualified plan response cases.
The Linux AMD64 reviewer compiled and integration vet passed for it.

The earlier [hosted job](https://github.com/Shapehost/shapebox/actions/runs/51635340807/job/159604517227)
at `16a49df07` passed the six joint tests, both ordinary subcases, the
SQL qualification comparison and both stop tests. It reported resumed
provenance, matching enrollment without redelivery and a withheld reply
until fresh heartbeat review. Both databases stopped. This predates
the retained review and supplies no installed teardown approval.

## Qualified plan binding on 25 December

At `94316e0de` the [isolated Linux job](https://github.com/Shapehost/shapebox/actions/runs/51686707117/job/159774943325)
reported 32 distinct custody passes. The paired fixture refused both
plans after administrator demotion and verified the service plan again
after the fixture restored the administrator. This run predates the
retained reviewer cases below.

The [portable reviewer](../../../internal/nodeteardown/inventory_paired_revalidation_test.go)
refused a reply signed with the trusted key and fresh nonce after a
single change to the plan digest, signature digest, plan file, intent,
completion, DATA identity, request, graph or response key. All six
selected tests passed with race detection and shuffling. Removing each
of the seventeen response results or the review window pass from the
actual log caused the runner checks to fail. Linux AMD64 integration
compilation and vet passed for node teardown. Hosted retained review
and installed pre-apply verification remain open.

## Rollback unit read errors on 24 December

The [backup form fixture](../../../internal/serviceinstall/upgrade_backup_forms_linux_test.go)
now returns matching service values and an error on the fourth read.
It requires refusal with no backup forms after four unit reads and
three cgroup reads. The Linux runner requires an explicit pass.

After integration the runner recognized 174 distinct required passes
in a synthetic log. It rejected each of six skipped observations after
file confirmation and each of five skipped forward helper cases.
The isolated entry runner rejected all four simulated
skips. The macOS service suite passed. The Linux AMD64 integration
binary included the entry test and both vet configurations passed.
The new Linux cases still need hosted execution. Installed service
ownership and recovery remain open.

## Final rollback file comparison on 25 December

The [rollback reviewer](../../../internal/serviceinstall/upgrade_rollback_services_linux.go)
now repeats file confirmation after the fourth service sample. The
[fixture](../../../internal/serviceinstall/upgrade_backup_forms_linux_test.go)
includes a preflight rewrite during the fourth cgroup read alongside
a backup replacement and helper unit rewrite. Each requires a refusal
after four unit and four cgroup reads.

The merged service runner recognized 186 distinct required passes in
synthetic output, including 46 rollback subtests. It rejected each of
the nine skipped cases after file confirmation. The macOS service suite
passed. The Linux AMD64 integration binary contained the backup forms
and isolated entry tests. Both Linux vet configurations passed. Hosted
Linux execution and installed rollback qualification remain open.

## Replacement event stream and ticket shutdown on 24 December

The [dashboard replay](../../../internal/httpapi/testdata/operation_dashboard_replay.mjs)
now waits for revision zero and one received frame on the replacement
stream. A notification and snapshot left by the rejected stream can no
longer satisfy that wait. Chromium 151.0.7922.34 passed both dashboard
and native EventSource replay through revisions 0, 1 and 2 and confirmed
terminal state by GET. Both browser tests required the same session
cookie on both streams and on the lookup after reconnect. The dashboard
test also checked the returned project, operation, status and revision
before accepting the rendered result.

The relay returned 404 when shutdown interrupted bootstrap ticket,
creation and revocation uploads. Seven HTTP tests, proof observation
and the TLS handshake test passed with race detection. Integration
vet passed for all three packages. PostgreSQL 16.16 stopped cleanly.
These loopback runs used replacement handlers in one process. Public
gateway qualification and installed failover remain open.

## Preview replay and TLS cancellation on 25 December

The [TLS fixture](../../../internal/previeworigin/customer_tls_test.go)
cancelled the context during the final validity check after a successful
binding lookup. Selection, certificate retrieval, connection verification
and request admission all refused. The two TLS callbacks each had to
repeat the lookup after successful configuration selection. The preview
origin package passed with race detection and shuffling.

Both HTTP management cases checked the revoke response against the
persisted row, including the customer dashboard origin and host-only
cookie path. Shutdown during upload and customer proof observation
passed. The native EventSource and dashboard replay tests passed in
loopback Chromium with race detection and PostgreSQL 16.16. Both
temporary database runs stopped cleanly. The tests used simulated
origins and replacement handlers in one process. Public routing and
installed failover remain open.

## Reloading reconciled customer records on 24 December

The seeded schema and fenced archive both required a new operator
challenge when [reloading the record](../../../internal/machines/preview_customer_authority_integration_test.go).
Each rejected a lower withdrawal floor, replay, unavailability,
cancellation and a valid signed approval returned with a delivery
error. No failed reload exposed a preview.

The restore runner now requires all ten reload results. It rejected
each of 57 individual omissions in synthetic output. This checks the
runner separately from the hosted takeover drill.

Eleven machines tests, one HTTP management test and five teardown
tests passed under the race detector. No target database remained
and both PostgreSQL 16.16 clusters stopped. Linux AMD64 integration
builds for machines and teardown passed, along with integration vet
for both packages and HTTP. The joint runner rejected each of 23
single omissions in synthetic output. Hosted execution of the new
retained history assertions remains open. These checks do not authorize
installed teardown or changes to retained archives.

## Rechecking retained inputs on 25 December

Both seeded and archive restore tests rechecked the loaded customer
record with a fresh operator challenge. After withdrawal the same
record failed locally without another operator call. Changing file or
directory permissions during approval blocked loading until private
permissions were restored and approval repeated. Eight selected tests
passed under race detection on two PostgreSQL 16.16 clusters. No
temporary databases or roles remained and both clusters stopped.

The [issuer input test](../../../internal/machines/teardown_inventory_issuer_input_test.go)
refused a signed timeout and the prior signature at the second lookup.
The joint runner required 47 issuer and custody passes. Removing each
result separately caused refusal. Linux AMD64 integration compilation
and vet passed for machines and node teardown.

The Linux fixture now checks changed installation intent and completion
independently when DATA is reused. Each reopened refusal adds one
baseline build and drain under the lock without contacting the authority.
The expected totals are fourteen builds and twenty-two drains. Hosted
execution and verification on an installed node remain open.

## Customer browser and restored approval integration on 24 December

Chromium 151.0.7922.34 posted the panel's exact ticket, kept the
dashboard cookie off the preview request and received the host-only
preview cookie. The [browser fixture](../../../internal/httpapi/testdata/customer_preview.mjs)
used the existing route key and a simulated guest page. It did not
exercise creation of a new route from the dashboard.

The gateway now rejects certificate lookup and connection verification
after shutdown. Six [callback cases](../../../internal/previewgateway/customer_handshake_test.go)
passed under the race detector. Both callbacks succeeded while live,
skipped the operator after shutdown and discarded a successful result
when shutdown occurred during the call. The browser and five other HTTP
tests passed again alongside the operator, file, handshake limit and
TLS tests. The loopback server and database stopped.

Six HTTP tests, customer operator and approval restore tests, gateway
handshake limits and TLS handshakes all passed with race detection.
Integration vet passed for all four packages. The disposable loopback
PostgreSQL 16.16 server stopped. Public DNS and deployed trust remain open.

## Loaded customer publication on 25 December

Both seeded and archive restore cases called the publication check
directly. A cancelled call made no operator request. A live call
required a distinct challenge. After withdrawal the loaded assignment
failed without contacting the operator. The Unix client also refused
a signed frame with the wrong protocol prefix and a complete frame
written before cancellation while the socket remained open.

Seven selected machines tests passed under race detection against
two PostgreSQL 16.16 clusters. No temporary database or role remained.
Five HTTP tests passed including loopback Chromium replay and TLS
handshake checks. Five gateway and TLS tests passed with race detection
and shuffling. Integration vet passed for all four packages. The
database servers stopped. This browser used the existing route and
a simulated guest page. Idle monitoring, public routing and installed
shutdown still require separate evidence.

## Fresh preview admission from Chromium on 24 December

The [browser driver](../../../internal/httpapi/testdata/customer_preview.mjs)
now runs fresh creation and replay separately. The fresh run leaves
the request key to the shipped dashboard. The stored key matched the
key from the browser's POST body. Replay submitted the original fixture
key. PostgreSQL showed one bound
route with the host derived from that key, one consumed ticket and one
released attachment. The simulated node observed one discovery. Both
cases checked the exact submitted ticket and delivered the guest page
through the loopback relay in Chromium 151.0.7922.34.

All eight selected HTTP tests and four gateway tests passed with race
detection. Separate HTTP clients verified interruption during listener
cancellation, SQL withdrawal and operator withdrawal. Integration vet
passed for HTTP, machines and gateway. PostgreSQL 16.16 stopped.
The node and guest were simulated. Public DNS, trusted deployment TLS
and installed withdrawal during guest traffic remain open.

## Recovery integration and cancellation consistency on 24 December

At `2641c840a`, the [recovery catalog](../../../internal/machines/snapshot_recovery.go)
withheld restore on an unexpected cancellation. A release receipt from
another cancellation operation could neither enable deletion nor create
a tombstone. The remote reservation remained charged. Seventeen machine
tests and six HTTP tests passed with race detection on PostgreSQL 16.16.
A separate two-cluster run passed sixteen tests including ten reload
subcases across seeded and restored approval histories. No restore target
database remained. Both clusters stopped.

The command refused duplicate and empty customer inputs. The offline
DNS comparison refused an extra ownership TXT record even with a
matching inventory digest. Command startup, CLI diagnostics, certificate
windows and TLS handshakes passed. Before the cancellation and flag
changes, the merged browser fixture passed fresh and replay admission
in Chromium 151.0.7922.34 on loopback. Separate clients exercised all
three stream interruptions. Public exposure remains untested.

The snapshot restart test failed on macOS because journal access needs
Linux `openat2`. The Linux AMD64 test binary contains
`TestSnapshotRestartRotatesTwoFailedCaptures`. Execution on Linux is
still required. The offline handoff regression, five handoff tests and
ten Android capture tests passed. The sealed M5 handoff and automated
recovery remain suspended.

The [Linux inventory job for the publisher](https://github.com/Shapehost/shapebox/actions/runs/51641034958/job/159623513503)
at `b88c88354` passed six joint fixtures, both ordinary subcases and both
stop tests. Both servers stopped. This separate run does not establish
independent installed custody or authorize teardown.

## Publisher and response coverage on 24 December

In the earlier run, four identity and worker tests and six machine tests
passed without skips using the [joint runner](../../../scripts/lab/teardown-joint-test.sh)
with its six isolated Linux fixtures excluded. PostgreSQL 16.16 stopped.
The runner accepted a complete synthetic result and failed each of
fifteen individual skips across seven qualified responses, five
publisher and review tests, installation separation and two qualification
history checks. Hosted execution of the expanded runner remains open.

After integration the runner passed five reviewer and worker tests,
four custody tests and six publisher and review tests with race
detection. These included the eighth qualified response case, a
signed reply with a timeout. The installation separation check and
both qualification history checks passed. The six isolated Linux
fixtures still require hosted execution.

The combined branch also passed the customer command and publication
tests, fresh and replayed Chromium admission, project isolation, three
publication cancellation tests, four gateway and TLS tests and twelve
CLI checks. Integration vet passed for both commands, HTTP and the
gateway. The disposable PostgreSQL servers stopped. These loopback
checks leave public deployment and installed recovery open.

## Restored access, cancellation and ownership on 24 December

The [hosted separate-cluster job](https://github.com/Shapehost/shapebox/actions/runs/51653058300/job/159663614892)
at `5d79d5f12` recorded 45 passes. These included interrupted restore,
takeover with unchanged node identities and both approval restore
paths. No target database remained and both servers stopped. This
revision predates the route, access and approval reload checks.

The later [access restore fixture](../../../internal/machines/preview_customer_route_restore_integration_test.go)
read the ready route before backup. After restore, the copied session
and a fresh login for the same operator received no route from read or
revoke. Neither reached the operator. The route row remained unchanged
and the unused ticket stayed live. Both restore tests, the management
recheck and the two-administrator test passed on PostgreSQL 16.16.
Both clusters stopped and no restored target database remained.

The export verifier rejected twelve additional inventories signed
again by both reviewers. These covered incomplete deletion or release,
duplicate machines or operations and missing identity or receipt
fields. All 19 required approval subcases passed. Five issuer and
handoff tests passed. No retained archive was used.

A dispatched pending publication with an unexpected cancellation row
now withholds Cancel. A direct request returns a conflict and leaves
the operation, transfer reference and reservations intact. The foreign
key in migration 0023 requires an existing dispatch for that row. Nine
cancellation tests passed, including normal undispatched cancellation.
The writer inventory now names the private revocation function used by
both reviewed and legacy undo. Both transfer inventories and five
retention and audit tests passed. The local Go tests ran with race
detection and integration vet passed for machines and migrations.

## Snapshot progress and interrupted staging on 24 December

The [independent source test](../../../internal/machines/snapshot_integration_test.go)
completed the second capture while the first remained pending. Repeating
the exact result after a simulated lost reply returned the same receipt.
Polling without exclusions returned the first command with its original
digest and authorization remained available. Each snapshot retained its
own 256 MiB reservation. Five machine tests passed with race detection.

The [recovery browser fixture](../../../scripts/lab/snapshot_recovery_browser.mjs)
verified the disabled Restore controls and exact initramfs prerequisite
on desktop and mobile for a ready snapshot and released publication.
Delete stayed available on the snapshot. No restore operations or
references appeared and both reservations remained charged. The
separate API refusal, seed and private handoff checks passed, as did
ten Node tests. The browser runner confirmed schema and credential
cleanup. PostgreSQL 16.16 stopped after each run.

The [Linux runner](../../../scripts/ci/interruption-tests.sh) rejected
each of 51 simulated skips. Linux AMD64 cross-compilation and vet passed
for the node client and host runtime. Workflow lint passed with ShellCheck
disabled. The partial copy test covers cancellation after the first
MiB of the kernel, initrd, VMM and jailer. Execution of those Linux
tests is pending. Installed L04 cancellation and cleanup, L02 restore
admission and the L02 and L09 queue drills remain open.

## Identity installation and generation accounting on 24 December

At `9cde24c21` the node client waits for file and directory sync before
publishing a replacement identity. An interrupted rotation keeps the
validated reply for local retry in the running process. Recovery requires
an exact redemption replay. The [Linux fixture](../../../internal/nodeclient/identity_install_linux_test.go)
covers each barrier on retry and reopen, including checks for premature
acknowledgement and changes to qualification state. Linux AMD64 compilation
and vet passed for the client and agent. The updated CI runner rejected
each of 52 simulated node client skips and 11 host runtime skips.
Linux execution and installed interruption evidence remain pending for CKP-17.

At `b9094435e` the running helper digest counts partial reads and reboot
preparation uses the measured callback. At `5e88f94e6` the publication
fixture checks credential replacement and reopening the same destination.
Five host runtime, fifteen local helper and three publication configuration
tests passed with race detection. Linux AMD64 compilation and vet passed.
SNP-16 still needs workload measurements. SNP-18 still needs installed
rotation and provider evidence.

## Customer replay and forward upgrade expiry on 24 December

At `3137a985a` Chromium 151.0.7922.34 passed both
[customer browser scenarios](../../../internal/httpapi/preview_customer_browser_integration_test.go)
with Go race detection and PostgreSQL 16.16. The submitted key matched
the only stored route for that machine and project. Replay kept the
original route ID. Each case recorded one discovery, one consumed ticket
and one released attachment. The loopback database stopped after the run.
L17 still requires public DNS, trusted TLS and installed gateway evidence.

At `0f1df7da1` the [forward binding](../../../internal/serviceinstall/upgrade_freeze_binding_linux.go)
checks authority again after the freeze wait and before the post-thaw
workspace scan. The shared controller checks it again before inventory,
helper and host probes and each nested drain. Expiry leaves the separate
ownership and thaw checks in effect. Linux AMD64 compilation and vet
passed. Synthetic pass lines exercised 180 distinct requirements in the
[service runner](../../../scripts/ci/service-lock-tests.sh). It rejected
each of seven simulated skips covering expiry and refusal. Execution of
the new Linux fixtures and installed S08 interruption tests remains open.

## Paired service review and administrator status on 24 December

The [isolated Linux job](https://github.com/Shapehost/shapebox/actions/runs/51658315985/job/159681050515)
passed on `20fa88d5e`. Its [runner](../../../scripts/lab/teardown-joint-test.sh)
required six worker frame checks and fourteen completion cases. The log
confirmed a fresh service identity plan after the previous selector was
refused. Ordinary, paired, warm and four-owner inventory passed, as did
both enrolled handoffs, the qualified client and the separate stop checks.
The log tail was truncated. The frame and completion counts come from
the required pass checks in that revision.

All four account disablement cases passed on PostgreSQL 16.16 with
race detection before and after the per-case cleanup added in `f5e0a0881`. Disabling either administrator before signing or
before sending the reply withheld the response. Issuer recovery also
failed while the account was disabled. After reactivation, a fresh
challenge produced a verified signature. The fixture kept the same plan,
export and roles. Both disposable database runs stopped. Installed
revalidation under the original DATA lock and teardown remain open.

## Terminal expiry, upload interruption and outbox recovery on 24 December

At `379b10c2d` both [terminal gateway tests](../../../internal/httpapi/terminal_revocation_integration_test.go)
passed with race detection on PostgreSQL 16.16. Aging only the terminal
during a dispatched read, input or resize closed the socket with
`session_ended` before any output or acknowledgement. Login still worked,
a new ticket returned 409 and there was no second dispatch. This accelerated
case leaves the one-hour browser drill open for S18.

At `104c8fee7` the [split-role round trip](../../../internal/cprecovery/role_split_restore_integration_test.go)
passed twice with race detection. A synthetic older revision had the later
timestamp. Pruning removed only that revision. The restored runtime role
read the same command, both transitions and the latest runtime event.
Admission and first-transition replay created no new events. A further
prune removed zero rows. The focused runner confirmed database and role
cleanup. This covers outbox retention for S36 with synthetic observations.

At `2bdd81fc6` the [upload test](../../../internal/guestfilestream/recovery_process_linux_test.go)
compiled for Linux AMD64 and passed vet. The runner rejected each of four
simulated skips. Execution on Linux, installed transfer recovery and
power loss remain unverified. A process exit preserves kernel state.

## Inventory pagination, collection pages and DATA lock review on 24 December

At `6a50d3c18` the dashboard and CLI check every machine identifier
against the API grammar. A null cursor fails the page. Omission and the
empty string still end pagination. All 82 dashboard asset tests and
three CLI inventory tests passed. The CLI ran under the race detector.

At `6c1ca5379` the collector checks each page before requesting another.
The [assembly tests](../../../internal/machines/publication_collection_scale_test.go)
passed under the race detector, including an empty first page with later
protectors, a cross-page duplicate and the valid empty plan. The node
client fixture requires Linux openat2 and could not run on macOS.

At `4f4a8ccaf` the [lock check](../../../internal/fsidentity/flock_linux.go)
reads the exclusive flock from the borrowed descriptor. The installer
and retained review still acquire their initial locks. Inventory checks
cannot acquire a missing lock or upgrade a shared one. Host runtime
checks before the walk and before returning a successful graph. These
observations cannot establish continuous custody between checks.

Linux AMD64 compilation and vet passed for fsidentity, hostruntime,
nodeteardown and nodeclient. The runner rejected each of 53 simulated
node client skips and 12 host runtime skips. Linux execution and
installed review remain pending. INS-46 stays open.

## Reusing a machine or installation on 24 December

At `beac378ce` the [route restore test](../../../internal/machines/preview_customer_route_restore_integration_test.go)
checked the original request key and a new key against backups taken
before and after withdrawal. The copied session failed authorization.
The fresh session encountered a conflict with the independent generation
floor or the restored withdrawal. All eight refusals left the original
route as the only row for the machine and made no operator request.
The race test passed on separate PostgreSQL 16 clusters. Both stopped
after the target database and temporary roles were removed.

At `6de69385d` the [paired review fixture](../../../internal/nodeteardown/joint_fresh_linux_test.go)
keeps the same DATA identity and installation plan while changing only
the expected intent or completion digest. Initial and reopened review
must refuse each change before contacting the authority. Each reopened
case adds one baseline build and drain check under the held lock. The
fixture now expects 14 builds and 22 drain checks. Linux AMD64 integration
compilation and vet passed. Hosted execution and independent review of
each retained installation remain outstanding.

## Rollback, retention and operator inventory on 24 December

At `00295c337` the [rollback review](../../../internal/serviceinstall/upgrade_rollback_services_linux.go)
compares the pinned file stamps and contents again after the fourth
service observation. Replacing a backup or rewriting a live unit during
that read must withhold the result. Linux AMD64 compilation and vet
passed. The runner rejected each of eight simulated skips during this
last observation. Hosted execution and installed service control remain
open. Sampling cannot exclude changes between observations.

At `2b6681f21` the [backup scheduler](../../../internal/cprecovery/schedule.go)
checks exact directory modes. It checks the root before ranking, removal
and status publication. Eleven focused tests passed under the race
detector, including read-only and sticky directories. The wider run
could not create the one to five GiB sparse files in four subtests of
`TestRetentionNeverDeletesNewestVerified`. Those cases still require CI.

At `0f13f53d8` and `f98697509` the [operator inventory](../../operator/nodes.md#inventory)
uses bytewise ID order. The CLI package passed under the race detector
and all 84 dashboard tests passed. PostgreSQL 16.16 with the
`en_US.UTF-8` locale passed both the four-page mixed-case test and the
2,503-node test under the race detector. The disposable cluster stopped.
These tests cover pagination correctness. Query cost on installations
whose indexes use a different collation remains unmeasured.

## Replacement during retention and expiry during restore on 24 December

At `74efa854c` both [release readers](../../signed-release-archives.md)
reject an explicit null or empty SPDX subject list. Omission and one
matching package remain valid. The shuffled release package passed.
Independent signing custody and release review remain open.

At `8631a4f50` the [restore authority](../../../internal/machines/publication_restore_authority.go)
rechecks target authentication and readiness after waiting for locks.
On PostgreSQL 16.16 the staging hold test observed a blocked grant,
waited for the database to report heartbeat expiry and rolled back the
release. No signed grant escaped. Both charges remained held and a fresh
heartbeat allowed retry with the source offline. Commit and rollback
controls passed. Five further tests covered revocation and drift, grant
commit, abort charges, placement and reboot fencing. All six tests ran
under the race detector. Both disposable clusters stopped. Installed
cross-host recovery still needs separate evidence.

Before `a72a2798e` two [retention tests](../../../internal/cprecovery/schedule_test.go)
reproduced removal of a replacement file and a replacement directory.
After the change both replacements survived and the next deletion was
deferred. Fourteen focused tests passed under the race detector, including
cleanup of an incomplete entry with four files. The checks still depend
on exclusive access between observations.

At `ed86144c8` the [Linux runner](../../../scripts/ci/interruption-tests.sh)
requires 11 individual passes. Each simulated skip failed the runner.
The four large sparse-file cases still await hosted execution on this
revision.

## Campaign retries, Android inputs and assignment plans on 24 December

At `c9dc0323b` all 19 LW18 campaign tests passed. A repeat on the same
host and configuration in a campaign with an undiagnosed failure remains
blocked even if the retry omits its reference or names a diagnosed row.

At `bbbb922bf` four focused Android tests passed without skips after the
final viewer ordinal and count checks. The shuffled package race run
passed before that tightening. Live and archived report checks used
simulated inputs. Installed M0-10 and M6-04 evidence remains outstanding.

At `9f8f0c008` the assignment plan, inventory revalidation and handoff
issuer snapshot cases passed with PostgreSQL 16.16 under race detection
and shuffle. Tests rejected substituted installation pins, workspace
changes, missing or lost custody and administrator demotion at the last
read. Proof race tests and vet passed. The disposable cluster stopped.
The [issuer design](../../design/teardown-freshness.md) still requires a
production custodian and locked node verification. No apply was attempted.

At `5ea3b0188` the [hosted unit job](https://github.com/Shapehost/shapebox/actions/runs/51664633372/job/159701970066)
recorded 177 distinct required passes across 12 top-level tests and 165
subtests, including 31 freezer pin, 31 control and 19 binding checks.
The [isolated Linux job](https://github.com/Shapehost/shapebox/actions/runs/51664633369/job/159701969398)
showed TestTeardownJointPairedInventory passing. Its earlier rollback
output was truncated. The workflow required the TestRollbackEntryUnavailable
pass marker before running joint inventory, so that evidence is indirect.
Installed S08 remains open.

## Locked ordinary history confirmation on 24 December

At `841cb0900` the portable node suite passed 24 top-level tests under
race detection and shuffle. Ordinary and mixed reviews challenged the
plan on all three walks. A plain response, a replay and inconsistent
custody failed. At `b9b5cc057` the private Linux reviewer compares the
original installation and encoded plan before the first challenge, then
the full [assignment commitment](../../design/teardown-freshness.md)
after the final checkpoint. It returns no applicable plan.

At `2aeb6dfd6` the two Linux integration binaries cross-compiled for
AMD64. Integration vet passed for machines, hostruntime and nodeteardown.
PostgreSQL 16.16 passed the ordinary and mixed node bridge tests, issuer
snapshot and revalidation under race detection and shuffle, including
the assignment plan subtest. The disposable cluster stopped.

The [joint runner](../../../scripts/lab/teardown-joint-test.sh) refused
each simulated issuer skip and either missing confirmation marker.
Its ordinary fixture now places DATA under the private /var/lib mount
and the installation file under /root. The fixture retains the baseline
in memory. The complete Linux exchange still awaits hosted execution.
Production custody, installed confirmation and INS-46 remain open.
No retained history was modified.

## Assignment replies and runtime replay on 24 December

At `d0c6cd107` both [node bridge tests](../../../internal/machines/teardown_inventory_bridge_integration_test.go)
passed with PostgreSQL 16.16 under race detection and shuffle alongside
the issuer snapshot and revalidation tests. Each history passed three
plan challenges with twelve custody reads. Changing the final read or
returning a valid plain signature for the final challenge stopped review
after two witness calls and two walks, before the rebuild. The joint
runner rejected each of eight simulated skips. Integration vet passed.
The issuer used real database state. Custody and workspace digests were
fixtures. The Linux exchange and installed confirmation remain open.

At `bc2b56df4` a temporary source-only Go test used the stopped snapshot
fixture on PostgreSQL 16.16 under race detection. It pruned one runtime
notification, replayed both original reports and rejected both modified
reports without changing the saved history. The disposable databases
stopped. The [restore runner](../../../scripts/ci/restore-tests.sh)
passed shell syntax checking. Fenced and takeover replay on restored
databases still need hosted evidence.

## Runtime replay after source removal and release metadata on 24 December

At `26e5bb925` the [runtime replay test](../../../internal/machines/runtime_replay_restore_integration_test.go)
passed under the race detector on two independent PostgreSQL 16.16
clusters, including a run through the restore runner’s case selector.
The first attempt failed preflight because the target URL supplied a port
parameter. Separate socket directories at the default port passed.

After pruning the running notification and dropping the source schema,
takeover returned the original running and stopped receipts. It rejected
both altered reports. Fenced restore refused both original reports from
the retired identity. Both targets retained the stopped revision and
unchanged report and event history. No test schemas or target databases
remained and both servers stopped. This covers the store and a database
backup. It leaves the publication drill, mutual TLS and installed
recovery open.

At `73dadf611` all 16 extraction checker tests and four focused CLI tests
passed. They cover receipt bytes, metadata without an archive and minimum
epoch handling. The [Linux rehearsal](../../../scripts/ci/release-roundtrip.sh)
now requires a separate nine-document receipt, floor refusals and rejection
of a changed notice. Execution against the built Linux companion still
requires hosted CI. These tests confer no release authority.

## Hosted routes and recovery on 24 December

For PR #1253 at `b9943abea` the [restore job](https://github.com/Shapehost/shapebox/actions/runs/51670146096/job/159720256932)
recorded 53 distinct passes across ten tests and 43 subtests. The log
included independent cluster verification, the customer route fence,
split roles, scheduled takeover and startup after source removal.
Restored floors 1, 0, 1 produced 1, 0, 1 warnings at compiled epoch zero.
The source ticket and certificate were refused and fresh enrollment
and heartbeat succeeded. Cleanup found no remaining restore targets,
temporary source databases or test roles. Both servers stopped.

The [Linux archive job](https://github.com/Shapehost/shapebox/actions/runs/51670146053/job/159720257358)
reported the PR merge revision `ac0859a64`, 18 files, five programs,
24 modules and the verify and extract receipts. This revision predates
the separate metadata receipt check. Neither job qualifies a deployment.

## Publisher keys, operator approvals and retained records on 24 December

At `edc912902` 22 mocked and real OpenSSL bootstrap tests passed, including
CRLF and refusal of multiple publisher keys. Nineteen release helper tests
passed. The active helper digest changed. Historical receipts remain
unchanged. Independent publisher custody still requires owner evidence.

At `e8ad100fa` all 21 [responder cases](../../../internal/machines/preview_customer_operator_reply_test.go)
passed under the race detector. The client and publication tests passed
as well. The command, review, flag and handshake tests passed with
PostgreSQL 16.16 and the race detector. The server stopped. The listener
used local fixtures. Live DNS and deployed gateway checks remain open.

At `454ec1b80` the proof package passed under race detection, including
the assignment record round trip and substitution checks. The Linux
reviewer and joint fixture cross-compiled for AMD64 and integration vet
passed. The two-lock file comparison, incorrect digest and identical
file replacement cases still need hosted Linux execution. No installed
review or teardown was performed.

## Customer preview operator and request identity on 24 December

At `8876793e7` all 18 dashboard preview tests passed, including a
mismatched request key, retry and stale callback handling. The CLI
flag test passed under the race detector. On PostgreSQL 16.16 the
focused operator, publication, command, review, flag conflict and HTTP
handshake tests passed under race detection, including 21 responder
cases. The temporary server stopped. Linux AMD64 test binaries for
the CLI and machines compiled and vet passed. The [Linux job](../../../scripts/ci/preview-operator.sh)
still needs to run the real command with separate accounts. Installed
custody, browser, DNS and gateway evidence remain open.

For `b9943abea` the [hosted unit job](https://github.com/Shapehost/shapebox/actions/runs/51670146053/job/159720257729)
reported 177 distinct service passes, including 12 top-level tests
and 165 subtests. The freezer counts were 31 pin, 31 control and
19 binding. This evidence predates the preview operator command.

## Customer preview withdrawal and replacement on 24 December

At `365e03d5a` the [scope test](../../../internal/machines/preview_customer_authority_test.go)
and approval encoding test passed under the race detector. Each of six
individual scope changes invalidated an otherwise signed approval.
The focused machines run passed all nine selected tests, including
withdrawal and rechecks for ticket, attachment, discovery, route issue
and wake. The HTTP handshake passed. These runs used the race detector
and a disposable PostgreSQL 16.16 instance, which stopped afterwards.

The Linux AMD64 machines test binary compiled and vet passed. The
[operator runner](../../../scripts/ci/preview-operator.sh) accepted a
synthetic pass log and refused both missing and skipped withdrawal
results. Hosted execution must still verify that the replacement
approval fails against the old binding and restoring the old review
and pin cannot bypass the retained floor. Live deployment remains open.

## Enrollment, rollback floors and recovery receipts on 24 December

At `5530d7c8f` three focused teardown tests passed with PostgreSQL
16.16 and the race detector. Changing only enrollment invalidated
the other review's [assignment record and response](../../../internal/machines/teardown_inventory_approval_integration_test.go)
in both directions. The plan fields, successor and nonce stayed fixed.
The successor and workspace inputs were synthetic. During the fourth
custody read, demoting either administrator or restoring a reservation
prevented release after signing. The same plan passed again after
restoring the fixture state. The server stopped. This work grants
no installed teardown authority.

The local service suite and two race-enabled receipt substitution tests
passed. The Linux AMD64 integration binaries included the scheduled
startup and rollback comparison tests. Integration vet and shell
syntax passed. With synthetic logs the service runner required 188
distinct passes on this branch and rejected each of six skipped
rollback floor cases. The scheduled and sealed restore selectors
expanded to 14 required names. Execution of those Linux cases,
including five [real startup refusals](../../../internal/cprecovery/scheduled_startup_integration_test.go),
remains pending. Installed rollback and disaster recovery remain open.

## Complete backup comparison table and startup refusal on 24 December

Integrating `b9943abea` with `6e957cb92` brought the service runner to
197 required passes. At `d23eabb58` the [runner](../../../scripts/ci/service-lock-tests.sh)
also requires the other 39 backup comparison cases. All 71 names
matched the Go table. A synthetic log produced 236 distinct passes
across 12 top-level tests and 224 subtests. Replacing each backup
comparison with a skip in turn failed with the correct missing name.
The larger set still needs hosted Linux execution.

Two race-enabled receipt tests passed. The [startup dial check](../../../cmd/control-plane/restore_pin_startup_test.go)
observed zero attempts with a missing receipt, one with the original,
zero after substitution and one after updating the pin. A temporary
Go test overlay ran the built control plane with the missing and
substituted synthetic receipts. Both invocations exited with status 1
and the exact receipt diagnostic. This did not exercise a restored
database or the two-cluster schedule.

## Issuer record and installer refusal on 25 December

At `ce04bb207` the [issuer comparison](../../../internal/machines/teardown_inventory_revalidation_integration_test.go)
passed all five held-record cases with PostgreSQL 16.16 and the race
detector. Neither a stale record nor a mismatched request reached a
witness. Identical replacement at witness four stopped signing. At
witness eight one signature existed but the caller received no result.
The unchanged control returned a verified signature. The two-admin
and issuer snapshot tests passed and the temporary database stopped.
The joint Linux fixture still needs to exercise its separate issuer
copy. Durable issuer recovery and installed custody remain open.

At `bb5fcc36e` the macOS service suite passed. The Linux AMD64 build
included the [upgrade journal refusal cases](../../../internal/serviceinstall/install_lock_linux_test.go).
The machines integration binary compiled. Linux vet passed for both
integration packages and the ordinary service package. Both runner
scripts passed syntax checks. The service runner recognized 244
distinct synthetic passes across 13 tests and 231 subtests. It
refused each of seven simulated journal skips. Linux execution and
installed replay verification remain open. No retained archive was
opened or changed.

## Assignment issuer restart on 25 December

Six shuffled race-enabled tests passed without skips on macOS with
PostgreSQL 16.16. The [supervisor](../../../internal/machines/teardown_inventory_assignment_process_integration_test.go)
started two fresh processes against one committed export. Each used
separate owner and reader logins, eight witness challenges, four scope
reads and one signature. The first response failed verification for
the second nonce. All eight restart cases passed, including replacement
before signing and before disclosure. The temporary server stopped.
Linux AMD64 integration compilation, vet and joint runner syntax
checks passed. The supervisor simulated witness and scope services.
Joint Linux execution of this change, durable trust provisioning and
installed review remain open. No archive or teardown authority changed.

For the earlier revision `c7623e553`, the [isolated Linux job](https://github.com/Shapehost/shapebox/actions/runs/51675308825/job/159737303012)
passed with the rollback entry test required by its runner. The
[unit job](https://github.com/Shapehost/shapebox/actions/runs/51675308691/job/159737302855)
reported 177 distinct service passes across 12 tests and 165 subtests.
These results cover that revision only. The separate PostgreSQL
integration job for other packages failed on its first attempt.
Its available log tail did not identify a failing test.

## Assignment anchor recovery on 25 December

Seven shuffled race-enabled tests passed without skips on PostgreSQL
16.16. Both fresh issuers read the [anchor](../../design/teardown-freshness.md#assignment-anchor-recovery)
from a private file. Only its path and digest crossed the provisioning
pipe for that record. The original signed export and plan each had
a separate directory. A stale digest failed before witness contact.
Replacing the anchor with identical bytes at witness four prevented
signing. Replacement at witness eight withheld the signed response.

The joint runner accepted the recorded restart results and refused
each individual omission of the eleven cases and the recovery marker.
The database stopped. Linux AMD64 integration compilation, vet and
runner syntax checks passed. The full isolated Linux run and installed
custody remain open. No retained archive was accessed.

## Exclusive assignment publication on 25 December

Eight shuffled race-enabled tests passed without skips on macOS with
PostgreSQL 16.16. Eleven destination cases covered collisions, changed
permissions, links, cancellation, parent substitution and altered files.
The [process fixture](../../../internal/machines/teardown_inventory_assignment_process_integration_test.go)
refused a shared parent and an occupied anchor path before writing.
Cancellation after the second create preserved the original export
and empty plan. The issuer returned no digest and created no anchor.
On fresh paths all three files matched the expected bytes. Reuse
failed and two fresh processes verified one committed export.

Linux AMD64 integration compilation, vet and joint runner syntax
checks passed. The PostgreSQL fixture stopped. Installed execution,
power loss testing and independent retention of the digest remain
open. No retained archive was accessed.

## Trust staging during service review on 25 December

The [directory test](../../../internal/nodeclient/trust_stage_lock_test.go)
and journal hook guard passed under the race detector on macOS.
Shared and exclusive holders blocked the writer. Closing the writer
released its exclusive lock. The non-Linux journal implementation
refuses the state descriptor check before reaching trust staging.

Linux AMD64 test compilation and vet passed for nodeclient and
integration-tagged serviceinstall. The [Linux staging test](../../../internal/nodeclient/trust_stage_lock_linux_test.go)
requires unchanged files during contention and a successful retry.
The [rollback fixture](../../../internal/serviceinstall/upgrade_rollback_entry_linux_test.go)
requires contention at both issuer challenges and a missing CA error
after release. Linux execution and installed ownership remain open.

## Independent release inventory checks on 25 December

The [independent reader](../../../scripts/lab/release_source_notices.py)
now checks the SPDX subject before comparing Go dependencies and browser
ownership. The first regression run exposed 124 accepted mutations
across five binaries. All 71 release source tests passed after the
change, including conflicting descriptions, identifier reuse and a
second package claiming a binary name.

Seven focused Go release and builder tests passed. A temporary test
overlay saved the five SPDX documents from the builder's disposable
signed fixture after verified extraction. The independent subject
check accepted each one. The fixture used test inputs. Production
signing custody, public source review and downgrade protection
remain open.

## Teardown and trust staging coordination on 25 December

Three local checks passed for the trust command flags, configuration
lock and journal hook guard. Eight forwarding tests passed with the
race detector using simulated observations. Linux AMD64 integration
compilation and vet passed for nodeclient, nodeteardown and
serviceinstall. The service runner recognized 245 distinct synthetic
passes across 14 top-level tests and 231 subtests. It rejected a skip
in place of the required teardown configuration lock test.

The [Linux fixtures](../../../internal/nodeteardown/apply_linux_test.go)
still need hosted execution. Forwarding recovery on an installed
system, exclusive service control and authenticated teardown remain
open. No service, network configuration or retained archive changed
during these checks.

## Independent package URL checks on 25 December

S09 REL-11 remains open. The [Go comparison](../../../scripts/lab/release_source_go.py)
and [browser comparison](../../../scripts/lab/release_source_notices.py)
now reject missing or substituted package URLs even when the dependency
name, version and licence still match. The Go cases also cover duplicate
references, wrong categories and types, mixed-case paths and escaped
versions across all five programs.

All 74 Python release source tests and seven targeted Go release tests
passed. A temporary test overlay passed the five extracted signed fixture
documents from the Go builder to the independent subject and package URL
checks. All 14 dependency entries matched, including the four browser
entries in the control plane. Production release verification and
approval remain outstanding.

## Release source locations on 25 December

S09 REL-11 remains open. The [release comparison](../../signed-release-archives.md)
now checks program metadata, dependency download locations and the
noVNC archive and patch claims. All 77 Python release source tests
passed. The program and Go location checks accepted five signed fixture
documents extracted by the Go release test.

A separate temporary test used the Go producer with the vendored
browser files at `10a720640` and synthetic control-plane binary metadata.
The Python comparison accepted the generated notices, all four browser
licences and the SPDX document. The noVNC archive digest came from Git.
No upstream archive was fetched or production release verified.

## Assignment authority after issuer restart on 25 December

S04 INS-46 remains open. Six fresh issuer processes reopened the same
export and plan with distinct challenges on PostgreSQL 16.16. Two
baseline responses verified. After signing, separate changes to each
administrator and to the reservation each withheld the response.
A fresh response verified after restoration. The database contained
one export event.

Eight race-enabled integration tests passed without skips. The joint
runner accepted both new result lines and rejected each individual
omission. Linux AMD64 integration compilation and vet passed for
machines. The supervisor still supplied the signing key, scope,
witness and anchor digest. Installed custody and confirmation under
the original DATA lock remain open.

## Standalone forwarding lock identity on 25 December

S08 remains open. Standalone preparation and recovery now share the
[configuration descriptor checks](../../../internal/serviceinstall/forwarding_teardown_lock_linux.go)
used during teardown. The simulated writer refused loss before either
write. Eight portable forwarding tests passed with race detection.
Linux AMD64 integration compilation and vet passed for serviceinstall.
The rollback runner accepted a synthetic log with all five subtests
and refused each individual skip.

Hosted execution of the new directory replacement and incomplete
journal cases remains pending. Installed ownership, interruption and
recovery still require separate evidence. No host configuration or
network settings changed.

## Customer preview browser coverage on 25 December

The hosted Node job now requires the [Chromium fixture](../../../scripts/ci/customer-preview-browser.sh)
to pass fresh admission and replay. Both passed locally with Node
22.22.3, Playwright 1.62.1 and disposable PostgreSQL 16.16, including a
second run with CGO disabled. The server stopped after each run. The
runner rejected three individual skips and a failing process that
printed passing results. The Linux AMD64 test binary compiled with
static linkage. Hosted execution remains pending.

L17 remains open. The fixture used loopback TLS and simulated operator
approval. It exercised the shipped form and cookie isolation without
publishing DNS or exposing a service.

## Assignment digest custody across restarts on 25 December

S04 INS-46 remains open. A separate [custodian](../../../internal/machines/teardown_inventory_assignment_custodian_integration_test.go)
retained one published anchor digest in memory and answered 30 distinct
challenges. Each of six issuer processes checked a signed reply before
opening the anchor and at four scope lookups. The original authority
change cases still withheld all three responses after signing. The
database contained one export event.

Ten race-enabled tests passed without skips on PostgreSQL 16.16. The
joint runner accepted the custody authority log and rejected all 13
individual omissions. The portable authority and anchor tests also
passed with race detection. Linux AMD64 integration compilation and vet
passed for machines. The supervisor still supplied the trusted public
key and selectors. Durable custody and installed review remain open.

## Signed custody change after issuer signing on 25 December

S04 INS-46 remains open. The [custodian fixture](../../../internal/machines/teardown_inventory_assignment_custodian_integration_test.go)
changed only the anchor digest on challenge 30 of 35. Each issuer
independently verified five signed transport replies. The sixth issuer
observed eight witness responses and three scope responses, signed
once and refused before the fourth scope request. The seventh verified
the original record. The database still contained one export event.

Ten PostgreSQL 16.16 tests passed under race detection without skips.
Linux AMD64 integration compilation and vet passed for machines. The
processes used disposable records and a simulated supervisor. Durable
custody and installed verification remain open.

### Customer preview origin port on 25 December 2026

Both fresh admission and replay passed in loopback Chromium with
PostgreSQL 16.16. During replay the same dashboard hostname on port
9443 received 403 with no Location or Set-Cookie. The approved origin
then redeemed the identical form body. The recorder checked both body
digests in memory. Four gateway tests passed under race detection.
JavaScript syntax, Linux AMD64 HTTP integration compilation and vet
passed. DNS approval and the guest were simulated. Public L17 remains open.

## Browser withdrawal and hosted restore evidence on 25 December

In the [fresh browser case](../../../internal/httpapi/preview_customer_browser_integration_test.go)
Chromium sent its original cookie on a second navigation. SQL withdrawal
before gateway authorization produced a non-cacheable 409 without a
redirect, new cookie or second guest request. The route and session
were still live and the node remained connected. Six HTTP tests passed
under race detection with PostgreSQL 16.16, including fresh and replay
browser cases and all three stream interruption cases. Integration vet
passed. The guest and operator were fixtures. Public routing remains open.

The [separate-cluster restore job](https://github.com/Shapehost/shapebox/actions/runs/51690815469/job/159788516466)
on `ae0d84847` reported all 54 results required by that revision's
runner. This included split roles, scheduled startup and takeover,
customer route and access fencing and the full disaster recovery case.
No temporary databases or roles remained and both servers stopped.
This run predates the additional customer record reload assertions.

## Offline browser packages on 25 December

PR #1264 merged as `8e128dd4278543c2ade6931c96e0cae32364c23a`.
Both parents matched the reviewed base and head. The merge tree matched
the tested head `6b7e9d86c`. The [restore job](https://github.com/Shapehost/shapebox/actions/runs/51728198512/job/159910768771)
recorded 81 passes without skips across two PostgreSQL clusters using
an in-memory artifact backend. Both clusters stopped and the fixture left
no database or role behind. The [Linux inventory](https://github.com/Shapehost/shapebox/actions/runs/51728198502/job/159910768465)
recorded 479 passes without skips, including seven fresh assignment issuers.
The [browser job](https://github.com/Shapehost/shapebox/actions/runs/51728198458/job/159910768543)
covered fresh and replay paths in Chromium and ten snapshot adapter tests.

The [W1](../../runbooks/m3-loopback-origin.md) and
[cold navigation](../../runbooks/m3-cold-navigation.md) tables retain
the PR #1188 hashes as historical records. The new tables match ten W1
and eight cold source files at the verified merge. Two independent stages
of each package produced identical sets of nine files with no live
configuration. Installed drills, visual review and live object storage
verification remain open.

## Combined publication shutdown checks on 25 December

The [listener integration test](../../../internal/httpapi/preview_publication_integration_test.go)
passed under race detection against PostgreSQL 16.16. Database and operator
withdrawal reported approval loss. Scheduled expiry did not. The monitor
had exited when serving returned in all three cases. The
[cancellation test](../../../internal/httpapi/preview_publication_test.go)
passed three times with race detection. Close waited for an in-flight
check to return after parent cancellation without reporting approval loss.

Holding that check through another timer tick exposed a retry after
cancellation at `0256f73b4`. After the monitor checked the context on
receipt of the tick, recovery and cancellation passed 100 shuffled runs
with the race detector. Each cancellation run exercised 20 schedules.

The [restore workflow](../../../.github/workflows/restore.yml) now includes
snapshot and publication changes. A local path check matched tracked
files for each of the five added patterns. The disaster recovery test
passed with race detection on two independent PostgreSQL 16 clusters,
including reconciliation of restored publications with the artifact list.
The backend was in memory. Cleanup confirmed no temporary databases or
roles remained and stopped both servers. Hosted path selection and live
object storage still need separate verification.

The combined branch also passed the six HTTP tests above, including both
Chromium cases on loopback. Expanding the service runner produced 91
distinct rollback subtest names across service units (11), groups (8)
and backup forms (72). Linux execution remains a CI check. These fixtures
do not establish public routing or installed recovery.

## Operator stream deadline on 25 December

The [Linux CLI fixture](../../../internal/machines/preview_customer_operator_service_linux_test.go)
now keeps a complete challenge open through the command's two-second
deadline. It requires a silent refusal, exclusive review lock acquisition
and a signed reply to a new challenge under the unchanged review.
The [container runner](../../../scripts/ci/preview-operator.sh) requires
this case explicitly. Linux AMD64 compilation, vet and Bash syntax checks
passed. The responder unit test passed with race detection, including
its missing EOF case. The [Linux process test](https://github.com/Shapehost/shapebox/actions/runs/51734547025/job/159931052088)
at `22550687c` passed all ten operator cases including `missing_eof`
and `socket_group`. Live socket activation remains open.

## Assignment custody stream checks on 25 December

The [restart fixture](../../../internal/machines/teardown_inventory_assignment_custodian_integration_test.go)
used a fresh Unix connection for each of 35 challenges across seven
issuers. On PostgreSQL 16.16 the shuffled race run passed the bootstrap,
authority, socket and restart tests. The sixth issuer withheld its reply
after the custodian signed a different anchor. The seventh verified the
original record. All ten socket cases passed, including cancellation
during a partial reply and a complete reply held open through the
two-second limit. Integration vet passed. The runner rejected each
of ten individually omitted socket results.

This covered a disposable database and one in-memory custodian. Durable
custody across custodian restarts and installed review under the original
DATA lock remain open. No retained archive was opened or changed.

## Repeated deleted captures on 25 December

On `44c3e1c0e` the [owner comparison](../../../internal/hostruntime/deleted_snapshot_owners_test.go)
returned an owner for each of four contradictory histories. Each changed
one root or data digest or byte count for the same stopped start. The
history reader and owner comparison now require equal source disk
contents for repeated captures. The 17 owner subtests passed under race
detection. A later start with different contents still passed.

Linux AMD64 test compilation and vet passed. The workflow check rejected
nine individual omissions from synthetic pass output. Execution of the
[combined history fixture](../../../internal/hostruntime/deleted_snapshot_evidence_linux_test.go)
in a root-owned Linux workspace remains pending. These comparisons
do not establish installation ownership or permit teardown.

## Format 4 output independence on 25 December

On `8300a3fca` the [offline recheck](../../../scripts/lab/test_release_n_build.py)
accepted an archive shared by both builds through a hard link, a link
outside the build directories and an empty subdirectory. Those changes
and a matching symlink now refuse before either verifier runs. A relative
Mac Go path also refuses before planning or building.

The builder, extraction, received release, Android and installation
fixture suites passed 132 tests in total. The opt-in real two-build test
was skipped. No release was built or signed.

## Installed rollback agent review on 25 December

At `0cdc94b0a` the locked proposal checked target absence without
opening the installed agent. The [destination walk](../../../internal/serviceinstall/upgrade_destination_linux.go)
now verifies the installed size, digest and file identity across both
witness challenges. The new Linux cases cover a missing agent, wrong
bytes, a mismatched size, identical replacement and a late rewrite.

Five portable tests covering original installation, initial observation,
plan authority, interrupted replay and issuer review passed with race
detection and shuffling, including 101 subtests. Linux AMD64 test
compilation and vet passed. The runner rejected each of 16 individual
omissions in synthetic results. Root-only execution remains pending.
The review writes no upgrade intent and grants no apply authority.

## Elapsed upgrade review time on 25 December

With the issuer behavior from `af35efff3`, a one-second delay after the
second signature returned a checkpoint at grant expiry and below the
certificate margin when the proposal clock stayed fixed. Three clock
boundary cases also accepted expired authority. The
[issuer tests](../../../internal/serviceinstall/upgrade_issuer_next_test.go)
now require both late replies to return no checkpoint. The same delay
passes with adequate time remaining. Historical diagnosis still accepts
a certificate with exactly 30 minutes remaining at the original intent.

Nine portable tests with 183 subtests passed under race detection and
shuffling. Linux AMD64 compilation and vet passed. The root-only
interruption fixture still needs Linux execution. No grant was consumed.

## Independent DATA locks on 25 December

The [retained review fixture](../../../internal/nodeteardown/joint_fresh_linux_test.go)
now releases DATA after record creation. A separate descriptor must
obtain an exclusive lock between attempts. Six substitutions, a valid
comparison and an authority outage each require one new lock. Changed
decision bytes must fail without taking a lock. Creation and restoration
bring the expected total to ten locks, fourteen builds and 22 drain checks.

Linux AMD64 integration compilation and vet passed for node teardown.
The runner accepted the new log line and rejected its omission in a
synthetic check. Root-only execution remains pending. Installed review
still requires fresh authorization from both administrators for each
installation and unchanged history under DATA immediately before apply.

## Local history after reinstall on 25 December

The [reader](../../../internal/nodeteardown/retained_readback_linux.go)
takes independent plan and receipt digests and the original archive
identities. It reserves those inodes before reading either file. Under
the DATA lock it rebuilds a single same-boot observation, checks the
steps and archive inventory and compares journal stamps again. The
[fixture](../../../internal/nodeteardown/retained_witness_original_linux_test.go)
then reacquires DATA for the witness comparison. It watches the reused
identity, completion and ticket files and requires the second teardown
to remain blocked with the same digest.

Linux AMD64 test compilation and vet passed. The runner accepted 17
synthetic passes and rejected each individual skip. Root-only execution
remains pending. Independent custody of the original pins and a separate
two-admin review for each installed instance are still required.
Unassigned history blocks teardown. The reader grants no apply authority.

## Managed forwarding during rollback on 25 December

The rollback reviewer previously recorded the forwarding unit path
without checking its cgroup. The [group reader](../../../internal/serviceinstall/upgrade_rollback_groups_linux.go)
now compares its presence, state and directory identity with the service
observation when the installation manages forwarding. Fourteen synthetic
cases cover that scope and the unmanaged boundary. A separate backup
fixture injects an unexpected fifth identity on the fourth observation
of an unmanaged installation and requires refusal with no file results.

Linux AMD64 integration test compilation and vet passed. The runner
accepted all 16 new synthetic results and rejected each individual skip.
The [Linux unit job](https://github.com/Shapehost/shapebox/actions/runs/51734547025/job/159931052088)
at `22550687c` passed the forwarding group parent, all fourteen subtests
and the late fifth-group change. Installed host checks remain open.
No live unit, forwarding rule or cgroup was changed.

## Previous restore authorities on 25 December

The [hosted restore job](https://github.com/Shapehost/shapebox/actions/runs/51695108508/job/159802760343)
at `bf48763c0` reported 54 distinct passes and stopped both servers.
That job predates the mixed-key checks.

The [scheduled startup test](../../../internal/cprecovery/scheduled_startup_integration_test.go)
ran locally with race detection on two independent PostgreSQL 16.16
clusters after source removal. For the second and third restores the
control plane refused the previous target's node CA pair and execution
signing key separately. Each configuration retained the current
receipt, digest, database and TLS settings. All four refused startup
at the authority check. The initial test expectation omitted the
owner-role warning. The corrected check requires that warning before
the expected floor diagnostic and refusal.

All three valid startups rejected the source ticket and certificate,
then accepted fresh enrollment and a heartbeat. The runner rejected
each individual omission of a mixed-key result. Both clusters stopped
after checking for leftover test databases and roles. This same-host
exercise supplies no independent storage or recovery-time guarantee.

## Stop verification after work directory sync on 25 December

The [joint stop test](../../../internal/machines/stop_verification_joint_integration_test.go)
now requires separate completed and cancelled verification attempts.
Both must retain the pending stop and its reservations. Cancellation
after the third sync must prevent the workspace sync and final route
scan. A replay with a live context must fail before further verification
I/O. Neither case publishes a terminal result.

The Linux AMD64 child compiled and passed vet. Two PostgreSQL 16.16
approval tests and all 19 subtests passed locally with race detection
and shuffling. The server stopped. The runner rejected each of three
individual skips in synthetic output. The new joint process case still
needs the isolated Linux job. LNX-24 remains open.

## Android privilege and exposure evidence on 25 December

The [node observer](../../../scripts/lab/android_acceptance_observer.py)
previously kept only the first 512 VMM threads. It now rejects overflow
and compares thread IDs before and after the status reads. A changed
set or excess helper membership invalidates the observation. The
[driver](../../../internal/androidacceptance/observer.go) also requires
an explicit boolean for automatic port publication. Missing, null,
duplicate and malformed values cannot establish that it is disabled.

Thirty Python observer tests passed. The full Go acceptance package
reported 470 passes including subtests, with race detection, shuffling
and no skips. Vet passed. The fixtures include replacement without a
change in thread count. Sampling cannot exclude transient threads
between reads. These checks supply no installed Android qualification.

## Launch cancellation and hosted inventory on 25 December

The [isolated job](https://github.com/Shapehost/shapebox/actions/runs/51700049284/job/159819014829)
at `bc4611d29` passed the paired inventory fixture. It reported three
additional history walks, refusal during an authority outage, refusal of
both plans after administrator demotion and a successful service plan
check after the fixture restored that role. The disk sync and joint stop
tests passed and both PostgreSQL servers stopped. This predates the
interrupted joint stop and the additional launch checks.

For [LNX-25](../../reports/launch-cancellation-2026-12-16.md#manager-retry-after-disconnect),
both portable context tests passed three shuffled runs with race
detection. Linux AMD64 compilation and vet passed with the joint stop
tag. All ten selected test symbols were present. The runner accepted
37 synthetic results, rejected each individual omission and rejected
an extra skip. These checks do not establish installed restart behavior.

## Original installation review on 25 December

The [hosted unit job](https://github.com/Shapehost/shapebox/actions/runs/51700049326/job/159819015329)
at `bc4611d29` reported 177 distinct service passes including 165
subtests. It predates the following S04 changes.

The [reviewer](../../../internal/nodeteardown/retained_readback_linux.go)
checks one original installation against its independently saved node,
journal, DATA identity and exact installation plan. It holds the DATA
lock across both witness requests and checks receipt identity before,
between and after them. Additional history blocks this single-installation
review. Each installation still needs its own two-admin review.

Linux AMD64 compilation and vet passed with and without integration
tags. Portable retained history tests reported 159 passes including
subtests with race detection and shuffling. The CI runner accepted 25
synthetic passes and rejected each individual skip. The
[Linux unit job](https://github.com/Shapehost/shapebox/actions/runs/51734547025/job/159931052088)
at `22550687c` passed the original installation and witness review tests,
including replacement during either signature and refusal of a second
installation. Installed pre-apply checks remain outstanding for INS-46.
This comparison grants no permission to change retained archives.

## Browser operation replay on 25 December

The hosted Node job now enables the native EventSource and dashboard
replay fixtures alongside customer previews. The [runner](../../../scripts/ci/customer-preview-browser.sh)
requires five explicit passes. On macOS with PostgreSQL 16.16 and
Chromium 151.0.7922.34, both clients resumed on a replacement handler,
observed revisions 0, 1 and 2 and confirmed the terminal state by GET.
Fresh customer admission and replay also passed. The disposable server
stopped. The runner rejected each of five simulated skips.

This local run used the integration binary with CGO disabled. At
`22550687c` the [hosted Chromium job](https://github.com/Shapehost/shapebox/actions/runs/51734547025/job/159931052117)
passed both operation replay tests and the customer preview parent,
fresh and replay cases. Installed failover and public routing remain open.

## Preview shutdown with a pending tick on 25 December

A canceled approval check held past the next tick reproduced a retry
in the [publication monitor](../../../internal/httpapi/preview_publication.go).
The monitor now checks cancellation after receiving the tick. Shutdown
still waits for any check already in flight. The [test](../../../internal/httpapi/preview_publication_test.go)
repeats the timing scenario 20 times because Go can select either
ready case.

Recovery and cancellation passed 100 shuffled runs with race detection.
The disposable PostgreSQL 16.16 fixture passed expiry, database loss
and operator withdrawal and the server stopped. This covers local
publication shutdown. Public gateway behavior remains unverified.

## Repeated captures in reboot inventory on 25 December

The [shared inventory reader](../../../internal/hostruntime/reboot_inventory_node_held_linux.go)
now compares captures of one stopped start before returning ready or
deleted pairs. A different source assignment or different root or data
contents produces a snapshot record refusal at the conflicting intent.
Different starts can have different contents. The [fixture](../../../internal/hostruntime/reboot_inventory_repeated_linux_test.go)
checks each pair separately before combining it with the other.

The portable owner tests reported 17 passes including subtests with
race detection and shuffling. Linux AMD64 compilation and vet passed.
The workflow accepted 20 synthetic passes and rejected each individual
skip. At `22550687c` the [Linux source guards](https://github.com/Shapehost/shapebox/actions/runs/51734547025/job/159931052136)
reported all 20 required results. The separate real-boot transition
test skipped. Installed recovery remains unverified. These checks
grant no authority to alter retained records.

## Offline release inputs on 25 December

The [format 4 checker](../../../scripts/lab/release_n_build.py) checks
the release and tools directories and eleven files before opening the
build record. The [fixtures](../../../scripts/lab/test_release_n_build.py)
substitute symbolic links, additional hard links and a FIFO at the
public key path. The FIFO test intercepts hashing to avoid blocking.
The original checker failed 21 subcases. The updated checker refused
all substitutions before issuing a verifier command.

The build suite passed 24 tests and skipped the opt-in two-build run.
All 20 migration tests passed. These results cover simulated outputs.
Actual build reproducibility and independent signing custody remain open.

## Service locks and retained review contention on 25 December

The [Linux service job](https://github.com/Shapehost/shapebox/actions/runs/51704192421/job/159832554911)
at `477f57e16` verified 186 distinct required passes including 174
subtests. The final rollback checks covered replacement and rewrite
after file confirmation, service drift, read failures, loss of the lock
and cancellation. These results predate the following contention case.

The [joint fixture](../../../internal/nodeteardown/joint_fresh_linux_test.go)
now holds DATA on a separate descriptor after publishing the record.
A review of the valid record must attempt the lock once, leave it held
by the competing descriptor and refuse before authority contact. The
subsequent successful comparison requires its own lock. The fixture
expects eleven lock attempts, fourteen builds and 22 drains.

Linux AMD64 integration compilation and vet passed. The runner accepted
a simulated contention marker and rejected its omission. Hosted execution
of this case and installed review remain open. No teardown is authorized.

## Upgrade journal witness deadlines on 25 December

The [isolated Linux job](https://github.com/Shapehost/shapebox/actions/runs/51704192338/job/159832553765)
at `477f57e16` passed the units, config and available cases of
`TestRollbackEntryUnavailable`. It also confirmed refusal after an
authority outage and rejection of both plans after administrator
demotion. That run predates the new journal timing cases.

The [journal check](../../../internal/serviceinstall/upgrade_plan_journal_linux.go)
now starts timing after cloning the witness and publisher keys and
before either witness request. A stalled wall clock cannot hide the
second response delay. The [fixture](../../../internal/serviceinstall/upgrade_plan_journal_linux_test.go)
checks the exact grant and certificate boundaries as well as loss of
the DATA lock, substituted pins and clock rollback.

The portable upgrade suite reported 1,233 passes including subtests
with race detection and shuffling. Linux AMD64 compilation and vet
passed. The runner accepted 15 synthetic journal results and rejected
each individual skip. Linux execution and installed upgrade verification
remain open.

## Assignment custody restart on 25 December

The [restart reader](../../design/teardown-freshness.md#reopening-assignment-custody-on-25-december)
passed the initial, stale and recovered challenges in separate children.
The integration-tagged custody tests reported 43 passes including
subtests with race detection and shuffling. The two new suites also
passed all 17 results under umask 022 after the fixture created an
explicitly private directory. Linux AMD64 integration compilation and
vet passed. The supervisor simulated independent storage and signing.
Installed custody and pre-apply administrator checks remain open.

## Forwarding group continuity on 25 December

The [group reader](../../../internal/serviceinstall/upgrade_forward_groups_linux.go)
checks the forwarding oneshot during forward freeze and stopped review.
Linux AMD64 compilation and vet passed. The two runners accepted 38
synthetic results covering the forwarding checks and custody restart
subtests and rejected each individual skip. Linux execution and
installed freezer control remain open.

## Pending stop after a failed route sync on 25 December

The [joint fixture](../../design/authorized-stop-retry.md#one-approval-across-processes)
now injects a failure at the final fleet directory sync after both
route reads. The Linux AMD64 child and parent compiled and passed vet.
Both PostgreSQL approval suites passed with race detection and shuffling.
The disposable server stopped. The runner accepted four simulated
passes and rejected each individual skip. The joint failure case still
needs Linux execution. LNX-24 remains open for installed recovery and
terminal publication.

## Retired execution key capacity on 25 December

The [startup test](../../../internal/cprecovery/scheduled_startup_integration_test.go)
ran the control-plane binary against two disposable PostgreSQL 16 clusters.
At each restore point (newer, older, newer), startup refused a full list
of four retired keys because the receipt required retaining another key.
The receipt, database and active keys matched. With three configured keys
the receipt helper accepted the source key in the last slot. All three
refusals and the subsequent loopback startups passed. Cleanup removed the
test databases and roles and stopped both servers. Installed disaster
recovery remains unverified.

## Customer preview socket activation examples on 25 December

The [operator guide](../../operator/customer-preview-operator.md#example-systemd-units-for-one-assignment)
now pairs a root-owned listener with a non-root responder and uses the
packaged control-plane group. Both offline contract tests passed and
the Python runner selected the file. The hosted systemd verification
step still needs a Linux run. Live socket activation, independent custody,
public DNS, TLS and browser isolation remain unverified for L17.

## Preview socket group and peer identity on 25 December

The [Linux operator fixture](../../../internal/machines/preview_customer_operator_service_linux_test.go)
now requires an unrelated UID to encounter a permission error, then
repeats the connection with only its group changed. Between two signed
approvals for the pinned caller, the other UID must connect and receive
zero bytes. Silent clients signal after queuing the challenge so an
early refusal cannot race their write. Linux AMD64 compilation and vet
passed for the CLI and machines. The service runner accepted eleven
simulated passes and rejected each individual omission. The later
[Linux operator check](#integrated-hosted-fixtures-on-25-december) passed.
Live systemd activation and installed L17 approval remain open.

## Source loss before publication release on 25 December

The [PostgreSQL fixture](../../../internal/machines/publication_restore_source_loss_integration_test.go)
refused restore before verification and created no restore operation or
reference. After verification it withheld the export release, made the
source heartbeat stale and locked the source node row. The target received
the pinned command and valid begin, write and seal grants. Replaying a
synthetic runtime observation preserved the target release timestamp.
Source staging, the transfer reference and the remote charge remained held.

This case, the existing source-unavailable lifecycle and the target hold
test passed three shuffled runs with race detection on PostgreSQL 16.
The disposable servers stopped. M4-02 still needs [installed evidence](../../runbooks/lw18-two-host-lab.md#m4-02-installed-restore-evidence)
including an independent guest boot, both disk markers and distinct
missing and corrupt object results.

## Android cycle observation consistency on 25 December

Before the change both review paths accepted passing assertions with
contradictory observations in simulated two-cycle and 100-cycle reports.
The [shared checker](../../../internal/androidacceptance/cycle_completion.go)
now verifies the observed states and carries the cold boot ID and first
resume container epoch through all cycles. The [regression tests](../../../internal/androidacceptance/clock_review_test.go)
also reject a malformed epoch repeated identically in every cycle.
Seven focused tests passed with race detection and shuffling. The expanded
observation test passed again under race detection. M0-10 still needs
100 installed cycles and investigation of every unexplained failure.

## Late source release after target startup on 25 December

The [PostgreSQL test](../../../internal/machines/publication_restore_source_loss_integration_test.go)
released the source row lock with its heartbeat still stale. The original
caller recovered the verified export and a signed release grant. The
target certificate and an altered decision both failed. After losing
the commit reply the test inspected the stored release before retrying.
Replay preserved the source and target release timestamps, running target
and remote charge. A new import write grant was refused. The test passed
under race detection and the temporary PostgreSQL 16 servers stopped.
Physical source return remains unverified.

## Publication retry after a lost manifest reply on 25 December

Five snapshot publication tests passed with race detection, including
missing and corrupt chunks, a changed manifest and ambiguous writes.
The [worker tests](../../../internal/nodeclient/publication_test.go)
now remove or damage a data object after losing the manifest reply in
both formats. They require the prepared journal to survive, then check
the original pin and both disk hashes after the fixture replaces the
object. Local worker execution failed at the Linux openat2 requirement.
Linux AMD64 compilation and vet passed. The focused runner selected
70 distinct required results. Worker execution and installed M4-02
verification remain open.

## Android teardown observation review on 25 December

The [report tests](../../../internal/androidacceptance/clock_review_test.go)
reproduced archived acceptance after omitting a transient runtime.
Both review paths also accepted contradictory observations for retirement,
deletion and leaks. The shared checker now compares the complete ordered
operation list with the clean scan and distinguishes an existing deletion
from driver cleanup. Eleven focused tests passed with race detection and
shuffling, including both deletion paths and an already stopped source.
Simulated reports cannot establish installed cleanup or qualify M0-10.

## Integrated hosted fixtures on 25 December

At `d8f58815502975b6183f052b6aefc153d011cf95`, the
[separate-cluster restore](https://github.com/Shapehost/shapebox/actions/runs/51712002160)
logged 88 Go passes including subtests, with no skips. All three retired
key conflicts blocked startup. Artifact reconciliation and cleanup passed
and both PostgreSQL servers stopped. The
[isolated Linux joint run](https://github.com/Shapehost/shapebox/actions/runs/51712006197)
logged 547 Go passes including subtests, with no skips. It covered
qualified issuer and custody checks, inventory review, rollback refusal,
launch cancellation, stop disk sync and cross-process approval.

The [general run](https://github.com/Shapehost/shapebox/actions/runs/51711998906)
passed Chromium preview and operation replay, separate-account operator
checks, Linux service locks and snapshot progress and restart checks.
Two jobs exposed stale assumptions. The source guard now checks three
non-owner lock sites and drops three obsolete inventory exceptions.
Both offline browser stagers now pin the reviewed snapshot adapter.
Six local owner-lock tests passed. All 17 staging and review tests
passed and two builds of each package matched byte for byte. The new
packages still need publication after the source merge.

These results cover isolated fixtures. Installed recovery, public
routing and physical-host qualification remain open. No retained
archive or installed teardown was involved.

## Offline cold navigation review on 25 December

The [BRW-27 reviewer](../../runbooks/m3-cold-navigation.md#offline-cold-package-review)
rejected the changed checkout against the PR #1188 table. All eight
historical source hashes still matched their original Git blobs.
With an in-memory candidate table for merge `5a597494a`, the reviewer
matched eight source files and all nine files in a freshly staged
package. The 32 review and seven staging tests passed. The published
pins remain unchanged. No executor ran and installed review remains open.

## Stop approval before delivery on 25 December

The [joint fixture](../../design/authorized-stop-retry.md#one-approval-across-processes)
now holds the Linux helper on its original challenge while the parent
simulates rollback or a lost commit acknowledgement. The container
lifetime allows five minutes for setup and both suites. The 30-second
child deadlines and three-minute approval suite deadline are unchanged.

All eleven PostgreSQL approval interleavings passed under race detection.
Integration vet passed and both disposable servers stopped. Using the
[earlier log](https://github.com/Shapehost/shapebox/actions/runs/51712006197)
plus two synthetic pass lines, the runner refused each of 47 individual
omissions and an extra skip in each suite. This checks selection only.
Both new cases subsequently passed in the
[hosted stop run](#stop-retry-and-assignment-history-on-25-december).
Installed interruption and terminal recovery remain open.

## Native archive and approval reload on 25 December

At `f7d243148` the [native Linux AMD64 job](https://github.com/Shapehost/shapebox/actions/runs/51713362245/job/159862542145)
passed the README companion extraction, checked the 18-file CI archive
and verified the separate metadata receipt. The archive SHA-256 was
`25c4474a40309498453a60c792df4d068e56a64c880cf6ba05ae1d05559ba49e`.
This was a single build with the CI compatibility declaration and
disposable key. It does not qualify the earlier 17-file lab archive.

The [repeat build check](../../ci.md#linux-amd64-archive-test) accepted
matching synthetic outputs and refused independent changes to the archive,
companion, manifest and signature. Native repeat execution, independent
reproduction and release signing remain separate checks.

At `cfafcfa7f` the [separate-cluster job](https://github.com/Shapehost/shapebox/actions/runs/51714438946/job/159865976630)
reported 64 Go passes including subtests and no skips. Both seeded and
archive restores required all five approval reload refusals. No temporary
databases or test roles remained and both PostgreSQL servers stopped.

## Stop retry and assignment history on 25 December

At `b91ca67d5` the [hosted joint job](https://github.com/Shapehost/shapebox/actions/runs/51714977581/job/159867746290)
logged 549 Go passes including subtests and no skips. All 40 disk
cases and five cross-process stop cases passed. Rollback and a lost
commit acknowledgement each withheld the first approval. The confirmed
retry completed verification once and the reservation remained held.

At `cfafcfa7f` the [inventory fixture](https://github.com/Shapehost/shapebox/actions/runs/51714438994/job/159865976316)
logged 267 Go passes including subtests and no skips. It refused another
installation and changed intent or completion on the same DATA before
contacting the authority. All fourteen qualified issuer input cases passed.

A separate local race run changed only the assignment ID on the original
command, then on the restart command, after signing. The
[issuer fixture](../../design/teardown-freshness.md#changes-after-signing-across-issuer-restarts)
used nine fresh issuers, 45 custody challenges and one committed export.
Both substitutions withheld the reply. Exact restoration and the final
healthy challenge passed. Integration vet passed, both disposable servers
stopped and no temporary database or test roles remained. This exercise
does not establish installed evidence custody or authorize teardown.

## Customer preview database waits on 25 December

The [publication fixture](../../../internal/httpapi/preview_publication_integration_test.go)
held the only connection in a private PostgreSQL pool after a successful
TLS exchange. Three blocked approval checks retired the listener before
certificate expiry. Returning the connection allowed a fresh approval
of the unchanged assignment. A new dial still received connection
refused, the idle stream closed and a pending management upload returned
404. The dashboard remained available without the preview destination.

All four publication cases passed under race detection. Integration vet
passed, both disposable servers stopped and no temporary database or test
roles remained. This checks local pool exhaustion. A network outage and
withdrawal across deployed replicas remain open for L17.

## Hosted release repeat and issuer restart on 25 December

The [first attempt](https://github.com/Shapehost/shapebox/actions/runs/51715400882/job/159869152688)
at `4e8d6196d` stopped before building because module verification needed
transitive metadata after Go lookups had been disabled. Verification now
precedes that cutoff and requires unchanged module files.

At `02ca46614ee0bbdd2e22592c5f09583f8343ad1f`, the
[Linux AMD64 job](https://github.com/Shapehost/shapebox/actions/runs/51716453056/job/159872578122)
verified the modules and built twice with separate empty Go build caches.
All four outputs matched byte for byte. The README extraction test passed.

| CI output | SHA-256 |
| --- | --- |
| Companion | `822054709dd5c227e2bf4b68edad8bd5edd9d10e513cc9c898f1db2e48f4a396` |
| Archive | `9454ffa5d4b2ea90abd4fcff78155c50cf611d8738fe7921fe2e4b2ffaa075a0` |
| Manifest | `e6420adaad63431cd19c3ca80a2795a3458d16c8168fdc8f28378818512b17a0` |
| Signature | `5aadae4b67b96fcba4ca30d4e57fea40eebad754418933def3c0d8d8e45051d3` |

Both builds shared one runner, checkout, module cache and disposable
signing key. These digests identify this CI run only. Independent
reproduction, production signing and installed verification remain open.

The [joint Linux job](https://github.com/Shapehost/shapebox/actions/runs/51716446458/job/159872557208)
on the same revision logged 549 Go passes including subtests and no
skips. Nine fresh issuers checked one export. After signing, changes to
either command, either administrator or a reservation withheld the reply.
A changed custody digest also blocked the response. All five stop cases
passed. This used synthetic custody and disposable records.

## Customer preview withdrawal on two listeners on 25 December

[Two dashboard handlers](../../../internal/httpapi/preview_replicas_integration_test.go)
loaded the same pinned record through separate PostgreSQL pools. The
fixture checked distinct backend IDs in the same schema and confirmed
both publications were active before withdrawal. Withdrawing either
the SQL reservation or the simulated operator approval stopped both
listeners before certificate expiry. Both idle TLS connections closed,
new dials were refused and both dashboards stayed available without
the preview destination in their content security policies.

Both cases passed three times with race detection and shuffle enabled.
Integration vet passed for HTTP, machines and the control plane. Both
disposable PostgreSQL servers stopped with no temporary database or
test roles left. The handlers shared one process on loopback. L17 still
needs deployed replicas, including active guest traffic, outage and
restart checks.

## Customer preview restart after withdrawal on 25 December

The [control-plane test](../../../cmd/control-plane/customer_command_integration_test.go)
started a child with the renewed certificate and a fresh review window.
After a successful TLS request, the fixture withdrew the SQL reservation
and verified that the simulated operator still approved it. The idle
connection closed, the preview port refused a new dial and the dashboard
remained available without the preview destination. The served certificate
gauge cleared without a listener failure.

A fresh child received the same command arguments, review file and digest.
It returned the customer startup refusal before readiness, while the
review was still valid. That error covers several startup failures. The
positive start and independent assignment reload check establish the
withdrawal sequence in this fixture.

Two runs passed with race detection and shuffle enabled. Integration vet
passed for the control plane and machines. Both disposable PostgreSQL
servers stopped and no temporary database or test roles remained. This
covers one loopback process at a time with fixture trust. L17 still needs
installed restart and withdrawal across deployed gateways.

## Stop correction and launch timing on 25 December

On disposable PostgreSQL 16.16, both cases of
`TestStopCompletionBindsEmbeddedShutdownToRequestedStop` passed under
the race detector. A shutdown for another stop left the reservation
intact. The node could correct the report under the original key, then
replay the observation and completion. This checks the database contract
and leaves installed recovery and retry policy unchanged.

Launch timer race tests and ten R8 reviewer tests passed locally. The
private failure event distinguishes the operation active at failure
from the longest individual interval, even across repeated copies.
The reviewer accepts the earlier totals alone or the complete extension.
These checks do not identify the cause of the earlier host delay or
qualify LNX-24 or LNX-25.

## Customer operator input paths on 25 December

At `7363f1b52` the [Linux unit job](https://github.com/Shapehost/shapebox/actions/runs/51750484139/job/159982015980)
logged 38 configuration passes and 11 service passes with no skips
in those groups. For each of the review, assignment and seed, the test
introduced a symlink above the private directory after loading the file.
The operator refused the path even though the directory and file still
matched their original descriptors. The service test used separate
Linux accounts. It did not route traffic to a public gateway.

## Takeover startup and disclosure commit checks on 25 December

The [takeover fixture](../../../internal/cprecovery/schedule_takeover_integration_test.go)
restored 132 tables and 116 rows after signer rotation and source removal.
The snapshot was 1.139 seconds old at confirmed loss. The control plane
refused missing, changed and contradictory receipts and a different
valid signer. The matching configuration reached TLS readiness with the
expected metrics, release floor and post-rotation project marker. Elapsed
time from confirmed loss through those checks was 1.333 seconds, including
refusal probes. Both PostgreSQL 16 clusters ran on one machine. Independent
installation recovery and workload availability remain open.

The [two-admin disclosure fixture](../../../internal/machines/teardown_inventory_commit_integration_test.go)
withheld the signed export when the database driver reported an uncertain
commit. Rollback left the audit head unchanged and allowed one exact retry.
A lost acknowledgement after commit left one bound disclosure event and
blocked replay. The fixture simulated driver errors without touching
retained installations. Both suites passed with race detection alongside
fenced startup and the existing two-admin controls. Integration vet passed.
Both servers stopped without leftover test roles or temporary databases.

The [Linux release job](../../../scripts/ci/release-roundtrip.sh) now
requires explicit passes for format isolation and README extraction on
the same output. Locally, 22 bootstrap tests and a signed synthetic
format-4 fixture passed. The runner accepted both verbose unittest formats
and rejected a missing pass, skip, failure and nonzero exit. Native Linux
verification of this change remains pending.

## Hosted takeover, release and disclosure checks on 25 December

On `5544aabc7b195a5fe2e02b957c505ef787e8ea53` the
[separate-cluster job](https://github.com/Shapehost/shapebox/actions/runs/51725110048/job/159900786384)
reported 93 passes without skips. All four takeover startup refusals
passed. TLS readiness, the release floor and the restored project marker
were verified 2.109 seconds after confirmed source loss, including the
refusal probes. Both clusters stopped without leftover temporary databases
or test roles. They shared one runner.

The [Linux inventory job](https://github.com/Shapehost/shapebox/actions/runs/51725114143/job/159900798748)
reported 552 passes without skips, including rollback and lost commit
acknowledgement during two-admin export. Nine fresh issuers checked one
retained fixture export. No installed review or teardown was performed.

The [Linux AMD64 release job](https://github.com/Shapehost/shapebox/actions/runs/51725118599/job/159900812763)
passed both format isolation and README extraction on the same release.
Two builds with fresh caches on one runner and one disposable signing key
matched byte for byte. This establishes repeatability within the job.
Independent reproduction and production signing custody remain open.

| Output | SHA-256 |
| --- | --- |
| Companion | `822054709dd5c227e2bf4b68edad8bd5edd9d10e513cc9c898f1db2e48f4a396` |
| Archive | `be2bfc1cc4f0d5976cb92ba97ccf2dcdfec9a14b887685898ef7eaee8ba958a2` |
| Manifest | `00a93087b4e37a0900e1e83221ccaa9b86cc453446262ecf528a3772d18c5eff` |
| Signature | `9adbe7f1c39b545c4abd48a76e506d4760c9eba31d3d08e517064602d9eba5df` |

At `eb8d87416` the [hosted Chromium job](https://github.com/Shapehost/shapebox/actions/runs/51724237606/job/159897940242)
passed fresh admission and replay. It used loopback with simulated
services. Public browser isolation remains open.

## Offline review and upgrade phase checks on 25 December

At `5f02bc817` all 22 offline executor review tests passed. Both runbooks
retained their publication holds. The reviewer refused both current
sections and parsed the prior tables when the notices were removed in
memory. No package was published or used for a drill.

At `de61a0f79` Linux ARM64 compilation and vet passed for service
installation. The CI runner rejected each of 72 individual omissions
from a synthetic log covering the forward journal, issuance and rollback.
Execution of these checks on Linux remains pending.

## Hosted upgrade phases and issuer handoff on 25 December

At `3d2d2f79e` the [Linux service job](https://github.com/Shapehost/shapebox/actions/runs/51726123123/job/159904069616)
reported all 395 required passes and 30 distinct interruption checks.
The forward sequence kept the DATA lock while reading torn and complete
records for 13 stages. The other four checks covered the plan alone,
the pending marker and two receipt states. The broader job reported 26
skips outside the required set. Installed interruption and rollback
remain open.

The [ticket handoff](../../../internal/serviceinstall/pending_registration_integration_test.go)
requires Python and PostgreSQL together. The ordinary integration job
omits the interpreter setting and the offline staging job lacks the
database. A separate step in the PostgreSQL job now requires both
issuer outcomes. Its command passed locally under race detection with
Python 3.12.13 and PostgreSQL 16. The selector rejected each missing
pass and a nonzero exit. The servers stopped without leftover temporary
databases or test roles. The fixture uses temporary files and simulated
restart observations.

At `cbd615cbb` the [hosted PostgreSQL job](https://github.com/Shapehost/shapebox/actions/runs/51728279568/job/159911044077)
passed the handoff test and both `inspect` and `withdraw_unused` under
race detection. That run checked restart observations in memory.

## Registration history against the issuer on 25 December

The [handoff fixture](../../../internal/serviceinstall/pending_registration_integration_test.go)
now writes three observations and reopens the directory for each review.
A restart alone failed to establish removal. After projected ticket
removal and again after simulated reboot, the recovered installation
matched the sequential review. Revoking the node in PostgreSQL caused
the same history to return a recovery error and an empty installation.

The new case passed locally under race detection with PostgreSQL 16
and Python 3.12.13. Both clusters stopped with no temporary databases
or roles left. The Linux AMD64 test binary compiled and the CI selector
rejected each missing pass. The independent digest stayed in memory.
This run did not remove an installed ticket or exercise a real reboot.

At `22550687c` the [hosted issuer job](https://github.com/Shapehost/shapebox/actions/runs/51734547025/job/159931052269)
passed the handoff parent, inspection, persisted history and unused
withdrawal with race detection. The installation limits above still apply.

## Final inventory read and upgrade recovery on 25 December

The ordinary reviewer now compares terminal records and checks for
paired history again through the pinned workspace after the final
checkpoint read. The fixture changes each input separately on read
four while keeping the checkpoint bytes fixed. Linux AMD64 compilation
of both test binaries, node teardown vet and shell syntax checks passed.
The [hosted inventory results](#hosted-inventory-and-restore-checks-on-25-december)
cover both initial and restarted workspaces.
No installed review or archive change was performed.

The restore runner's two upgrade issuer tests produced all 24 required
passes locally under race detection against PostgreSQL 16. The retained
review identified pending and committed reservations after interruption
and refused to resolve outages, checkpoint drift and lock contention.
These database comparisons do not verify an installed upgrade.

The browser CI source check passed locally for both packages against
the PR #1264 merge. The publication test also matched both fresh stages.
The earlier VM report links to its historical tables. That VM run
does not qualify the new packages.

## Android capture and scheduled recovery on 25 December

Three local [qualification capture replays](../../runbooks/android-qualification-review.md)
passed with race detection against PostgreSQL 16. The collector refused
a future heartbeat even when the inventory view reported current smoke.
A fresh heartbeat allowed the original synthetic receipt to pass again.
No installed Android cycle or qualification was attempted.

The [restore runner](../../../scripts/ci/restore-tests.sh) also passed the
retained publisher test and twelve named backup and custody checks under
race detection. The publisher recovered from lost acknowledgements
without duplicating a write. The scheduled cases covered interrupted
retention, artifact readback and custody identity. The fixture reported
no temporary databases or roles left and stopped both servers. Installed
recovery and independent custody remain open.

## Hosted inventory and restore checks on 25 December

At `73789f714` the [Linux inventory job](https://github.com/Shapehost/shapebox/actions/runs/51735507223/job/159934108786)
recorded 592 passes without skips. The standalone comparator and the
installation planner each passed the stable case and refused both a
missing terminal receipt and new paired history on the final checkpoint
read. Each ran against initial and restarted disposable workspaces.
The [restore job](https://github.com/Shapehost/shapebox/actions/runs/51735512059/job/159934125724)
recorded 117 passes without skips, including all 24 upgrade issuer
checks. These fixtures did not read or authorize removal of any retained
installation history.

At `7aac7b864` the [expanded restore job](https://github.com/Shapehost/shapebox/actions/runs/51736149186/job/159936181804)
recorded 133 passes without skips. The 16 additional results were three
Android capture replays, one retained publisher recovery test and twelve
backup and custody checks. Both restore jobs reported no leftover test
databases or roles and stopped both fixture servers. Installed Android
qualification, installed upgrade recovery and independent custody still
require separate evidence.

## Inventory heartbeat bounds on 25 December

The schema 108 Android replay exposed a future heartbeat that still
qualified as current in the inventory. [Migration 0109](../../operator/upgrade.md#inventory-freshness-0109)
closes this gap. On disposable PostgreSQL 16 the upgrade and replay
preserved the node and qualification records, both view identities,
owners and access lists. A schema 108 migration plan refused the newer
ledger. A fresh heartbeat restored the smoke result. Separate runtime
role tests passed privilege reconciliation, upgrade and drift checks.

Local race tests passed for challenge and receipt replay, scheduling,
maintenance, alerting, runtime visibility and restore after a lock wait.
The restore test refused an expired heartbeat. Three Android capture
replays rejected both old and future heartbeats. Ten Python capture tests
and the CI release compatibility test passed. Both database servers
stopped with no temporary databases or test roles left. No installed
control plane was migrated.

## Preview and takeover with a future heartbeat on 25 December

On schema 109, the [loopback TLS test](../../../internal/httpapi/preview_integration_test.go)
changed only the node heartbeat during an active customer preview.
The stream ended and the gateway released its attachment before expiry.
The route and browser session stayed live. The gateway refused a new
request while the heartbeat was ahead of database time. The same cookie
obtained a different attachment after the fixture restored a current
heartbeat. The [store checks](../../../internal/machines/preview_customer_attachment_integration_test.go)
also refused renewal and signing. Shared preview access failed closed.

The [takeover fixture](../../../internal/machines/recovery_integration_test.go)
restored the future timestamp and original sequence on a second PostgreSQL
16 cluster. Historical replay preserved the stopped machine. The node
remained ineligible after a duplicate heartbeat and returned to Ready
on the next sequence using the original certificate. The tests passed
locally under race detection. Both servers stopped with no temporary
databases or test roles left. The artifact backend was in memory.
Public routing and installed takeover remain unverified.

## Installer profile and upgrade checks on 25 December

At `aedbd02fd` the [isolated Linux job](https://github.com/Shapehost/shapebox/actions/runs/51745070739/job/159964723714)
logged 609 passes without skips. Both ordinary and mixed histories
refused profile drift and passed again after restoration. The separate
[unit job](https://github.com/Shapehost/shapebox/actions/runs/51745075966/job/159964743979)
passed all four new upgrade cases. Its broader suite logged 26 skips.

## Fresh comparison under DATA on 25 December

At `3639ba970` the [joint PostgreSQL and Linux fixture](https://github.com/Shapehost/shapebox/actions/runs/51745965685/job/159967587095)
logged 630 passes without skips. The node kept the caller's DATA lock
through three new history walks and a fresh qualified challenge. The
in-process issuer made eight witness comparisons for the final response.
It refused a plan signature, a replay and loss of either administrator
during signing. The [binding rules](../../design/teardown-inventory-issuer.md#binding-and-freshness-before-apply)
still require installed evidence. At that revision the separate process
responder supported only review. Inventory-backed apply stays disabled.

## Separate pre-apply responder on 25 December

At `9ae54185e` the [joint Linux job](https://github.com/Shapehost/shapebox/actions/runs/51748589026/job/159975970074)
recorded 630 passes without skips. The supervisor selected the purpose
independently of the request. The final exchange under the caller's DATA
lock used six new custody processes and ten witness comparisons.
The responder refused an unqualified client, missing or unknown purpose
and a review signature over the same nonce. Installed checks remain open.

## Original installation decisions on 25 December

At `74fbc8a2d`, the [Linux service lock checks](https://github.com/Shapehost/shapebox/actions/runs/51749783820/job/159979779121)
verified 417 required passes across 30 tests and 387 subtests. The
locked witness refused a different decision and a longer history.
The installation checks rejected missing, extra, reused and exchanged
decisions. Even a whitespace change to the original decision failed.
This fixture did not exercise installed teardown or change retained archives.

## Retained files and upgrade journal witness on 25 December

At `188e7db5d` the [Linux service lock checks](https://github.com/Shapehost/shapebox/actions/runs/51751697634/job/159985876336)
verified 445 required passes across 32 tests and 413 subtests. The
broader unit job logged 26 skips. The locked review detected replacement
of the journal receipt or archive owner with identical bytes during
either witness exchange.

The [offline journal responder](../../../internal/serviceinstall/upgrade_current_responder.go)
checked the externally supplied digest and replayed the ordered history
against its own scan before signing and again before answering. Tests
covered changed proofs, stale pins, a failed second scan and conflicting
key roles, including unused publishers. An installed independent witness,
authenticated head publication and operational custody remain open.
Neither fixture authorizes teardown or upgrade.

## Original installation attribution on 25 December

At `7fb95945b`, the [Linux service lock suite](https://github.com/Shapehost/shapebox/actions/runs/51754240514/job/159994026784)
verified 460 required passes. The broader unit job logged 26 skips.
The locked fixture rejected a missing original installation and changes
to its plan, DATA identity, completion or node. The two-installation
comparison used synthetic receipts. The locked test at this revision
used one completed teardown. Installed review of retained archives and
fresh administrator approval remain open.

At `83293c194`, the [joint PostgreSQL and Linux fixture](https://github.com/Shapehost/shapebox/actions/runs/51755446812/job/159998042570)
logged 650 passes without skips. The historical comparison rejected
changes to either administrator signature, the original installation,
the audit chain and the disclosure event. This tested the private
comparison separately from the locked reviewer.

At `98b1aaea6`, the [enrolled handoff fixture](https://github.com/Shapehost/shapebox/actions/runs/51756984911/job/160002978116)
logged 650 passes without skips. The ordinary and paired cases each
verified historical disclosure before directory drift and rejected it
during the change and on the next attempt. The [Linux service suite](https://github.com/Shapehost/shapebox/actions/runs/51756990247/job/160002995256)
verified 484 required passes, including the upgrade responder and five
disclosure refusal cases. The full unit job logged 26 skips.

The [paired history fixture](../../../internal/nodeteardown/retained_pair_linux_test.go)
first requires the planner to refuse reuse with existing markers. It
assembles two disposable outputs in temporary test directories, with
separate original verification records. The disclosure callbacks are
simulated. The fixture cannot establish independent custody or grant
permission to move or remove any installed archive.

At `72e196161`, the [hosted Linux service tests](https://github.com/Shapehost/shapebox/actions/runs/51758812150/job/160008899412)
verified 490 mandatory passes. All five two-installation cases passed,
including refusal on swapped records, either failed disclosure and a
missing proof. The broader unit job logged 26 skips.

At `22c25d7ea`, the [joint inventory fixture](https://github.com/Shapehost/shapebox/actions/runs/51759624506/job/160011526337)
logged 710 passes without skips. Both ordinary and paired enrollment
matched one verified teardown receipt to the historical SQL disclosure
under the DATA lock. All ten reviewer regressions passed. The child
supplied the initial journal digests and used synthetic workspace data.
Independent installed custody and multiple installed histories remain open.

## Ordinary pre-apply observations on 25 December

At `5ba5c2bea`, the [hosted PostgreSQL and Linux job](https://github.com/Shapehost/shapebox/actions/runs/51761173246/job/160016510823)
logged 725 passes without skips. The ordinary fixture verified three
fresh pre-apply replies under the caller’s existing DATA lock for each
restart setting. A review signature could not substitute for a pre-apply
signature with the same nonce. Losing either administrator or changing
the custody digest before or during signing withheld the response.
The qualified paired fixture also refused either disabled administrator
even when the administrator role remained assigned.

Two disposable SQL installations supplied separate enrollments, approvals
and histories. Both original positions passed. Exchanging the records,
approvals, enrollment evidence, histories or position-specific requests
failed. The shared DATA identity and file digests in this test were
synthetic. The locked two-installation fixture and the SQL comparison
remain separate. No installed archive was reviewed or modified.

## Hosted heartbeat recovery on 25 December

At `c156c4a49`, the [general workflow](https://github.com/Shapehost/shapebox/actions/runs/51739353387)
passed all fourteen active jobs on hosted Linux. The infrastructure
pilot was skipped. The [schema 109 restore job](https://github.com/Shapehost/shapebox/actions/runs/51739357973/job/159946406705)
recorded 133 passes without skips. At `57f1205fe`, the
[expanded restore job](https://github.com/Shapehost/shapebox/actions/runs/51740036083/job/159948565898)
recorded 134 passes without skips, including the new future heartbeat
case during takeover. Both runs passed three Android capture replays,
reported no leftover test databases or roles and stopped both servers.
The general workflow preceded the preview stream regression test.

## Managed PostgreSQL restore and scheduled copy

The non-root [restore runner](../../../scripts/ci/restore-tests.sh)
now requires nine additional passes across four tests. A focused local
PostgreSQL 16 run with the race detector passed all nine without skips.
Both clusters passed the database and role cleanup checks and stopped.
Public and named schema restores matched the superuser baseline. The
tests also exercised missing privileges, a grant and retry, a non-superuser
restore check and recovery from a local copy after pruning. Other client
major versions were simulated. Off-site durability and installed recovery
remain unverified by these fixtures.

At `b8955de61` the [hosted PostgreSQL 16 run](https://github.com/Shapehost/shapebox/actions/runs/51744560179/job/159963057035)
recorded 143 passes and no skips, including all nine new cases. The
runner found no leftover restore target, temporary source database or
test roles. Both servers stopped.

The [hosted disk recovery](../../reports/scheduled-fenced-2026-12-16.md#hosted-disk-recovery-on-25-december)
at `e5c18ec72` passed after correcting the target fixture locale. The
restore job recorded 145 passes without skips. M7-01 still needs a
separate installation, independent key custody and measured objectives.

## Two disclosures under one DATA lock on 25 December

At `c89a15634`, the [joint inventory job](https://github.com/Shapehost/shapebox/actions/runs/51764856642/job/160028296865)
logged 732 passes without skips. The isolated Linux child bound both
installer records to their reserved node IDs. The PostgreSQL parent
kept separate approvals and audit histories. The locked review accepted
the original pair and refused the other installation’s audit rows at
either position. The child checked exclusive DATA ownership around each
response and verified the journals and archives after review. These were
temporary files. The child supplied the initial journal digests, so this
does not establish custody of any retained installation.

The [Linux unit job](https://github.com/Shapehost/shapebox/actions/runs/51764856591/job/160028297389)
verified 495 required passes, including all four upgrade journal cases.
The initial and post-rollback histories passed two challenges. A file
replacement between challenges and drift during the second response
both required recovery. The broader job reported 26 skips. The journal
tests did not deliver a report or acknowledge a running service.

## Independent Linux AMD64 payload builds on 25 December

The [reproduction run](https://github.com/Shapehost/shapebox/actions/runs/51765848121)
tested merge `357063b5a226f63b2aa1c7615b6de84dee1bd34e` for head
`eec89a4b63df76c8f7c6f32ce260ed3272d6d072`. Two GitHub-hosted VMs
fetched and verified modules in fresh caches and ran the format 4 build,
verification and extraction checks with the pinned Go 1.27.3 image.
The [comparison](https://github.com/Shapehost/shapebox/actions/runs/51765848121/job/160032278539)
required distinct key IDs. The manifests differed and both jobs recorded
the same payload digests.

| CI payload | SHA-256 |
| --- | --- |
| Linux AMD64 archive | `a9b1b232463b67548296548a7d7352134dbe4effd6016f76a7d22d28116b996d` |
| Shapebox companion | `17c11970a1395ad10759637131b8f50d2e377f22b1e5ff835cc2eccb9b5cf0ae` |

This result covers the test merge and the CI compatibility declaration.
It provides no production signature, distribution artifact or installed
verification. Recheck a release candidate at its own commit.

## Selection before a locked inventory review on 25 December

At `0292e221a` the [joint test](https://github.com/Shapehost/shapebox/actions/runs/51766869904/job/160034824645)
logged 732 passes and no skips. With disposable installation records,
the caller had to hold an exclusive DATA lock. A descriptor without a
lock and a shared lock both failed. Under the exclusive lock, a rehashed
prior plan, wrong digest, changed confirmation, check request and resume
request all failed before a fresh authority call. The exact request
reached the second comparison. This read-only fixture neither applied a
plan nor established custody for the retained archives.

## First upgrade report on 25 December

The [Linux unit job](https://github.com/Shapehost/shapebox/actions/runs/51768299512/job/160039401346)
at `0292e221a` confirmed 509 distinct required passes. Both first-report
groups passed, including changes to the journal path, device or inode,
marker replacement during either refresh, and drift in the second
observation. The planning responder refused a terminal marker. The reader
rejected a first-report signature used for planning or with altered
capability bytes. Mismatched authorization, issuer and witness inputs
also failed. The wider unit run logged
26 skips. The fixture did not acknowledge a report or establish
exclusive service ownership on an installed host.

## Recovery point selection on 25 December

At `686b51223` the [separate-cluster restore job](https://github.com/Shapehost/shapebox/actions/runs/51770011387/job/160044849446)
logged 152 passes without skips. A different manifest stopped the
scratch check. The disk fixture rejected the wrong digest before
artifact verification and found no target schema, keys or receipt.
The selected copy passed fenced restore and takeover. The job stopped
the disposable object store and found no leftover target database,
temporary source database or test roles. The fixture supplied the
expected digest. An operator still needs a separately retained record
for the selected recovery point.

## Launch intervals on 25 December

At `f0d83bfc1` the [Linux source guards](https://github.com/Shapehost/shapebox/actions/runs/51769621041/job/160043709352)
passed 210 cases, including the launch budget before copying, cancellation
after simulated root and data clones exceeded their budget, and selection of the longest interval
before rounding. The privileged transition test skipped. These fixtures
do not identify the cause of the earlier installed launch delay.

### Independent candidate inputs and preview issuance on 25 December

The [release verifier tests](../../../internal/release/review_test.go)
passed with matching inputs and rejected a different commit or archive
signed by the same key for the same version. The CLI receipt and
metadata tests passed with and without the [reviewed pair](../../signed-release-archives.md#verify-a-reviewed-candidate).
These local fixtures establish no production publisher custody.

With PostgreSQL 16.16 and the race detector, `TestCustomerPreviewProof`,
`TestObserveCustomerProof` and `TestCustomerPreviewWithdrawal` passed,
including withdrawal during audit commit and rollback. They used
in-memory reviews. The [Linux file handoff](../../design/customer-preview-domains.md#linux-review-before-dns-verification)
and [helper listener check](../../design/upgrade-report.md#listener-identity-during-generation-review)
require separate Linux evidence. No customer delegation or installed
upgrade was exercised.

### Interruption boundaries and upgrade observations on 25 December

On `541e1072d`, the [Linux joint fixture](https://github.com/Shapehost/shapebox/actions/runs/51782927803/job/160086320144)
passed the four restart deadline cases during root and data copies. The
stop fixture also passed `exit_after_work`, which exits the child after
the work directory sync and checks the pending stop and reservations.
The [node client](https://github.com/Shapehost/shapebox/actions/runs/51782927901/job/160086321559)
passed import and export contention under backoff and cancellation.
The [guest file cases](https://github.com/Shapehost/shapebox/actions/runs/51782927901/job/160086321705)
passed exits before refusal, unlink and release. These process exits
simulate interruption without testing loss of storage power.

All 27 local `TestUpgradeReportGeneration` cases passed. They compared
signed targets with synthetic observations, including changed host,
workspace, policy and artifact fields. The [running replacement review](../../design/upgrade-report.md#comparing-a-running-replacement)
still needs Linux execution and separate installed evidence.

### Retained disclosures and running upgrade fixtures on 25 December

The local PostgreSQL 16 race run passed `TestTeardownExportSuccessor`
and `TestTeardownRetainedDisclosurePair`. The latter used four fresh
custody challenges for two successful reads. It refused replay, reordered
pins, an altered successor, cancellation and a missing final response.
The [custody fixture](../../design/teardown-freshness.md#custody-of-the-complete-disclosure-list)
cannot supply missing evidence for the 32 retained markers.

At `0fabe1c7d`, the [Linux unit job](https://github.com/Shapehost/shapebox/actions/runs/51784670532/job/160091943252)
passed both node-account probes with the actual CLI and all seven
`TestUpgradeFirstReportFiles/live_*` cases. The latter used simulated
process observations. Installed systemd transitions remain unverified.

At `cd2d521b7`, the [restore job](https://github.com/Shapehost/shapebox/actions/runs/51783765539/job/160089025991)
passed `TestCustomerDNSReviewHandoff` with a pinned file and simulated DNS.
The [build comparison](../../reports/merged-build-2026-12-14.md#reviewed-verifier-inputs-on-25-december)
covers the CI test merge only.

### Mixed assignment comparison on 25 December

S04 adds a [read-only comparison](../../design/teardown-inventory-issuer.md#mixed-owner-evidence-within-one-installation)
for a snapshot pair and an ordinary assignment in the same installation.
The joint test requires three fresh pre-apply responses and refusal on a
new attempt when the second administrator loses privileges. Linux vet
passed with integration tags. At `361492207`, the
[hosted joint test](https://github.com/Shapehost/shapebox/actions/runs/51787021389/job/160099405160)
passed the mixed history, including refusal of a changed record pin before
contacting authority and second administrator demotion during review.
The [Linux unit job](https://github.com/Shapehost/shapebox/actions/runs/51787021260/job/160099405710)
passed all six selector cases. The fixture cannot establish independent
custody for the 32 retained markers. No installed action or gate decision
follows from this comparison.

### Installation history and upgrade retries on 25 December

At `1d0c440ff`, the [joint inventory job](https://github.com/Shapehost/shapebox/actions/runs/51785795408/job/160095498611)
passed all eight disclosure custody cases. The [Linux job](https://github.com/Shapehost/shapebox/actions/runs/51785794894/job/160095497475)
passed all twelve mixed assignment binding cases and the missing, refused,
replaced and cancelled disclosure checks for the original installation.

Local PostgreSQL 16 race tests passed the ten
[cold pair cases](../../design/teardown-freshness.md#cold-installation-observations-on-25-december)
and thirteen [completed report retry cases](../../design/upgrade-report.md#comparing-a-retry-after-completion).
The latter used signed grants and seeded outcomes. Two simultaneous
retries left the outcomes and audit count unchanged. The service plan,
report and upgrade grant checks passed with race detection. Linux vet
passed with integration tags. The new node process test awaits hosted CI.

### Upgrade report storage on 25 December

Local PostgreSQL 16 race tests passed the
[settlement cases](../../../internal/machines/upgrade_report_settlement_integration_test.go),
[refusals](../../../internal/machines/upgrade_report_refusal_integration_test.go)
and all thirteen retry cases. Concurrent duplicate reports produced one
event. Conflicting receipts produced one winner. A forced audit failure
left the outcome and audit head unchanged. The generation change case
used a real enrollment heartbeat and preserved its earlier void.
The [private review](../../design/upgrade-report.md#private-settlement-and-locked-observations-on-25-december)
still requires independently verified evidence for installed use.
Four issuer evidence cases passed locally with race detection. Linux
vet passed with integration tags. Hosted Linux lock checks remain pending.

### Upgrade completion evidence on 25 December

At `213ccc0b8`, [Linux CI](https://github.com/Shapehost/shapebox/actions/runs/51788836405/job/160105238150)
passed `TestUpgradeHelperProcess`, `TestUpgradeNodeProcess` and
`TestUpgradeGenerationNodeProbe`. The [joint inventory job](https://github.com/Shapehost/shapebox/actions/runs/51788836389/job/160105315319)
passed all ten `TestTeardownColdInstallationSource` cases.

Local race checks passed the [receipt](../../design/upgrade-report.md#completion-receipt-checks),
historical replay, preflight continuity and report tests. PostgreSQL 16
race checks passed nine completion refusal cases, six settlement cases
and thirteen retries. Both retry paths refused a completion after the
recorded report time despite a later heartbeat. A full receipt requires
intent at or after issuance. Older compact replay still tolerates the
existing clock skew. Linux vet passed with integration tags.

The new locked file comparisons await hosted Linux execution. Fixtures
supply receipt contents and observations. Installed receipt creation,
independent service health checks, authenticated delivery and an approved
handoff remain open. No readiness or milestone decision changed.

### Post-disclosure review and node restarts on 25 December

At `f38c8f309`, [hosted Linux CI](https://github.com/Shapehost/shapebox/actions/runs/51789040272/job/160105835604)
passed all four `TestUpgradeReportIssuerEvidence` cases and ten live
`TestUpgradeFirstReportFiles` cases. That run predates the extended
receipt and [node invocation checks](../../design/upgrade-report.md#running-node-continuity).

Local PostgreSQL 16 race tests passed the four
[cold handoff cases](../../design/teardown-freshness.md#independent-handoff-after-cold-disclosure),
the cold installation source and paired revalidation tests. The exact
successor released the signed inventory. A missing successor, substituted
hash or cancellation after commit withheld the inventory and issuer
state. All four cases recovered from retained signed evidence and
approvals with one disclosure. The fixture simulated custody using the
test database and supplied the installation observation. Independent
custody and continuous ownership of the original DATA lock remain open.

Audit tests and Linux vet with integration tags passed locally. Hosted
Linux verification of restart counts, invocation IDs and main process
start times remains pending. No installed role or gate changed.

### Recovery and soak evidence on 25 December

At `a326a61f5`, [Linux CI](https://github.com/Shapehost/shapebox/actions/runs/51790437787/job/160110298532)
passed the completion file comparison and the compact, inode and generation
refusals. At `d60e66fa7`, [Linux CI](https://github.com/Shapehost/shapebox/actions/runs/51791185680/job/160112690327)
passed the restart and invocation checks, including changed invocation and
start time during live review. The [joint inventory job](https://github.com/Shapehost/shapebox/actions/runs/51791185679/job/160112690162)
passed all four cold disclosure handoff cases.

The [LW12a fixtures](../../../scripts/lab/test_lw12_dr_payloads.py) passed
locally with simulated services. Plain and sealed recovery require the
independently supplied manifest digest. Startup requires the exact CLI
receipt bytes, and cleanup retains the same digest. The evaluator checks
all six startup refusals, including changed whitespace, and withholds
objective judgments on incomplete evidence. The 17 record tests and three
payload pin tests passed. Real recovery CLI tests passed for manifest
forwarding, exact receipt output and a closed output pipe after commit.
No installed restore, independent custody or restored guest boot was tested.

The [soak replay tests](../../../internal/soak/steady_coverage_test.go)
passed under race detection. Single and combined synthetic runs accepted
an explained failure within tolerance and rejected missing errors or
partial readings. Linux canary scripts were skipped locally. The required
uninterrupted 72-hour observation remains open.

### Node startup journal comparison on 25 December

Local race tests passed the [journal](../../../internal/serviceinstall/upgrade_health_journal_test.go),
[time window](../../../internal/serviceinstall/upgrade_health_window_test.go)
and upgrade generation cases. The synthetic rows covered a retained stop,
a changed anchor, repeated starts, process exit, revocation, dropped and
malformed records. A changed clock or a read reaching the 180-second
deadline returned no observation. Linux vet passed with integration tags.

The [Linux reader and process comparison](../../design/upgrade-report.md#journal-evidence-at-node-startup)
still await hosted tests. Installed systemd execution, independent proof
of heartbeat acceptance and recovery after interruption remain open.

### Hosted verification and first heartbeat on 25 December

The [hosted Python job](https://github.com/Shapehost/shapebox/actions/runs/51792501412/job/160116930472)
at `b00ae67` passed all 60 LW12 disaster recovery tests and three pin
checks without skips. The [Linux job](https://github.com/Shapehost/shapebox/actions/runs/51793562493/job/160120282787)
at `5e7967a` passed TestNodeHealthJournalReader, TestUpgradeHealthStage
and TestUpgradeHealthWindow. These verify fixtures and process comparisons.
They do not establish an installed recovery or upgrade.

For the [first heartbeat](../../design/upgrade-report.md#first-heartbeat-during-node-startup),
local race tests passed the record, echo, heartbeat timing, journal and
generation checks. Linux vet passed with integration tags. The client
fixture needs Linux openat2 and could not run on macOS. Hosted client and
root-owned filesystem tests for this change remain pending. The installed
caller, independent acceptance evidence and interruption recovery remain open.

### Locked installation and acknowledgement review on 25 December

The [machines integration job](https://github.com/Shapehost/shapebox/actions/runs/51790437787/job/160110298850)
at `a326a61` passed the package against PostgreSQL 16. The job did not
print individual case results. It predates the new local observer.

Linux vet with integration tags passed for the [cold installation observer](../../design/teardown-freshness.md#local-installation-during-cold-disclosure)
and [heartbeat checks](../../design/upgrade-report.md#first-heartbeat-during-node-startup).
Local race tests passed the portable service comparisons, interruption
cases, response decoding and timing checks. Hosted Linux still needs to
exercise the real DATA lock, installer plan replacement, changed workspace,
directory sync, clock regression and rotation or revocation during sync.
No installed teardown, admission change or release gate is authorized.

### Cold disclosure across PostgreSQL and Linux on 25 December

The [hosted handoff job](https://github.com/Shapehost/shapebox/actions/runs/51791185679/job/160112690162)
at `d60e66f` passed the exact, missing and invalid successor cases and
cancellation after commit. Those cases simulated the local observation.
The [new joint test](../../design/teardown-freshness.md#local-installation-during-cold-disclosure)
uses an isolated Linux process for every local read. Linux vet with
integration tags passed for both packages. The runner selected the new
parent in local test discovery. Hosted execution of both cases and their
children remains pending.

At `6816ce5` the [service tests](https://github.com/Shapehost/shapebox/actions/runs/51794913454/job/160124578188)
passed TestUpgradeNodeHealthAck and TestUpgradeHealthStage/ack_stable.
The [agent package](https://github.com/Shapehost/shapebox/actions/runs/51794913454/job/160124578206)
passed without individual upgrade case results. The interruption runner
now requires named passes for the echo, publication and identity checks.

### Signed cold disclosure custody on 25 December

The [hosted Linux service job](https://github.com/Shapehost/shapebox/actions/runs/51795689100/job/160127056752)
at `cff1c5c` passed the cold installation observer, orphan acknowledgement,
clock regression and both directory sync cases. It predates the joint
cold handoff.

Local race tests passed the [custody verifier and responder](../../../internal/machines/teardown_installation_custody_test.go)
and all seven [PostgreSQL handoff cases](../../../internal/machines/teardown_cold_source_integration_test.go)
on PostgreSQL 16.16. Replaying a signature or changing the final retained
head withheld the response. A changed recovery observation withheld issuer
state. Each case checked that the original export remained the only append.
Integration vet passed. The local cases simulated custody and installation
observations. The [signed handoff](../../design/teardown-freshness.md#authenticating-the-cold-disclosure-successor)
still needs hosted joint verification and independent operator evidence.

### Stopped agent sequence and hosted handoff on 25 December

At `ec5a152` the [joint Linux and PostgreSQL job](https://github.com/Shapehost/shapebox/actions/runs/51796415474/job/160129362512)
passed `TestTeardownJointColdPairedHandoff` for both `exact` and
`drift_after_commit`, with two passes of `TestTeardownColdDirectoryChild`.
The Linux fixture retained the original DATA lock across PostgreSQL review.
The witness was simulated. This run predates signed custody.

The [agent job](https://github.com/Shapehost/shapebox/actions/runs/51796415419/job/160129356774)
at the same revision passed `TestPublishUpgradeAck`,
`TestUpgradeHeartbeatAcknowledgement` and `TestFirstUpgradeHeartbeat`,
including rotation and revocation during file and directory sync.

For S08 the [pre-start comparison](../../design/upgrade-report.md#first-heartbeat-during-node-startup)
now reads the stopped agent's persisted sequence under its existing lock
and checks the original pending marker again during acknowledgement review.
Local race tests passed the initial, qualified and upgrade identity cases.
Linux vet passed with integration tags. Hosted Linux still needs to exercise
the new lock and capture cases. The installed caller, continuous service
ownership and independent control-plane evidence remain open.

### Retained successor and controlled start on 25 December

At `f4f55d8` the [joint Linux and PostgreSQL job](https://github.com/Shapehost/shapebox/actions/runs/51797482951/job/160132749579)
passed all seven signed cold handoff cases, both joint cases and both
child observations. The custodian still used the simulated audit source.

For S04 the [file reader](../../internal/machines/teardown_installation_retained.go)
passed local race tests. PostgreSQL 16.16 passed the seven handoff cases
and four more under the race detector with a fresh reader, replacement
during signing, missing evidence and changed evidence. Recovery preserved
a single export. The fixture simulated initial retention and signing.
Independent custody and a real process restart remain open.

For S08 the [controlled start](../../design/upgrade-report.md#controlled-node-start)
now connects stopped sequence capture and running review under one deadline.
The owner lock guard checks the agent lock acquisition and rejects a
changed descriptor, duplicate call or blocking mode. Local guard tests and
Linux integration vet passed. The root-only startup fixtures need hosted
verification. Installed startup, independent authority and control-plane
corroboration remain open.

### Custodian process exit and deletion admission on 25 December

S04 passed 12 Unix stream cases and 14 PostgreSQL 16.16 cold handoff cases
under the race detector. Three [process cases](../../internal/machines/teardown_cold_process_integration_test.go)
covered fresh signers, exit after signing before reply and digest change
before recovery. Recovery after the lost reply preserved the original
approvals and one audit export. The process cases passed again after
restricting socket inheritance. The isolated Linux installation comparison
still needs hosted evidence. Independent operator custody remains open.

For S08 the [hosted Linux job](https://github.com/Shapehost/shapebox/actions/runs/51799162019/job/160138195666)
at `39e95f9` passed the agent lock, stopped capture and stable acknowledgement
cases. Linux integration vet passed for the subsequent stage-one continuity
and start timing checks. Their Linux fixtures and installed verification
remain open.

For S13 and S14 the [deletion completion test](../../internal/machines/deletion_integration_test.go)
changed the project, action, status, revision, observation, desired state
and request digest separately. PostgreSQL rejected each change without
publishing transitions, completing deletion or releasing resources. The
restored admission completed and replayed. Running deletion with a new
or existing stop, concurrent stop, disposed suspend, outbox rollback
and lost acknowledgement cases also passed under the race detector.

### Heartbeat acceptance and successor publication on 25 December

At `5cd4a4d` the [Linux unit job](https://github.com/Shapehost/shapebox/actions/runs/51799605661/job/160139498685)
passed the helper and controlled start cases. The [joint job](https://github.com/Shapehost/shapebox/actions/runs/51799605718/job/160139498250)
passed all four retained-file cases. This predates the additional stage-one
comparison and subprocess custody tests.

For S08 local PostgreSQL 16.16 race tests passed 21 [acceptance cases](../../internal/enrollment/upgrade_acceptance_integration_test.go)
and both generation invalidation cases. These covered a gap in persisted
attempts, duplicate and aliased capabilities, a deferred commit failure,
certificate overlap and revocation. Portable agent echo and pending record
tests passed under race. Linux integration vet passed. The new lock-loss
and revocation-file tests need hosted Linux execution.

For S04 all 15 [publisher tests](../../internal/machines/teardown_installation_publish_test.go)
and 14 PostgreSQL handoff cases passed under race. The restart case also
checked missing approval, wrong successor, late witness failure, late
administrator removal and exact publication. The issuer retained one
committed export. The fixture simulates trust and custody. Neither this
run nor the heartbeat comparison establishes installed authority.

### Controlled start and offline receipt review on 25 December

At `37e7ff0` the [joint Linux job](https://github.com/Shapehost/shapebox/actions/runs/51800577887/job/160142598401)
passed the process restart, lost reply and pin drift cases and
`TestTeardownJointColdProcessHandoff`. The latter retained the original
fixture DATA across a simulated signer exit before reply. The
[startup job](https://github.com/Shapehost/shapebox/actions/runs/51800577981/job/160142599192)
passed the stage-one restart and invocation timing cases before and
after dispatch.

S08 now checks the [journal prefix](../../internal/serviceinstall/upgrade_start_prefix_linux.go)
before recording startup and pins the saved agent identity through
acknowledgement. Linux integration vet and both CI shell syntax checks
passed locally. The 24 new record cases and eight identity cases still
need hosted Linux execution. Installed startup, single-use delivery and
independent heartbeat evidence remain open.

For L01H all five [offline comparison tests](../../scripts/lab/test_review_ckp22_sanctions.py)
passed with synthetic receipts. The [review procedure](../../runbooks/ckp22-sanction-review.md)
leaves the original payload unchanged. G2 still needs independent review
and published pins. G3 still needs stack-change tooling and approval.
No host action or gate decision followed.

### Stage two journal and hosted evidence on 25 December

At `6111711` the [agent job](https://github.com/Shapehost/shapebox/actions/runs/51801670978/job/160146079528)
passed the first heartbeat cases including lock loss and revocation at
both sync boundaries. The [Linux inventory job](https://github.com/Shapehost/shapebox/actions/runs/51801670975/job/160146079487)
passed the cold successor publisher and all five process restart checks,
including late administrator removal and exact publication.

The [controlled start](../../internal/serviceinstall/upgrade_start_window_linux.go)
now records `node_verified` after the two running observations and
heartbeat comparison. The successful fixture uses both durable appends.
Linux integration vet and shell syntax checks passed locally. The
20 verification record cases and six additional window cases await
hosted execution. The installer still needs one-time startup authority,
an independent control-plane expectation and evidence of agent publication
before installed use. No completion receipt or readiness claim follows.

### Publication confirmation on 25 December

At `e88d685` the [Linux agent job](https://github.com/Shapehost/shapebox/actions/runs/51802548769/job/160148875221)
passed all eight saved identity checks, including identical replacements
at file and directory sync.

S08 now compares [publication confirmation](../../design/upgrade-report.md#publication-confirmation)
with the control-plane result, the acknowledgement file and both process
samples. Portable echo, pending and acknowledgement parsing tests passed
under race. Linux integration vet and both CI shell syntax checks passed.
Thirteen packet cases, five agent cases, seven startup cases and the
[separate-account probe](../../../internal/serviceinstall/upgrade_publication_linux_test.go)
await hosted Linux execution. A fresh installer-owned listener, single-use
startup authorization and independent control-plane delivery remain open.
No installed service ran.

### Single-use startup grant on 25 December

At `e88d685` the [Linux service job](https://github.com/Shapehost/shapebox/actions/runs/51802548769/job/160148875166)
passed all 24 startup record cases, including rollback history,
file and directory sync errors, lock loss and late replacement.

S08 now binds the [startup grant](../../design/upgrade-report.md#single-use-startup-grant)
to the observed invocation and checks the same process after publication.
Linux integration vet and both CI shell syntax checks passed locally.
The 16 transport, 18 agent and 11 installer cases and the updated
separate-account exchange await hosted Linux execution. The ordinary
agent entry point has not changed. Installed command selection, coordination
with qualification, independent control-plane delivery and installed
acceptance remain open.

### Coordinated node startup on 25 December

At `6109e32` the [service job](https://github.com/Shapehost/shapebox/actions/runs/51802990719/job/160150290395)
passed all 20 verification record cases, six verification failure cases
and the combined stable window. At `a755ea0` the [Linux probe](https://github.com/Shapehost/shapebox/actions/runs/51803679244/job/160152477072)
passed the separate-account publication exchange and seven installer
publication cases. The [agent job](https://github.com/Shapehost/shapebox/actions/runs/51803679244/job/160152477121)
passed both sync failures, a missing sender, failed send and file exchange.
These jobs predate the final release handshake.

The installed agent now [waits for installer release](../../design/upgrade-report.md#releasing-the-agent-after-verification)
before qualification. Five controlled heartbeat cases, six cadence cases,
two owner lock checks, Linux integration vet and both CI shell syntax
checks passed locally. The bucket protection, revocation and transient
retry tests skipped on macOS. Hosted Linux must pass them along with the
new service opening, release and separate-account checks. No installed
upgrade ran. The installer apply command, independent control-plane
corroboration and terminal receipt delivery remain open.

### Independent startup confirmation on 25 December

At `9adc4c1` the [Linux service job](https://github.com/Shapehost/shapebox/actions/runs/51804345743/job/160154599806)
passed the separate-account peer, startup exchange and installer grant
cases. The [agent job](https://github.com/Shapehost/shapebox/actions/runs/51804345743/job/160154600279)
passed all 18 startup channel cases. These checks precede the release handshake.

The [registration and confirmation](../../design/upgrade-report.md#registering-the-first-heartbeat-before-the-startup-grant)
now span the installer boundary and a private database implementation.
Local PostgreSQL 16 race tests passed for acceptance, confirmation and
generation invalidation. The [two-store fixture](../../../internal/enrollment/upgrade_confirmation_integration_test.go)
covers a deferred commit failure, cancellation behind a row lock, a
sequence gap, duplicate fields, intervening and superseding posts,
overlap and one-time consumption. Independent review moved the clock
check after the reader acquires the node lock. The schema 110 migration
and four history preservation tests passed, along with release declaration
checks and Linux integration vet. The disposable cluster was removed.
Hosted Linux still needs to exercise the installer cases. Authenticated
delivery, installed apply and terminal receipt handling remain open.

### Issuer checks during startup on 25 December

At `16e433a` the [Linux service job](https://github.com/Shapehost/shapebox/actions/runs/51805566645/job/160158445194)
passed the release exchange, separate-account peer, installer release,
bucket protection, verified revocation and transient retry cases.
The [agent job](https://github.com/Shapehost/shapebox/actions/runs/51805566645/job/160158445203)
passed the service opening and release wait tests.

The [version 40 migration failure](https://github.com/Shapehost/shapebox/actions/runs/51806666888/job/160161948651)
at `c243987` came from the new column in the whole-row comparison.
At `b793d2e` the fixture requires an empty registration while preserving
identity and rotation history. That test and the schema 110 fixture
passed on local PostgreSQL 16.

The [issuer fixture](../../../internal/machines/upgrade_registration_integration_test.go)
and enrollment confirmation passed locally on PostgreSQL 16 with the
race detector. The fixture used two signed grants, refused the stale
issuer head and selected the original envelope after a fresh review.
The replacement generation voided the grant while the confirmation
remained readable once. All 15 named registration subtests passed.
Independent review added a deadline check after registration commit.
Linux integration vet passed. The local cluster was removed.

The [issuer check](../../design/upgrade-report.md#checking-the-grant-used-at-intent)
still needs an independently authenticated installer review. The fixture
supplies that input. Hosted installer tests and an installed exercise
remain separate. No release gate changed.

### Repeated terminal capability on 25 December

At `b793d2e` the [PostgreSQL 16 migration suite](https://github.com/Shapehost/shapebox/actions/runs/51807163793/job/160163665668)
passed after the version 40 fixture correction. The [Linux installer job](https://github.com/Shapehost/shapebox/actions/runs/51807163793/job/160163665420)
passed the stable startup, missing certificate, eight registration
refusals and nine control-plane error or mismatch cases.

The [agent report](../../design/upgrade-report.md#repeating-the-completed-report)
now distinguishes an accepted heartbeat with deferred qualification
from a failed startup. Independent review identified that distinction.
The strict pending and completed parser tests and heartbeat echo test
passed locally under the race detector. Linux integration vet passed.
The [Linux fixtures](../../../internal/nodeclient/upgrade_terminal_linux_test.go)
still need hosted execution. Terminal publication, independent comparison
during delivery, explicit settlement acknowledgement and installed recovery
remain open. No marker was removed on an installed system.

### Local completion journal on 25 December

At `a81c776` the [Linux installer job](https://github.com/Shapehost/shapebox/actions/runs/51807418728/job/160164372682)
passed the stable startup, lost registration authority and control-plane
mismatch cases with the new grant bindings.

The [local completion writer](../../design/upgrade-report.md#writing-the-local-completion-receipt)
now retains the startup descriptors through both final journal writes.
Independent review moved the backup and replacement check before startup.
Six local race tests passed for compact receipt compatibility, extended
receipt validation, plan authority, interrupted replay, generation
continuity and initial installation. Linux integration vet passed.
The [record builder](../../../internal/serviceinstall/upgrade_completion_linux_test.go)
and [write interruption fixtures](../../../internal/serviceinstall/upgrade_completion_write_linux_test.go)
still require hosted Linux execution. No installed apply ran. The earlier
stage observations must come from the apply owner. Marker publication,
restart recovery and authenticated delivery remain open.

### Terminal marker publication on 25 December

At `dbc8b28` the [Linux nodeclient job](https://github.com/Shapehost/shapebox/actions/runs/51808303990/job/160167179032)
passed the package suite. Its verbose subset omitted the terminal heartbeat
cases. The CI scripts now require individual passes for those cases, both
completion suites and [terminal publication](../../../internal/serviceinstall/upgrade_terminal_publish_linux_test.go).

The [release protocol](../../design/upgrade-report.md#releasing-the-agent-after-verification)
now waits for confirmation of the agent's final file checks before the
[installer exchange](../../design/upgrade-report.md#publishing-the-completed-marker).
Local Linux cross-vet and shell syntax checks passed. Five portable race
tests passed for pending and terminal parsing, compact and extended receipts
and heartbeat echo. Hosted Linux evidence for the exchange and separate
service accounts remains pending. Installed apply, independent comparison,
explicit settlement acknowledgement and recovery drills remain open.

### Live terminal comparison on 25 December

At `531e61e` the [Linux installer job](https://github.com/Shapehost/shapebox/actions/runs/51809194084/job/160170002304)
passed `TestUpgradeCompletionRecords` and `TestUpgradeCompletionWrite`.

The [private control-plane comparison](../../design/upgrade-report.md#comparing-the-live-terminal-heartbeat)
now binds settlement to the accepted heartbeat. Three parser tests and
six machines tests passed under the race detector with PostgreSQL 16.16
for the database cases. Linux integration vet passed. The
[live report tests](../../../internal/machines/upgrade_report_live_integration_test.go)
checked a lost reply and conflicting retry, an intervening heartbeat,
inventory drift, cancellation, audit failure, duplicate names, stale
sequence, refusal and retry before settlement. Only the matching receipt
can win competing submissions. The reviewer was a fixture. No approved
delivery channel, installed acknowledgement or marker removal was tested.

### Settlement acknowledgement and cleanup on 25 December

At `b793d2e` the [PostgreSQL migration job](https://github.com/Shapehost/shapebox/actions/runs/51807163793/job/160163665668)
passed after the earlier failure. At `85163d5` the
[Linux installer job](https://github.com/Shapehost/shapebox/actions/runs/51810280756/job/160173452279)
passed terminal publication and the separate-account peer test. The
[nodeclient job](https://github.com/Shapehost/shapebox/actions/runs/51810280756/job/160173452211)
passed terminal heartbeat reporting and refused release without the
agent's final file check.

Independent review found that checking only the latest receipt would
miss an earlier damaged record. The [retirement operation](../../design/upgrade-report.md#retiring-an-acknowledged-terminal-marker)
now verifies the chain from the original installation. Five portable
tests and four PostgreSQL 16.16 tests passed under the race detector,
including acknowledgement matching, replay, settlement and retry.
Linux integration vet and shell syntax checks passed. The
[20 retirement cases](../../../internal/serviceinstall/upgrade_terminal_retire_linux_test.go)
await hosted Linux execution. The acknowledgement source remains a
fixture. No installed marker was removed or recovery drill performed.

### Reopening intent and pending publication on 25 December

The private [controlled start](../../design/upgrade-report.md#controlled-node-start)
now takes the verified helper observation and nine earlier stage times.
It syncs reopening intent before publishing the pending pair and keeps
the marker open through startup. Independent review moved the first
agent lock and identity check ahead of the point of no automatic rollback.
The later sequence capture still runs under the agent lock.

Five local race tests passed for pending parsing, snapshot verification,
canonical records, retained rollback intent and completion bindings.
Linux integration vet and shell syntax checks passed. Both unit and
PostgreSQL jobs on `361e526` rejected the stable identity fixture.
It now sets DATA to 0700 and separately checks rejection of 0755. The
[16 reopening and seven identity cases](../../../internal/serviceinstall/upgrade_reopen_linux_test.go)
await hosted Linux execution. The earlier stage writer, installed apply
command, independent confirmation channel and installed drill remain
open. No service was started on an installation.

### Helper verification before reopening on 25 December

At `45ddb1d` the [Linux installer job](https://github.com/Shapehost/shapebox/actions/runs/51811863055/job/160178498533)
passed the terminal retirement suite with the required individual cases.

The [helper review](../../design/upgrade-report.md#helper-health-before-reopening)
now checks the replacement process and generation before the durable
verification record. Independent review added refusal of intervening
node and forwarding transitions. Six local race tests passed for pending
parsing, independent snapshots, canonical records, rollback intent,
completion bindings and generation comparisons. Linux integration vet
and shell syntax checks passed. Hosted Linux evidence remains pending
for 31 helper health cases, 15 journal cases and a generation mismatch
between stages. The stopped resource-envelope path remains blocked
pending a design decision. No installed apply or rollback ran.

### Replacement helper startup on 25 December

The private [installer](../../design/upgrade-report.md#helper-health-before-reopening)
now starts the replacement helper once after checking the swapped files,
releases and stopped services. It records startup before verification and
uses one 60-second budget across both steps. It refuses resource-envelope
installations before dispatch.

Linux integration vet, shell syntax and six portable race tests passed.
Hosted Linux execution is pending for [30 dispatch and six continuity cases](../../../internal/serviceinstall/upgrade_helper_dispatch_linux_test.go)
and [15 startup journal cases](../../../internal/serviceinstall/upgrade_helper_record_linux_test.go).
The swap writer, installed command, recovery and installed drill remain
open. No installed services changed.

### Service file swap on 25 December

On `53b6ea3` the [Linux unit job](https://github.com/Shapehost/shapebox/actions/runs/51813857222/job/160184874294)
passed reopening and all seven identity cases, including private and
shared DATA. The [PostgreSQL job](https://github.com/Shapehost/shapebox/actions/runs/51813857222/job/160184874350)
also passed.

The [swap writer](../../design/upgrade-report.md#swapping-the-service-files)
now connects the authenticated swap intent to replacement helper startup.
Local Linux integration vet, shell syntax and six portable race tests
passed. Hosted execution remains pending for [21 file cases](../../../internal/serviceinstall/upgrade_swap_files_linux_test.go),
[22 manager cases](../../../internal/serviceinstall/upgrade_swap_reload_linux_test.go)
and [15 swapped record cases](../../../internal/serviceinstall/upgrade_helper_record_linux_test.go).
The earlier backup and intent writer, installed command, rollback and
installed drill remain open. No installation changed.

### Original helper stop and swap intent on 25 December

The [Linux unit job](https://github.com/Shapehost/shapebox/actions/runs/51813998119/job/160185296634)
at `071047d` passed helper health, helper verification records and the
stage one generation mismatch case.

The [stop step](../../design/upgrade-report.md#stopping-the-original-helper)
requires a thawed original helper and verifies empty or absent service
groups before the swap. Nine portable race tests, Linux integration vet
and shell syntax passed. Hosted Linux evidence remains pending for
[31 stop cases](../../../internal/serviceinstall/upgrade_helper_stop_linux_test.go)
and [30 journal cases](../../../internal/serviceinstall/upgrade_helper_record_linux_test.go).
The freeze adapter and startup path still need a common supported host
configuration and continuous lock ownership. No installed drill ran.

### Freeze handoff on 25 December

The [startup job](https://github.com/Shapehost/shapebox/actions/runs/51814721295/job/160187660481)
at `3f11f9a` passed helper dispatch, peer continuity and startup records.
The [swap job](https://github.com/Shapehost/shapebox/actions/runs/51815418779/job/160189852603)
at `fce1444` passed service file replacement, manager reload and swapped records.

The [private handoff](../../design/upgrade-report.md#from-thaw-to-helper-shutdown)
keeps the original service locks across thaw, durable quiescence and entry
to shutdown. Policy-only installations use separate live control readings
and a fresh generation after thaw. Independent review caught the need to
compare the original helper executable when the installer runs separately.
Envelope installations remain held before publication.

Linux integration vet for both packages, shell syntax and nine portable
race tests passed. Hosted Linux evidence is pending for 14 handoff cases,
15 journal cases, four policy-only observation cases and seven control
input refusals. The earlier publisher, installed command, rollback and
installed drill remain open. No installed operations ran.

### Admission closure on 25 December

The [Linux job](https://github.com/Shapehost/shapebox/actions/runs/51816122667/job/160192110340)
at `1fba87e` passed the helper stop, stopped record and swap intent tests.
At `bc0c13b` the source guards caught two live-range fixture PIDs and an
outdated executable check. Both targeted guards passed locally at
`2eb24c257`, including checks of the helper and installer executable paths.

The [admission step](../../design/upgrade-report.md#closing-admission)
now runs between verified staging and the helper freeze. Linux integration
vet, shell syntax and nine portable race tests passed. Hosted Linux coverage
is pending for 33 stop cases and 15 journal cases. Intent publication,
target staging, installed apply, rollback and installed evidence remain open.
No installed service or lab operation ran.

### Target staging on 25 December

Both the [inventory guard](https://github.com/Shapehost/shapebox/actions/runs/51817903849/job/160197899963)
and [unit suite](https://github.com/Shapehost/shapebox/actions/runs/51818386491/job/160199385986)
reported unvalidated release path inputs. The local Linux source inventory
passed at `4e5b5b6b6` and `fbf7a49c2` after validating both service
observation inputs and the executable path.

The [staging implementation](../../design/upgrade-report.md#staging-the-target-release)
now carries the verified target into admission closure. Hosted Linux tests
cover 24 release cases, 18 staged record cases and three additional stopped
agent cases. Results are pending. The local inventory guard, Linux integration
vet, shell syntax and nine portable race tests passed. Intent and backup
publication, the installed command, rollback and installed evidence remain
open. No installed operations ran.

### Upgrade intent on 25 December

The hosted source guards and unit suites passed at `4e5b5b6b6` and
`fbf7a49c2`. The [handoff job](https://github.com/Shapehost/shapebox/actions/runs/51818938650/job/160201123896)
passed the freeze transition, forward observations and quiescence record.
The [admission job](https://github.com/Shapehost/shapebox/actions/runs/51819073183/job/160201632329)
also passed the node stop and admission record tests.

The [intent publisher](../../design/upgrade-report.md#recording-intent)
now connects the plan, protected originals, journal and target staging under
the service locks. Local Linux integration vet, the path inventory guard,
shell syntax and nine portable race tests passed. Hosted Linux evidence
remains pending for 20 plan cases, 25 backup cases, 18 intent cases and
two publication sequences. Installed preflight and command integration,
rollback, recovery and installed proof remain open. No host operation ran.

### Installed upgrade preflight on 25 December

The [locked preflight](../../design/upgrade-report.md#installed-preflight-under-the-installer-lock)
now carries verified history into the private forward writer without
releasing DATA. It checks the original receipt, current service files,
live processes, certificate and host, and calls the drain check before
any journal publication. The command remains disabled. No installed drill
ran and no release gate changed.

The local path inventory, Linux integration vet, shell syntax and nine
portable race tests passed. Hosted Linux evidence is pending for 20
handoff cases, 22 directory cases, six journal transitions and 17 file
and configuration cases. The [staging guard](https://github.com/Shapehost/shapebox/actions/runs/51819457312/job/160202750457)
and [publication guard](https://github.com/Shapehost/shapebox/actions/runs/51820272614/job/160205368166)
passed. Those jobs alone do not establish installed behavior.

### Stopped upgrade rollback intent on 25 December

The private [rollback intent path](../../design/upgrade-report.md#rollback-intent-during-a-stopped-swap)
rechecks stopped services, release files, live forms and immutable
backups before appending to the held swap prefix. A failed or uncertain
append requires recovery. S08 remains open for restoration, service
health, terminal evidence and installed drills. Installed apply remains
disabled.

Linux integration vet, shell syntax, path inventory and portable race
tests passed locally, including interruption and backup comparisons.
Hosted Linux execution is pending for 35 journal cases and five file
reviews. Linux unit logs confirmed the staged record and release tests
on [94e43c5](https://github.com/Shapehost/shapebox/actions/runs/51819457312/job/160202750533)
and the plan, backups, intent and publication chain tests on
[1b68050](https://github.com/Shapehost/shapebox/actions/runs/51820272614/job/160205368228).

### Restoring stopped service files on 25 December

[Stopped restoration](../../design/upgrade-report.md#rollback-intent-during-a-stopped-swap)
now copies each verified backup under the original service locks after
a durable rollback intent. It verifies and reloads the original units
only when the forward reload has never been dispatched. Both services
remain stopped. S08 still requires later failure handling, verified
restart, terminal evidence and installed drills. No installed action ran.

Local Linux integration vet, shell syntax, host path inventory and nine
portable race tests passed. Hosted Linux execution is pending for 22
file cases and nine restoration sequences with a simulated manager.
The [preflight unit job](https://github.com/Shapehost/shapebox/actions/runs/51821454998/job/160209132086)
on `9065789` passed the original file, configuration, handoff, journal
and directory preparation suites.

### Restored helper health on 25 December

The private [rollback path](../../design/upgrade-report.md#restored-helper-health)
can start and verify the original helper after a verified restoration.
It checks the source executable, generation, stopped node and forwarding
continuity. The node stays drained. Installed apply remains disabled.
S08 still needs node restart and heartbeat evidence, later failure handling,
terminal receipts and installed recovery drills.

Local Linux integration vet, host path inventory, shell syntax and nine
portable race tests passed. Hosted Linux execution is pending for 33
restored health cases and 12 start sequences. No installed service ran.

### Source node health on 25 December

The private [legacy comparison](../../design/upgrade-report.md#legacy-source-node-health)
checks the source processes and generation around the journal heartbeat
gate. Local Linux integration vet, host path guard, shell syntax and ten
portable race tests passed, including 13 legacy journal cases. Hosted
execution is pending for 18 source review cases, six helper checks
and two service result refusals. S08 remains open for authenticated
legacy selection, modern rollback heartbeat proof, startup, terminal
receipts and installed drills. No installed action ran.

[Rollback intent](https://github.com/Shapehost/shapebox/actions/runs/51822360688/job/160212029444)
passed both Linux suites on `1945fe1`. The [restoration job](https://github.com/Shapehost/shapebox/actions/runs/51822924034/job/160213819366)
on `98c4de1` failed all nine sequences at service lock acquisition.
The fixture used a writable ancestor. Revision `e0be42a` moved the
fixture under the protected test root and `bc08e8b` carries the fix
into helper recovery. The production lock checks remain unchanged.

### Initial source compatibility on 25 December

The [class II reader](../../design/node-service-upgrade.md#independent-historical-release-verification)
accepts a signed initial Shapebox format 4 archive without compatibility
metadata only for source use. The proposal and replay paths compare the
authorized generation with the reconstructed v2 preflight policy. The
installed version bounds downgrades when its data floor is unspecified.
The rename still requires reinstall. Protocol selection, rollback startup,
terminal receipts and installed evidence remain open for S08.

The local race run passed 15 selected suites, including five catalog and
nine source policy cases. Linux integration vet, path guard and shell
syntax passed. The [corrected restoration tests](https://github.com/Shapehost/shapebox/actions/runs/51823764288/job/160216621215)
and [PostgreSQL integration](https://github.com/Shapehost/shapebox/actions/runs/51823764288/job/160216621165)
passed on `e0be42a`. No installed drill ran.

### Candidate generation failure on 25 December

S08 now covers a [failed generation probe](../../design/upgrade-report.md#candidate-generation-failure-before-admission-reopens)
between a recorded helper start and verification. The private writer
checks rollback eligibility and records intent before a single stop.
It requires a fresh stopped observation before restoring the source.
Linux CI requires 29 stop cases and five recovery sequences, including
a lost reply and a changed journal. The path guard, shell syntax,
Linux integration vet and 15 selected portable race suites passed locally.

The [Linux restoration job](https://github.com/Shapehost/shapebox/actions/runs/51823900272/job/160217063241)
passed the stopped swap, source dispatch and helper health tests on
`bc08e8b`. The [legacy health job](https://github.com/Shapehost/shapebox/actions/runs/51824434941/job/160218630908)
passed the helper invocation, journal and legacy node checks on `9bae06b`.
Node restart, independent heartbeat evidence and a terminal outcome
remain open. No installed drill ran.

### Unverified node startup on 25 December

The private S08 writer now retains [failure evidence](../../design/upgrade-report.md#node-startup-failure-after-reopening)
when node dispatch or stage 2 fails with the original journal still held.
It keeps admission uncertain. Operator reconciliation, rollback outcomes,
independent confirmation transport and installed rehearsals remain open.

All 18 selected portable race suites passed, including the compact receipt
byte check, completion validation and the two permitted unverified prefixes.
Linux integration vet, shell syntax and the host path guard passed. CI
requires 17 Linux failure receipt cases. The earlier [Linux unit job](https://github.com/Shapehost/shapebox/actions/runs/51825369935/job/160221605322)
passed both catalog suites and the source policy tests on `a80843a`.
No installed action ran.

### Failed source helper restart on 25 December

S08 records [rollback failure](../../design/upgrade-report.md#source-helper-restart-failure)
after a dispatched source helper start fails or its generation cannot be
verified. Either supported rollback prefix requires restored service files,
a retained staged release and the original journal. The writer stops after
one attempt. Successful node rollback, earlier failure paths, independent
heartbeat confirmation and installed rehearsals remain open.

The local race run passed 19 selected suites, including both failure
receipt forms and compact completion compatibility. Linux integration
vet, shell syntax and the host path guard passed. CI requires 16 Linux
writer cases. No installed drill ran.

### Restored unit failures on 25 December

S08 now covers [verification and reload command errors](../../design/upgrade-report.md#restored-unit-verification-and-reload-failures)
after file restoration on both rollback paths. The writer stops without
retrying the reload or starting the helper. It retains failure evidence
when the original observations still hold. Interrupted file restoration
and successful node rollback remain open.

The [Linux job on 9a5333e](https://github.com/Shapehost/shapebox/actions/runs/51826256147/job/160224424789)
passed candidate stop, candidate recovery and both helper health suites.
The expanded tests require 13 stopped swap cases and nine candidate
recovery cases in hosted CI. Local checks passed for Linux integration
vet, the path guard, shell syntax and 19 portable race suites. No installed
action ran.

### Retained failure review on 25 December

The private S08 [read-only review](../../design/upgrade-report.md#reviewing-a-retained-failure-receipt)
compares both failure outcomes with independently supplied digests,
the authenticated prefix, release executables, backups and live forms.
Neither outcome authorizes a service operation. Obtaining the external
receipt evidence, operator reconciliation and installed drills remain open.

The path guard, shell syntax, Linux integration vet and 20 selected race
suites passed locally. Hosted CI requires 13 unverified node cases and
16 rollback failure cases, including changes during the final issuer
challenge. No installed drill ran.

### Retained custodian inputs on 25 December

S04 now checks the [retained digest and witness](../../design/teardown-freshness.md#retained-inputs-across-signing-on-25-december)
through the challenge. Four local race suites passed, including 22
digest and witness cases. The process handoff passed with the race
detector on disposable PostgreSQL 16.16 in 4.74 seconds. It covered
restart, loss of a signed reply, digest drift before recovery and seed
drift during signing. Linux integration vet and fixture runner syntax
passed. The database stopped and the disposable files were removed.
No installed teardown or lab operation ran. Independent custody and
the two administrator checks on each installation remain open.

For S08 the [Linux job on cfebc25eb](https://github.com/Shapehost/shapebox/actions/runs/51827455158/job/160228271277)
passed the rollback failure, unverified startup and completion writers.

### Journal writer process death on 25 December

S08 added [68 supervised interruption cases](../../design/upgrade-interruption-review.md#process-death-during-a-journal-append).
Hosted Linux CI requires a named pass for every case. Local checks passed
for the host path inventory, Linux integration vet, shell syntax and 23
portable race tests covering interruption, receipts, helper timeouts,
release policy and plan records. The [Linux log on 0a89a0b7c](https://github.com/Shapehost/shapebox/actions/runs/51830098620/job/160236689848)
records 68 distinct passing process-death cases. Installed interruption drills and independent review remain open.

### Legacy source selection on 25 December

S08 now [checks the source identity](../../design/upgrade-report.md#legacy-source-node-health)
before the legacy rollback health comparison. The portable fixture
verifies a signed initial archive and a receipt-derived preflight policy.
All 15 selection cases passed within 24 local race tests. Linux integration
vet, the host path guard and shell syntax passed. The [Linux log on 8b1e3d07d](https://github.com/Shapehost/shapebox/actions/runs/51830843265/job/160239069496)
records all 21 legacy health cases passing, including refusal of missing
approval, a modern source or a different manifest before process and
journal observations.
The fixture supplies both identity pins. Independent evidence of a
specific installed release's protocol remains outstanding.

The [Linux unit log on ac6898664](https://github.com/Shapehost/shapebox/actions/runs/51828567376/job/160231820388)
records passes for TestRecoverStartedCandidate, TestRestoreStoppedSwap,
TestReviewUnverifiedLocked and TestReviewRollbackFailureLocked. Those
fixtures cover recovery and failure review. No installed restart,
modern rollback heartbeat or successful rollback receipt was verified.

### Restored node dispatch on 25 December

S08 added [one start attempt under the rollback lock](../../design/upgrade-report.md#restored-node-dispatch-under-the-rollback-lock).
Hosted Linux CI requires 21 restart cases including rollback after swap
intent or candidate startup, an unlocked open descriptor, a replaced
journal, loss of authority and a clock regression after health review.
Local Linux integration vet, shell syntax, host path checks and 24
portable race tests passed. The restart cases await hosted execution.
Installed service ownership, independent source identity, modern heartbeat
proof and the successful rollback receipt remain open.

The [Linux job on de5b36678](https://github.com/Shapehost/shapebox/actions/runs/51827952624/job/160229844276)
passed TestRecoverStartedCandidate and TestRestoreStoppedSwap.
For S04 the [PostgreSQL 16 and Linux job on 47d6c9615](https://github.com/Shapehost/shapebox/actions/runs/51829339057/job/160234282062)
passed TestColdSuccessorInputs, TestTeardownColdProcessHandoff and
TestTeardownJointColdProcessHandoff. Independent provisioning and
two-administrator review for each installation remain open.

### Successful rollback receipt on 25 December

S08 added a [private receipt writer](../../design/upgrade-report.md#successful-rollback-receipt)
for the same attempt that verified the restored node. Local Linux
integration vet, shell syntax, host path checks and 25 portable race
tests passed. The receipt tests distinguish successful rollback from
completion, failed rollback and unverified startup. Hosted Linux CI
requires 21 publication cases including changed health evidence, process
drift, marker conflicts, interrupted syncs and refusal of a second write.
Those cases await execution. The reader, independent observation and
installed drill remain open.

### Restored generation review on 25 December

S08 added a [read-only comparison](../../design/upgrade-report.md#read-only-review-of-successful-rollback)
of a retained successful rollback receipt with the authenticated attempt,
both release files and the running source generation. Hosted Linux CI
requires 30 named cases including changes during the second process
sample. The fixture uses signed archives and simulated process evidence.
Local Linux integration vet, shell syntax, host paths and 25 portable
race tests passed. Hosted reader execution, independent release and
heartbeat evidence, inventory advancement and installed drills remain open.

### Signed rollback history on 25 December

S08 verified all 21 named restart cases in the [Linux job](https://github.com/Shapehost/shapebox/actions/runs/51831706932/job/160241814439)
at `e2daf1165`. The [signed history reader](../../design/upgrade-report.md#signed-rollback-history)
passed 21 portable cases including fresh challenges after both swap
intent and candidate startup. Each side needed separate source approval.
The local run passed 38 top-level race tests, Linux integration vet,
host path checks and shell syntax checks. Hosted CI must still run the
23 installed preflight cases. The fixtures cannot establish independent
custody, issue a new production snapshot or prove installed recovery.

### Rollback inventory proposal on 25 December

S08 confirmed all 21 named receipt publication cases in the [Linux job](https://github.com/Shapehost/shapebox/actions/runs/51832368933/job/160243913499)
at `e2f8753c6`. The [unsigned proposal](../../design/upgrade-report.md#rollback-inventory-proposal)
now checks the externally retained predecessor and replays the proposed
history between process samples. Local verification passed 38 portable
race tests, Linux integration vet, shell syntax and host path checks.
Hosted Linux CI requires 11 additional cases including both rollback
paths, fixture signing and replay, changed proofs and late lock loss.
These cases await execution. Independent health verification, signing
custody, promotion and installed recovery remain open.

### Rollback inventory witness on 25 December

S08 confirmed 30 named rollback review cases at `05ec56816` in the
[Linux job](https://github.com/Shapehost/shapebox/actions/runs/51833061426/job/160246153111).
The [inventory witness](../../design/upgrade-report.md#rollback-inventory-witness)
passed 27 signing cases within 38 top-level portable race tests. The
successful fixture matched a separately signed snapshot byte for byte.
Changes to the predecessor, issuer, heartbeat evidence or journal during
signing yielded no successor. Linux integration vet, shell syntax and
host path checks passed. The fixture supplied all keys and observations.
Independent capture, custody, promotion and installed recovery remain open.

### Rollback evidence capture on 25 December

S08 added [in-memory capture](../../design/upgrade-report.md#capturing-rollback-evidence)
of the verified restart evidence and requires a separate observation
around receipt publication. Local Linux integration vet, shell syntax,
host path checks and 47 portable race tests passed, including journal
buffer reuse. Hosted Linux CI requires ten observer refusal cases and
signed replay of both published rollback paths. Execution is pending.
The signing fixture uses the same disposable installation and synthetic
process evidence. Independent collection, durable promotion and installed
recovery remain open.

### Conditional rollback promotion on 25 December

S08 verified 23 installed preflight cases at `ef29cdc5e` in the
[Linux job](https://github.com/Shapehost/shapebox/actions/runs/51833994850/job/160249105133)
and 11 proposal cases at `4e197f1ed` in the
[following job](https://github.com/Shapehost/shapebox/actions/runs/51834636921/job/160251152641).

The [conditional promotion tests](../../design/upgrade-report.md#conditional-rollback-inventory-promotion)
passed 19 witness cases and 21 directory cases within 48 top-level
race tests. They covered competing writers, lost replies, cold reopen
after sync errors and changes during readback. The foreign-owner check
skipped locally and requires an explicit pass in Linux CI alongside the
two published receipt replays through a reopened digest store. Linux
integration vet, host paths and shell syntax passed. Independent custody,
durable signed observation storage and installed recovery remain open.

### Signed inventory archive on 25 December

S08 verified 27 signing cases on [Linux at 204f7f746](https://github.com/Shapehost/shapebox/actions/runs/51835301152/job/160253279282).
The [source guard](https://github.com/Shapehost/shapebox/actions/runs/51836718497/job/160257856623)
flagged the new custodian lock. Commit `4af730ff3` classified the private
directory separately from owner workspaces and restricted the exact
descriptor, mode and number of acquisitions. All six local owner lock
tests passed.

The [signed archive](../../design/upgrade-report.md#signed-inventory-archive)
passed 25 local cases including cold reopen, sync errors, malformed
lengths and changed file identity. The run passed 52 top-level race tests
including ticket retirement, plus Linux integration vet, shell syntax and
host paths. The two foreign-owner cases skipped locally and require Linux
CI. Hosted verification also covers both rollback paths with the archive
and digest directories reopened separately. Independent retention and
installed recovery remain open.

### Reopened inventory challenges on 25 December

S08 verified ten observer refusals and both signed receipt replays in the
[Linux job at b4cbbd62e](https://github.com/Shapehost/shapebox/actions/runs/51835982965/job/160255459712).
The [stored responder](../../design/upgrade-report.md#serving-a-reopened-inventory)
now checks the externally retained digest across both replays. Hosted CI
requires 21 planning cases, including removal of a complete suffix, and
six first-delivery cases. These Linux cases await execution. The local
run passed 52 top-level race tests, owner lock and host path guards,
shell syntax and Linux integration vet. Two ownership cases require root
and skipped locally. Independent custody and installed recovery remain open.

### Stored issuer review on 25 December

S08 verified the [corrected source guard](https://github.com/Shapehost/shapebox/actions/runs/51837207588/job/160259428633)
and [Linux tests at 4af730ff3](https://github.com/Shapehost/shapebox/actions/runs/51837207588/job/160259428744).
All 22 digest directory cases including foreign ownership and 19
conditional promotion cases passed.

The [first report review](../../design/upgrade-report.md#serving-a-reopened-inventory)
keeps the digest lock through both issuer calls. Nine Linux cases require
an exact receipt on success, empty evidence on refusal, retention of the
marker and release of the lock. Hosted execution remains pending.
Local checks passed 52 top-level race tests, owner lock and host path
guards, shell syntax and Linux integration vet. Both foreign-owner cases
skipped locally. Independent custody, installed recovery and retirement
after a prior full rollback remain open.

### Terminal retirement after rollback on 25 December

S08 verified both signed rollback paths in the [Linux job at 4af730ff3](https://github.com/Shapehost/shapebox/actions/runs/51837207588/job/160259428744).
A new two-attempt fixture replays a full rollback followed by a full
completion with a different agent. It checks consumption of both grants,
retention of all three agents and transition from the restored generation
to the new release.

[Marker retirement](../../design/upgrade-report.md#retiring-an-acknowledged-terminal-marker)
checks the signed history before and after confirmation. Hosted CI must
pass 17 Linux cases covering exact settlement, refusal and changes during
confirmation. These cases await execution. The portable run passed 53
top-level race tests. Owner lock and host path guards, shell syntax and
Linux integration vet passed. Two foreign-owner cases skipped locally.
Installed delivery, independent custody and recovery remain open.

### Rollback promotion recovery on 25 December

S08 verified 26 archive cases including foreign ownership in the
[Linux job at 8fdf59df3](https://github.com/Shapehost/shapebox/actions/runs/51837563565/job/160260537643).
The [Linux job at f390386ca](https://github.com/Shapehost/shapebox/actions/runs/51838198444/job/160262589648)
passed 21 planning cases, six first-report cases and both signed
rollback replays against reopened stores.

[Lost reply recovery](../../design/upgrade-report.md#recovering-a-lost-promotion-reply)
passed 21 local cases within 53 top-level race tests. A fixture lost
the response after a successful append, closed both stores and verified
the commit without another write. The Linux replay cases now require
the same recovery on both rollback paths and preservation of the
original pin file. Hosted execution of those changes remains pending.
Owner lock and host path guards, Linux integration vet and shell syntax
passed. Two ownership cases skipped locally. Independent confirmation,
protected custody and installed recovery remain open.

### Separate restart observation on 25 December

S08 verified nine stored issuer reviews, 17 signed retirement cases and
20 existing retirement cases in the [Linux job at 0fad543da](https://github.com/Shapehost/shapebox/actions/runs/51839610002/job/160267085056).

The [restart observer](../../design/upgrade-report.md#separate-restart-observation)
checks a separately read journal, live generation and service identities.
Both successful rollback fixtures now use the collected record through
signed replay. Hosted CI must also pass 14 refusal cases. Linux execution
of these changes remains pending. Local checks passed 53 top-level race
tests, Linux integration vet, owner lock and host path guards and shell
syntax. Two ownership cases skipped locally. The fixture shares a process
and simulated service inputs. Independent custody and installed recovery
remain open.

### Rollback observation storage on 25 December

S08 verified nine issuer reviews in the [Linux job at 004b1e3fb](https://github.com/Shapehost/shapebox/actions/runs/51838953539/job/160264994280).
All 21 promotion recovery cases and both signed rollback replays passed
in the [Linux job at 480b481af](https://github.com/Shapehost/shapebox/actions/runs/51840122109/job/160268738546).

The [observation store](../../design/upgrade-report.md#retaining-restart-observations-across-process-exit)
passed 28 local cases including writer exit, stale evidence, sync failures
and changed identities. The run passed 53 top-level race tests, owner
lock and host path guards, Linux integration vet and shell syntax. Three
foreign-owner cases skipped locally. Hosted Linux CI requires all 29
storage cases and both published rollback paths using fresh reads before
and after receipt publication, during signing and during recovery. Those
checks remain pending. The tests use synthetic journal data under one
account. Independent custody and installed recovery remain open.

### Detached assignment history on 25 December

S08 verified all 14 restart observation cases and both signed rollback
replays in the [Linux job at 9eb13b41f](https://github.com/Shapehost/shapebox/actions/runs/51840986460/job/160271454815).

S04 passed all 28 [snapshot cases](../../../internal/machines/teardown_assignment_snapshot_test.go)
under the race detector, including a changed actor with a recomputed
file digest, a shorter valid chain and a same-byte exchange. The witness,
publisher, input and stream tests passed alongside the owner lock and
host path guards, Linux integration vet and shell syntax checks.

The disposable PostgreSQL 16 process handoff passed all six restart
cases under the race detector plus lost reply, pin drift and seed drift.
Replacing the snapshot during the second signature withheld the digest
and left the original successor intact. The hosted joint test requires
all 28 snapshot cases and the six restart cases. Hosted verification,
independent provisioning and installed review remain open.

### Witness process restart on 25 December

S04 moved the issuer and publisher challenges in the [process handoff](../../design/teardown-freshness.md#witness-process-restart-on-25-december)
to separate witness processes. The disposable PostgreSQL 16 run passed
all seven restart cases, including exit immediately after the second
publisher signature. The child returned no bytes and the publisher
withheld the digest. A fresh challenge completed with the same approved
export. Lost custody reply, pin drift and seed drift also passed.

The race run also passed four retained and seven paired handoff cases,
28 snapshot cases and the witness, input, publisher and stream tests.
Owner lock and host path guards, Linux integration vet and shell syntax
passed. Hosted joint verification remains pending. The supervisor still
provisions both snapshots from fixture data under one account. This
does not close independent retention or installed review.

### Restored witness directory on 25 December

S08 verified all 29 observation storage cases, including foreign ownership
and process exit, plus both signed rollback replays in the
[Linux job at d12b81425](https://github.com/Shapehost/shapebox/actions/runs/51841693195/job/160273717184).

S04 passed all 21 [witness input cases](../../../internal/machines/teardown_assignment_inputs_test.go)
under the race detector. Snapshot, witness, successor input, publisher
and stream tests passed along with the owner lock and host path guards,
Linux integration vet and shell syntax check. The disposable PostgreSQL
16 run passed all eight restart cases plus lost reply and pin and seed
drift. Selecting the complete predecessor directory on the second
publisher challenge stopped the child before signing. It returned no
bytes and the publisher withheld the digest.

Hosted joint testing requires all 21 input and eight restart cases.
The supervisor still holds the current digest in memory. Independent
retention across supervisor exit and installed review remain open.

### Witness digest retention on 25 December

S04 verified all 28 snapshot cases, the late snapshot exchange and
the joint process handoff in the [isolated Linux job at 089336a66](https://github.com/Shapehost/shapebox/actions/runs/51842779727/job/160277168619).

The [retention reader and writer](../../design/teardown-freshness.md#retaining-witness-digests-after-writer-exit)
passed 23 race cases locally. All nine disposable PostgreSQL 16 restart
cases passed. A same-byte replacement of the retained successor during
signing caused the supervisor to withhold a buffered response. Lost
reply and pin and seed drift also passed. The host path guard caught
direct joins in the initial change and passed after the writer and
reader adopted the central path helper. Owner lock, Linux integration
vet, shell syntax and the witness and publisher race tests passed.

Hosted verification of the new retention cases remains pending.
The fixture proves reopening after the writer exits. The supervisor
still selects the phase. Independent current state, durable replay
protection and installed review remain open.

### Witness replay checks on 25 December

S04 verified all seven publication restart cases and the joint cold
process handoff in the [isolated Linux job at d233d1125](https://github.com/Shapehost/shapebox/actions/runs/51843360589/job/160279031860).

All 20 [replay cases](../../../internal/machines/teardown_assignment_replay_test.go)
and ten disposable PostgreSQL 16 restart cases passed locally under the
race detector. Fresh processes rejected the nonce from an interrupted
signature and a predecessor nonce reused after disclosure. Both tests
bypassed the supervisor's duplicate check and required no signer call
and zero response bytes. Lost reply, pin drift, seed drift and the
existing input, retention, snapshot, witness, publisher and stream
tests passed. The owner lock and host path guards, Linux integration
vet and shell syntax checks passed.

Hosted joint verification remains pending. The witness relies on the
integrity of its private reservation directory. Independent protection
against storage rollback and installed verification remain open.

### Separate Linux witness accounts on 25 December

S04 verified all 21 input cases, the stale directory refusal and the
joint handoff in the [Linux job at cee1627b6](https://github.com/Shapehost/shapebox/actions/runs/51843869057/job/160280675403).
All 23 retention cases, late replacement and the joint handoff passed
in the [Linux job at f52ca176d](https://github.com/Shapehost/shapebox/actions/runs/51844584406/job/160282943261).

The new [three-account comparison](../../design/teardown-freshness.md#separate-linux-witness-accounts)
cross-compiled for Linux AMD64. Integration vet, shell syntax for both
the runner and child, owner lock and host path guards and the local
witness and publisher race tests passed. Hosted Linux CI must verify
all three access checks and both exchanges without skips. These results
remain pending. The privileged coordinator still supplies the original
fixture data. Independent custody and installed review remain open.

### Private assignment witness stream on 25 December

S04 passed all 22 [Unix stream cases](../../../internal/machines/teardown_assignment_stream_test.go)
under the race detector. These covered missing EOF, cancellation, stale
signatures, wrong keys and noncanonical replies. The disposable PostgreSQL
16 run passed all ten restart cases, lost reply and pin and seed drift.
The existing witness and publisher tests passed. The host path guard
initially reported an unresolved field. Passing the replay directory
directly to the adapter cleared the check. Owner lock, Linux integration
vet, cross-compilation and shell syntax passed.

Hosted verification of the stream with separate Linux accounts remains
pending. The operator still needs independent current evidence and an
installed comparison under the original lock.

### Release source metadata on 25 December

S09 tightened the [source comparison](../../../scripts/lab/release_source_notices.py)
for the five shipped programs. It now checks the SPDX data licence,
fixed timestamp and exact creator list against the builder. It rejects
incorrect file analysis and copyright declarations on Go modules, the
standard library and vendored browser dependencies. Numeric zero cannot
replace the required boolean.

All 81 release source tests passed locally, along with
`TestSBOMAndNoticesAreSignedManifestEntriesAndDeterministic`. These
use fixtures. REL-11 still needs evidence for the remaining release
contents. Production signing and independent verification remain open.

### Browser source in release reproduction on 25 December

S09 now requires the [extraction check](../../../scripts/ci/check_release_extract.py)
on each Linux AMD64 builder to compare browser notices and vendor hashes
with the Git commit named by the verified manifest. The [offline comparison](../../signed-release-archives.md)
also supports this check with extracted binaries.

Locally, 84 source tests and 18 CI release tests passed. A synthetic SPDX
fixture matched four browser licences and 63 payloads from Git at
`9a3c416be`. Verification against newly built archives remains pending.
This leaves public source verification, signing custody and independent
review open.

### Assignment custody and issuer purposes on 25 December

S04 [Linux replay checks](https://github.com/Shapehost/shapebox/actions/runs/51845146889/job/160284759363)
at `6e0288da3` passed 20 replay cases and the interrupted and cross-phase
handoff checks. The [Linux isolation job](https://github.com/Shapehost/shapebox/actions/runs/51845970455/job/160287444199)
at `20c6aeb3c` passed issuer, custodian, witness, initial and restart
checks with separate accounts under a privileged test supervisor.

The [ordinary restart fixture](../../design/teardown-freshness.md#ordinary-issuer-restart-for-both-purposes)
passed locally on PostgreSQL 16 under the race detector for both review
and pre-apply. The hosted script now requires both subtests and evidence
of rejection across purposes. Owner lock and host path guards passed,
as did Linux AMD64 integration vet. Installed custody, independent
witnesses and live approval checks remain open.

### Private issuer streams and verified browser payloads on 25 December

S04 [hosted Linux inventory](https://github.com/Shapehost/shapebox/actions/runs/51846833710/job/160290222499)
at `9a3c416be` passed 22 stream cases, five account isolation cases and
the joint cold process handoff. The subsequent [SQL issuer changes](../../design/teardown-freshness.md#private-streams-across-sql-issuer-restart)
passed ordinary review, ordinary pre-apply and paired restart locally
under the race detector on PostgreSQL 16. Seven exchange tests covered
success, missing and duplicate callbacks, foreign node, lost pin,
peer failure and cancellation. The owner lock and host path guards
and Linux AMD64 integration vet passed. Installed verification remains open.

S09 [first builder](https://github.com/Shapehost/shapebox/actions/runs/51847726620/job/160293077041)
and [second builder](https://github.com/Shapehost/shapebox/actions/runs/51847726620/job/160293077391)
for PR head `86b6a77d2` both checked the synthetic merge commit
`291a50687ee899f01a183abe8de5f128dacf8a57`. Both verified 18 files,
three receipts, four browser licences and 63 vendor payloads. Both
58,784,411-byte archives had SHA-256
`d9ef3e9410d14e0062a9ebff1495b8793fda9372411af9b005202d98eb6ff85c`.
The disposable publishers produced different signed manifests. These
runs establish the browser comparison on generated output. Public main
verification, production key custody and independent review remain open.

### Network partition records on 25 December

S35 [record checks](../../reports/s35-drill-records-2026-12-14.md#network-partition-timing-on-25-december)
now reject a pass without a variant. A blackhole must last at least
five minutes. The alternative requires at least 30 seconds of RST and
an observed partial phase before the fault clears. Failed and aborted
attempts can still record early termination. Race tests and vet passed
for the validator and CLI. No installed drill or soak ran.

### Detached SQL witness and release comparison on 25 December

S04 [standalone restart tests](../../design/teardown-freshness.md#detached-witness-signing-across-sql-issuer-restart)
passed locally with PostgreSQL 16 under the Go race detector with a fresh witness
process per challenge. Ordinary review and pre-apply each ran nine issuers.
Paired custody used 127 witness processes and paired signing used 161.
Each of the four databases recorded exactly one disclosure. Linux AMD64
integration vet and the owner lock and host path guards passed. Hosted
verification of this change remains pending. Installed custody remains open.

S09 [hosted comparison](https://github.com/Shapehost/shapebox/actions/runs/51847726620/job/160294588756)
at PR head `86b6a77d2` confirmed matching archive and companion payloads
from both builders. The companion SHA-256 was
`c0d14e99bac834882aebd232a00cbb006971350574774eb5907eaa3bd7dced3f`.
This covers the disposable Linux AMD64 build only.

### Service packaging and hosted witness checks on 25 December

S09 now compares the three systemd units and sysusers configuration
against the authenticated manifest and [pinned Git source](../../../scripts/lab/release_source_packaging.py).
Both reproduction builders require this check. The public checker also
compares anonymous downloads for all four paths. All 89 release source
tests and 18 CI tests passed. A local comparison used synthetic entries
and the four real Git blobs at `762a70892`. Verification on generated
archives and anonymous publication remain separate pending checks.

S04 [ordinary review and pre-apply](https://github.com/Shapehost/shapebox/actions/runs/51847726566/job/160293076809)
at `86b6a77d2` rejected the opposite signature purpose on Linux.
[Private streams](https://github.com/Shapehost/shapebox/actions/runs/51848487662/job/160295516114)
at `6d4d05317` passed seven exchange cases, ordinary and paired issuer
restart and joint cold handoff. These results precede the separate SQL
witness signer.

### Soak session and leak evidence on 25 December

S35 [offline replay](../../reports/s35-soak-evidence-2026-12-14.md#session-and-endpoint-replay-on-25-december)
checks guest sessions and browser streams per tenant, preserves integrity
failures and rejects conflicting active counts at simultaneous leak
endpoints. Local race tests and both vet targets passed. The installed
72-hour run and independent host observations remain open.

### Hosted witness and packaging results on 25 December

S04 [restart and joint handoff tests](https://github.com/Shapehost/shapebox/actions/runs/51849334626/job/160298223731)
at `762a70892` passed ordinary review and pre-apply, paired custody
with 127 witness processes, signing with 161 and joint cold handoff.
The supervisor still selected SQL snapshots and the tests used fixture
approval keys. Installed custody remains open.

S09 [first](https://github.com/Shapehost/shapebox/actions/runs/51850293939/job/160301264222)
and [second](https://github.com/Shapehost/shapebox/actions/runs/51850293939/job/160301264391)
Linux AMD64 builders for `d7c49cfec` used the synthetic merge
`aaf099378257f2f9b78dc5fe11217e0e7d36b634`. Each verified 18 files and
three receipts. All four packaging hashes matched. The
[comparison](https://github.com/Shapehost/shapebox/actions/runs/51850293939/job/160301892106)
reported archive SHA-256
`8e19dc3bbc5683f77c57d622db21c6790e8b638285bb8ebfc123719e986919fe`
and companion SHA-256
`c0d14e99bac834882aebd232a00cbb006971350574774eb5907eaa3bd7dced3f`.
Anonymous publication and production key custody remain open.

### Browser workload evidence on 25 December

S34 and S35 [browser reconciliation](../../reports/s35-soak-evidence-2026-12-14.md#browser-action-correspondence-on-25-december)
passed local race tests for the harness, soak library and latency reader,
native and Linux AMD64 vet, and 104 capacity proposal tests. The
[runbook](../../runbooks/soak.md#reconciling-browser-attempts-during-replay)
distinguishes per-worker verification from summary checks.

### Checkpoint reply identity on 25 December

S42 [checkpoint admission](../../reports/s42-machine-replay-2026-12-14.md#checkpoint-admission-on-25-december)
passed race tests for the client, CLI and HTTP API, 109 dashboard and
recovery tests, native and Linux AMD64 vet and a PostgreSQL 16 lifecycle
test under the race detector. Installed L04 comparison remains open.

### Publication outage rehearsal on 25 December

S35 [outage timing](../../reports/s35-drill-records-2026-12-14.md#object-store-outage-timing-on-25-december)
passed record and CLI race tests. The node rehearsal now distinguishes
deferred work from attempts that reached the backend. Its journal needs
Linux execution. Installed outage and recovery evidence remain open.

### Per-tenant restore and browser checks on 25 December

S34 and S35 [shared workload tests](../../reports/s35-soak-evidence-2026-12-14.md#shared-browser-coverage-and-restore-checks-on-25-december)
cover restore evidence and per-kind completion gaps. The
[runbook](../../runbooks/soak.md#browser-completion-gaps-and-snapshot-restore-evidence)
keeps the browser limit independent of scrape cadence. Local harness and
library race tests, native and Linux AMD64 vet and 105 capacity tests
passed. The installed 72-hour observation remains open.

### Assignment witnesses during inventory review on 25 December

S04 [detached signing](../../design/teardown-freshness.md#detached-signing-for-ordinary-and-mixed-inventory-comparisons)
passed local PostgreSQL 16 race tests for ordinary and mixed node review,
ordinary and paired issuer restart and cold process handoff. Lost-reply
recovery verified nine predecessor and eleven successor replies. Paired
custody and signing used 127 and 161 witness processes respectively.
Native and Linux AMD64 integration vet passed. The Linux comparator must
still demonstrate all three cumulative counts under real fixture locks.
No installed authority or cleanup permission follows.

The [earlier hosted restart](https://github.com/Shapehost/shapebox/actions/runs/51847726566/job/160293076809)
at `86b6a77d2` passed both review and pre-apply. S35 also has
[Linux results for all three outage points](../../reports/s35-drill-records-2026-12-14.md#object-store-outage-timing-on-25-december)
at `b3bf35aa2`.

### Paired witness scope on 26 December

S04 [paired comparison witnesses](../../design/teardown-freshness.md#paired-comparison-witnesses-on-26-december)
passed the local PostgreSQL 16 race tests for cold installation observation,
both issuer restart suites and ordinary and mixed inventory review.
Removing approval after the witnessed append withheld the enrollment
result. Restoring it allowed two fresh challenges. Integration vet passed
natively and for Linux AMD64. Hosted Linux must verify the exact counts
for cold, warm and four-owner review. Installed teardown remains held.

### Inventory and recovery checks on 26 December

S04 [Linux inventory job 160312145082](https://github.com/Shapehost/shapebox/actions/runs/51853669163/job/160312145082)
at `04133b960` reported 76 witness processes through pre-apply for ordinary,
restarted ordinary and mixed assignment review. Both cold lost-reply
cases reported nine before and eleven after. Independent installed
retention still needs evidence.

S32 [recovery verification](../../runbooks/disaster-recovery.md) now checks
inventory totals and artifact exclusions even with a matching manifest
pin. Targeted Go race tests covered ambiguous JSON, inconsistent summaries,
pinned v1 and v2 startup receipts and incomplete retention records. The
recovery CLI race suite and native and Linux AMD64 vet passed. PostgreSQL
16 race tests for the scheduled cycle and interrupted retention passed.
The plaintext scratch restore compared 132 tables and 118 rows and dropped
its database. Recomputing both the inventory digest and summary after
altering a row count still failed the real restore comparison and cleaned
up. L12, independent custody and installed recovery timings remain open.

### Rollback recovery in a fresh process on 26 December

S08 [Linux rollback recovery](../../design/upgrade-report.md#conditional-rollback-inventory-promotion)
now requires eight named passes across swap and candidate rollback.
Each path covers a fresh reader, stale observation, stale successor and
predecessor replacement during the second issuer challenge. Native and
Linux AMD64 vet passed. The local race run passed the observation writer
exit and 21 promotion recovery cases. The foreign-owner case skipped
without root. Hosted Linux must verify the new cases and ownership.

S04 [paired Linux review](https://github.com/Shapehost/shapebox/actions/runs/51854483734/job/160314780830)
at `b08078e8d` reported 221 cold witness processes and 72 enrollment
challenges through pre-apply. Warm and four-owner reviews each reported
125 processes before custody checks and 225 through those checks.
The detached enrollment observer withheld evidence without approval.
The fixture supplies no authority to remove retained installation records.

### Public Go dependency files on 26 December

S09 compared all 16 [publication inputs](../../signed-release-archives.md#automated-comparison-for-a-release-on-main)
over anonymous HTTPS with local Git at public main
`5840dc0618a33cb554c3b9dcf515222c0e845f3e`. The public reference and
local commit matched. The two added SHA-256 values were

| File | SHA-256 |
| --- | --- |
| `go.mod` | `82379a026a1d5beefd00d7c1a74aa80a1e933d15d66628c6a0c9f76e07e337de` |
| `go.sum` | `6e7dd942ef3fc21455a3b96e0a88a742ee896e2d08029fbe5ea28ab66059743f` |

The [source checker](../../../scripts/lab/release_source_check.py) rejects
ambiguous public references, symlinks, oversized module files and changed
public bytes. The browser comparison rejects missing, null, empty and
conflicting file licence and copyright declarations. All 93 source tests,
16 extraction checks and two reproduction tests passed locally.
This publication check used Git for the packaging digests. It did not
authenticate a release archive or exercise signing custody. REL-02 and
REL-11 remain open.

### Installation handoff and bootstrap on 26 December

S10 reproduced a missing [runtime role check](../../operator/audit.md)
in bootstrap on a current PostgreSQL 16 schema. The CLI now checks the
login and grants before token preparation. The race run passed mismatched
role and excess schema privilege refusals, issue and renewal after
correction, checksum drift, a future migration and partial runtime reads.
Refused issuance left no token file or row. Refused renewal preserved the
file and left the row expired.

Development Compose race tests passed cancellation at each volume ownership
transfer with simulated ownership, cleanup, retry and refusal to initialize
again. Native and Linux AMD64 integration vet passed. The hosted Linux
job must verify real ownership transfers. INS-12 remains open for emulation.

S08 [Linux unit job 160320405789](https://github.com/Shapehost/shapebox/actions/runs/51856225046/job/160320405789)
at `e4b772b4e` passed all eight fresh rollback reader cases and the
foreign-owner refusal. S32 [separate-cluster job 160318057289](https://github.com/Shapehost/shapebox/actions/runs/51855499855/job/160318057289)
at `6e58948bd` passed scheduled takeover and fenced startup, including
missing or conflicting receipts and stale key evidence. These fixtures
leave installed recovery and independent custody open.

### Host-stack evidence on 26 December

S07 [host-stack checks](../../runbooks/host-stack-upgrades.md) now reject
ambiguous baselines and heartbeat reports before storage. The existing
digest vectors passed under the race detector. PostgreSQL 16 race tests
passed for the mutual TLS endpoint, upgrade heartbeat acceptance and
invalidation, guarded suspension and resume, and stored null handling.
The rejected reports preserved the prior sequence and changed-stack
state. No installed compatibility class or pool admission follows.

The machines jobs on [2d0119eb1](https://github.com/Shapehost/shapebox/actions/runs/51859303578/job/160330312588)
and [dc69c9f38](https://github.com/Shapehost/shapebox/actions/runs/51859403572/job/160330609655)
exposed two more stale heartbeat expectations. Both live report and
settlement refusal suites passed locally under the race detector with
PostgreSQL 16. A duplicate report or outcome leaves stored state unchanged.
A valid retry uses the same sequence. Independent settlement still rejects
ambiguous original bytes even when JSONB matches the accepted report.

[Enrollment job 160327351433](https://github.com/Shapehost/shapebox/actions/runs/51858393285/job/160327351433)
on `5b3b02f2a` exposed a stale expectation in the confirmation fixture.
A repeated upgrade field now fails before storage. PostgreSQL 16 race
tests verified that the attempt stays pending and accepts a valid retry
at the same sequence. A committed heartbeat missing the pending upgrade
invalidates the attempt. Acceptance, confirmation and invalidation passed
locally, including intervening and superseding heartbeats and rotation.

S10 [Linux PostgreSQL job 160324650731](https://github.com/Shapehost/shapebox/actions/runs/51857538677/job/160324650731)
at `fe93a39f1` passed the split-role bootstrap test and both incompatible
migration cases. S09 [release comparison 160323360776](https://github.com/Shapehost/shapebox/actions/runs/51856783163/job/160323360776)
at CI merge `469f4ee` of `e9727f50a` into `5840dc061` matched both Linux
builds. Archive SHA-256 was
`febe3255a4ceda3eb106e8892a75ff1f5a5f404c350c8ed55be38ff2ca716640`
and companion SHA-256 was
`9741f2a781ac0deaf8c74afb6700b3baba023be365079601fbb16c454fc0fcb2`.
Both builders used disposable keys.

### Compressed restore comparison on 26 December

The [M4 restore comparison](../../compressed-publications-design.md)
now checks project write access, quota and destination capacity together.
PostgreSQL 16.16 race tests passed for the comparison, legacy admission
and quota refusals, and restore after source loss. Missing quota, disabled
or unauthorized users and foreign publications were refused. Exact quota
passed for the comparison and a real legacy admission. Reducing the machine
limit, CPU, memory or disk by one prevented a fit. The comparison preserved
seven table counts and both project and node reservations. Integration vet
passed. M4-02 still requires installed two-host evidence. Compressed imports
remain disabled.

S10 [Linux unit job 160324650467](https://github.com/Shapehost/shapebox/actions/runs/51857538677/job/160324650467)
at `fe93a39f1` passed both real ownership cancellation cases in
`TestInitializationCanceledWithRealOwnership` for database and config.

### Assignment custody after deletion on 26 December

S04 [successor handoff](../../design/teardown-freshness.md#separate-linux-witness-accounts)
passed under the Unix race detector along with reservation and retention
tests. The new witness process rejected a stale snapshot, accepted the
same fresh challenge with the current snapshot and rejected challenges
already signed in either phase. A further fresh challenge passed.
The Linux AMD64 integration binary compiled, native and Linux integration
vet passed and the runner passed shell syntax checking. Hosted Linux must
still confirm access checks for all three accounts in both phases and
the restarted successor exchange. This synthetic history cannot establish
independent custody of any retained installation or authorize teardown.

### Detached enrollment observations on 26 December

S04 [paired comparison](../../design/teardown-freshness.md#paired-comparison-witnesses-on-26-december)
now checks separate enrollment witnesses for the two custody reads. Local
PostgreSQL 16.16 race tests passed for the cold installation source and
paired issuer restart. Each successful restart required six ordered pairs
of observations. The custody and signing groups used 127 and 161 issuer
witness processes respectively. Integration vet and shell syntax passed.

[Linux inventory job 160320405659](https://github.com/Shapehost/shapebox/actions/runs/51856225164/job/160320405659)
at `e4b772b4e` verified the earlier 221 issuer and 72 service enrollment
challenges. Hosted Linux must still verify the expanded comparison with
438 total enrollment challenges. Independent installed custody remains open.

The detached comparator stopped at different review steps after 45.68 s
on [849efc83f](https://github.com/Shapehost/shapebox/actions/runs/51860531951/job/160334212335)
and 47.74 s on [cbda71618](https://github.com/Shapehost/shapebox/actions/runs/51861092967/job/160336038633).
Both exceeded the 45 s comparator budget. Only the second cold comparison
now has 90 s inside a 105 s child process limit. The enclosing SQL fixture
retains its two-minute limit. Per-call deadlines, challenge counts and
production checks are unchanged.

S07 [enrollment job 160330312494](https://github.com/Shapehost/shapebox/actions/runs/51859303578/job/160330312494)
at `2d0119eb1` passed the full PostgreSQL enrollment package in 245.616
seconds. That job reports package results. The named confirmation and
invalidation cases were verified locally.

### Rollback writer interruption on 26 December

S08 [process interruption checks](../../design/upgrade-interruption-review.md#process-death-during-a-journal-append)
now require all four rollback intent positions and both full receipt
outcomes at each supported restart point. This adds 24 cases to the
68 previously verified on Linux. Hosted CI must verify the expanded 92.

Local race tests passed for rollback intent and signed history, including
the success and failure receipt fixtures and all three observation writer
exits. The foreign-owner case skipped locally because it requires root.
Linux CI requires that case and the three new exits individually. The
Linux AMD64 test binary compiled, native and Linux vet passed and the
CI script passed shell syntax checking. Power loss, installed service
recovery and independent custody remain open.

### Android qualification resource comparison on 26 December

The [M0-10 reviewer](../../runbooks/android-qualification-review.md)
binds the captured envelope to the pinned service policy, capacity,
qualification reserve and preflight memory. Eight Python tests passed.
The race-enabled Go suite passed with PostgreSQL 16.16 capture and the
Python wrapper invoking the Go verifier. Both opt-in settings passed.
Eight mismatches failed despite coherent receipt digests. The same
PostgreSQL capture failed review against a different disk capacity and
against disabled reporting. Integration vet passed. These synthetic
records leave host qualification and the 100 installed cycles open.

S04 [Linux inventory job 160332549840](https://github.com/Shapehost/shapebox/actions/runs/51860012984/job/160332549840)
at `b50af1bd2` passed all ten assignment isolation subtests, including
the access checks before and after the successor, the two refusals
inside the successor exchange and the restart. This fixture uses
separate accounts controlled by one supervisor.

### Release dependency relationships on 26 December

M7-05 [release source comparison](../../signed-release-archives.md#automated-comparison-for-a-release-on-main)
now checks relationship endpoints and distinguishes Go static links
from browser file ownership. Conflicting links and unexpected source
statements on the standard library, browser packages or vendored files
failed review with the original package hashes intact. Matching inverse
descriptions and unrelated snippet identifiers still passed.

All 97 source tests and 18 CI release tests passed. The two Go builder
tests verified deterministic signed manifest entries for SBOMs and
notices and the repository licence and noVNC notice. These fixtures
leave the candidate build comparison, independent verification and
offline signing custody open.

### Android qualification capture on 26 December

The [M0-10 collector](../../runbooks/android-qualification-review.md#obtain-one-private-observation)
now reads back the private observation before reporting its digest.
Fifteen collector and eight reviewer tests passed. A changed request,
replaced directory, short write, file substitution, truncation or failed
directory sync withheld the digest. A larger valid row survived readback.
The Go race suite passed with PostgreSQL 16.16 and the Python collector
and reviewer. Integration vet passed. The synthetic observation leaves
effective initrd comparison on an approved host and all 100 cycles open.

### Detached Linux comparison on 26 December

[Linux inventory job 160340886145](https://github.com/Shapehost/shapebox/actions/runs/51862619068/job/160340886145)
at `ba2af7216` passed both paired histories. The detached case took
58.53 seconds and the extended case took 40.92 seconds. The log confirmed
221 issuer witness processes and 438 enrollment challenges across the
direct read (78), first and second custody reads (144 each) and service
review (72). The detached comparison reached pre-apply. These supervised
processes leave independent installed custody open.

### Pending marker process death on 26 December

S08 now requires six [publication interruptions](../../design/upgrade-interruption-review.md#process-death-during-a-journal-append)
in addition to 92 journal append cases. The Linux AMD64 test binary
compiled. Native and Linux vet, shell syntax and all four portable
interruption suites under the race detector passed. The runner requires
98 distinct subtests plus the parent. Linux still needs to demonstrate
the staged and renamed marker states after process death. This leaves
power loss and installed service recovery unverified.

### Rollback digest and helper continuity on 26 December

S08 [lost reply recovery](../../design/upgrade-report.md#recovering-a-lost-promotion-reply)
passed after a separate writer exited at the write, file sync and directory
sync of the new digest row. The reader synced the row and directory before
review, checked health and the issuer twice and retained the original row.
The rollback history and intent suites passed under the race detector
except for the foreign-owner check, which requires root in Linux CI.
The fixture supplies the independently confirmed digest as a test input.

The [active helper comparison](../../design/upgrade-report.md#running-node-continuity)
now checks invocation and start time across executable hashing and the
final query with the node stopped or running. Linux AMD64 compilation,
native and Linux vet and runner shell syntax passed. Hosted Linux must
run the eleven new service cases and three writer exits. These samples
leave exclusive service ownership, independent custody and installed
interruption recovery open.

### Independent offline retention prediction on 26 December

The [offline reviewer](../../operator/audit.md#review-a-retained-suffix-offline)
can now predict the retained byte count, SHA-256 and signed head from
the pre-cut export. Nine PostgreSQL 16 scenarios passed under the race
detector. Exact cuts matched the database prediction and independent
export, including no removal, a second cut and an empty suffix. Conflicting
ages or a future event withheld the strict report. Unit tests also
verified a missing final newline, changed input digest and conflicting
review flags. The commands leave deletion disabled and holds unknown.

### Mixed publication decoder comparison on 26 December

The [M4-02 interoperability test](../../compressed-publications-design.md#decoder-evidence-interoperability-on-26-december-2026)
passed under the race detector. The Go engine reconstructed a mixed
gzip and raw pair in memory. The Python reviewer accepted the Go evidence
with simulated telemetry and rejected a one-byte short acknowledgement.
Five Python tests, Go vet and runner shell syntax passed. The helper
responses were constructed from fixture records. Installed memory use,
source-independent recovery and provider qualification remain open.
Compressed admission stays disabled.

### M4-02 decoder observation on 26 December

The [observer](../../compressed-publications-design.md#supervised-decoder-sampling-on-26-december-2026)
passed 15 Python tests across the sampler and comparator with simulated
Linux state. The Go mixed-publication contract passed under the race
detector through both paths. Helper framing and lookup tests passed,
as did Go vet, Linux amd64 helper test compilation and shell syntax.
Both root-only Unix cases skipped locally. Linux CI now requires explicit
passes for legacy and v2 commands through Begin, both disk writes,
Lookup and Seal with a fake manager. The test compares complete wire
acknowledgements including index zero. Installed evidence is outstanding.

### M4-02 receipt handoff on 26 December

The [synchronous comparison](../../compressed-publications-design.md#synchronous-decoder-receipts-on-26-december-2026)
passed the portable Go race test and 17 Python tests. The supervisor
withheld replies on malformed, partial or out-of-order receipts and
refused an extra frame or missing journal. The helper client now requires
an explicit integer index even for extent zero. Its race test accepted
both valid examples and refused 13 malformed acknowledgements.

Go vet passed locally and for Linux amd64. The Linux nodeclient test
binary compiled. Local execution skipped the Linux worker journal and
root-only Unix tests. CI requires their named passes. The portable
fixture supplies projected replies and simulated telemetry. No installed
memory measurement or recovery gate is claimed.

### Scheduled copy integrity on 26 December

A [PostgreSQL regression](../../../internal/cprecovery/schedule_hook_integrity_integration_test.go)
reproduced local success after a hook changed a seal in place and restored
the timestamp. The [scheduler](../../runbooks/control-plane-backup-schedule.md)
now checks the local payload again. The test confirmed a failed local
status, exclusion of the damaged entry on rescan and successful reopening
of the prior recovery point. The separate interrupted-copy case verified
132 tables and 118 rows from an intact copy after local pruning.

The [two-point startup run](recovery-objectives.md#recovery-from-scheduled-copies-on-26-december)
passed all three restores and twelve startup refusals. The fixture
confirmed cleanup of target databases, temporary source databases and
test roles and stopped both servers. Eighteen focused unit tests passed
under the race detector. Native and Linux amd64 vet passed. The large
sparse-file retention cases require the hosted Linux job. D-06 and L12
remain open.

### Restart after the scheduled copy hook on 26 December

The [PostgreSQL process test](../../../internal/cprecovery/schedule_hook_exit_integration_test.go)
stopped the scheduler at the successful hook event, before the local
seal recheck. The hook had changed a byte without changing file size or
modification time. The first run reproduced an incorrect inventory.
With the [pending marker](../../runbooks/control-plane-backup-schedule.md#off-site-hook),
the parent reacquired the backup lock and found one foreign entry and
one verified entry. It checked the digest mismatch, confirmed the
retention plan had no deletions and reopened the prior seal.

Nineteen focused race tests passed, including occupied, edited, replaced
and late markers. Native and Linux amd64 vet passed. PostgreSQL 16
repeated the interrupted hook, damaged seal, retained copy and three
fenced startups under the race detector. Both servers stopped after
database and role cleanup. This covers process exit on a single machine.
Power loss, independent custody and installed recovery remain open.

### Restored CA replacement on 26 December

S33 exercised [two CA switches and retirement](../../reports/scheduled-fenced-2026-12-16.md#two-ca-replacements-after-fenced-recovery-on-26-december)
after each of three fenced restores. The local PostgreSQL 16 race run
verified twelve successful listener startups and 24 startup refusals.
Each final restart accepted the receipt and second successor nodes and
rejected the source and first successor certificates at mutual TLS.
Native and Linux amd64 integration vet and shell syntax passed. The
restore job requires each switch, refusal group, retirement and restart
by name. L10 and L12 still require installed evidence.

### Source signer disposition on 26 December

S33 compared [retained and compromised source keys](../../reports/scheduled-fenced-2026-12-16.md#source-signer-disposition-on-26-december)
on the same backup. Local PostgreSQL 16 race tests passed for scheduled
startup, pre-backup grant verification across three restores and
four upgrade history cases. The restore job requires the compromised
preflight, fourth startup sequence and both compromised history cases
by name. L12 remains open for installed recovery and independent custody.

### Decoder observation through journal readback on 26 December

The [supervisor](../../compressed-publications-design.md#decoder-observation-through-journal-readback-on-26-december-2026)
now checks the service before ready and through journal readback.
The Linux fixture reads the worker's own file after EOF. The portable
fixture writes a projected record. Its Go race test, Linux amd64 vet and
28 Python tests passed locally. The real Linux descriptor test skipped
on macOS. Hosted execution of that test and the changed worker remains
pending. Installed transport, independent review and witnessed service
measurements remain open. Compressed admission stays disabled.

The [Linux unit job](https://github.com/Shapehost/shapebox/actions/runs/51863952282/job/160345246425)
at `355047514` also recorded passes for `TestUpgradeJournalProcessDeath`
and the rollback candidate store exits after write, file sync and directory
sync. This predates the additional pending-marker cases in #1379.

### Agent exclusion during admission closure on 26 December

S08 [admission closure](../../design/upgrade-report.md#closing-admission)
now holds the stopped agent lock across both journal syncs, inventory
capture and final stopped checks. The Linux runner requires three
[writer cases](../../../internal/serviceinstall/upgrade_helper_record_linux_test.go)
by name. They use a second open file description to test contention,
release the original lock during the file sync or downgrade it during
the directory sync. The two failure cases require recovery, preservation
of the written record and no successor. Linux amd64 test compilation,
vet and runner syntax passed locally. Root-only execution remains pending
in hosted Linux. Full service exclusion and the installed rehearsal
remain open.

### Hosted upgrade and import evidence on 26 December

At `b83c0c0ad` the [Linux unit log](https://github.com/Shapehost/shapebox/actions/runs/51865153391/job/160349023024)
records 98 distinct passing process-death cases. All six pending marker
cases passed, including the rename and both subsequent directory syncs.
The three rollback digest writer exits and eleven additional active
helper checks also passed. These fixtures leave installed recovery,
power loss and continuous service ownership open.

At `f25e680b0` the [Linux Unix writer log](https://github.com/Shapehost/shapebox/actions/runs/51867216683/job/160355641328)
records explicit passes for both legacy and v2 imports against the
framed server. This verifies the writer protocol. It does not measure
an installed decoder or enable compressed admission.

### Separate administrator approval processes on 26 December

S04 [detached approval](../../design/teardown-freshness.md#separate-approval-processes-on-26-december)
passed a local PostgreSQL 16 race run with ordinary and mixed node
reviews, both assignment issuer restart purposes and both paired
restart groups. The latter used 127 and 161 witness processes.
Changed requester, changed inventory, second signer refusal and
swapped signatures each withheld the inventory with zero export events.
The runner requires all four refusal cases by name. Temporary databases
and roles were removed and both servers stopped. Joint Linux execution
remains pending. This does not authorize removal of any retained record.

### Linux approval accounts on 26 December

S04 routes detached approvals through [separate Linux accounts](../../design/teardown-freshness.md#linux-approval-accounts-on-26-december)
in the joint job. Native and Linux amd64 integration vet, Linux test
compilation and shell syntax passed. A local stand-in checked all three
launcher modes, input, reply routing and separation of diagnostics.
A PostgreSQL 16 race run with same-account children passed both assignment
and paired restart groups and all four refusal cases. Database and role
cleanup passed and both servers stopped. The hosted container still has
to prove the account checks and the end-to-end SQL handoff.

At `bf2465885` the [Linux nodeclient log](https://github.com/Shapehost/shapebox/actions/runs/51867868621/job/160357702358)
records explicit portable and worker passes for the decoder evidence
contract. That revision used a copied journal and simulated memory.
Direct journal readback in #1388 requires its own result.

### Stopped agent through node startup on 26 December

S08 now retains the [agent lock](../../design/upgrade-report.md#first-heartbeat-during-node-startup)
from admission closure through the helper transition and stopped
sequence capture. Linux amd64 vet and test compilation for serviceinstall
and shell syntax passed. The Linux job must still exercise lock loss
around the pending rename and between directory syncs, contention during
sequence capture, release at startup and release after writer death.
Installed service control and recovery remain open.

The earlier Linux results at `b83c0c0ad` and `bf2465885` each reached
20 passing checks in the PR summary. They predate this change.

### Lost Seal reply on 26 December

At `d2074f28e` the [Linux nodeclient job](https://github.com/Shapehost/shapebox/actions/runs/51871446831/job/160369371774)
passed both decoder cases, including the worker writing its own journal
for the observer to read by descriptor. The helper, store and service
counters were simulated.

The new [lost reply cases](../../compressed-publications-design.md)
require the observer to reject an intent without a prepared receipt
even after acknowledging Seal. Both portable cases passed locally.
Linux amd64 vet, test compilation and shell syntax passed. The Linux
worker still needs to demonstrate rejection before retry and recovery
without repeating the transfer. Installed measurement remains open.

### Approval history retained at signing on 26 December

At `177eba61b` the [joint Linux job](https://github.com/Shapehost/shapebox/actions/runs/51873764212/job/160376824892)
verified approval pairs under UIDs 61004 and 61005. Both swapped accounts
and the additional environment variable caused refusal before key generation.
The four original disclosure refusal cases passed.

The [updated fixture](../../design/teardown-freshness.md#retaining-the-approval-statement-before-release-on-26-december)
passed all six disclosure refusal cases under the PostgreSQL 16 race
detector locally. Changing both the history and the proposed statement,
or refusing from either slot, left zero inventory export events. The
assignment review and pre-apply groups and both paired issuer restart
groups passed. Temporary databases and roles were removed and both
servers stopped. Native and Linux amd64 vet, Linux test compilation
and shell syntax passed. The updated Linux account checks remain pending.
Independent administrator custody and installed review remain open.

### Fenced recovery and workload admission on 26 December

The [replacement admission check](../../reports/scheduled-fenced-2026-12-16.md#replacement-admission-on-26-december)
and existing publication restore lifecycle passed under the PostgreSQL
16 race detector with a small fixture. Temporary databases and roles
were removed and both servers stopped. Native and Linux amd64 vet,
Linux test compilation and runner syntax passed. The hosted disk test
now requires a named admission pass after fenced restore. That run,
independent custody and a working guest on a separate installation
remain outstanding.

### Running service membership on 26 December

S08 added [running cgroup checks](../../design/upgrade-report.md#running-service-cgroups-on-26-december)
for the node and helper supervisor. Linux amd64 serviceinstall vet and
test compilation and runner syntax passed. The root Linux job must
still execute the directory fixtures and reject changed leaf identities
on the second observation. Installed control remains open.

### Helper acknowledgement and scheduled copies on 26 December

The [helper writer](../../compressed-publications-design.md#helper-write-receipts-on-26-december)
passed portable race checks for framing, cancellation, range validation
and acknowledgement parsing. Linux amd64 vet and test compilation passed.
The Linux peer tests still need to compare each returned receipt with
the actual wire response for both disks and reject a missing index and
changed digest after success. No installed observation was taken.

At `002f458f0` the [separate-cluster restore log](https://github.com/Shapehost/shapebox/actions/runs/51868679056/job/160360317248)
records passes for `TestScheduledCopyAfterLocalRetention` and
`TestScheduledHookPayloadChange`. These support fixture retention and
payload checks. Independent backup custody remains open.

### Fenced recovery and interruption checks on 26 December

The [earlier hosted run](https://github.com/Shapehost/shapebox/actions/runs/51876338060/job/160385053456)
passed admission and both disk comparisons at `386bc40b2`. The next
[replacement worker test](../../reports/scheduled-fenced-2026-12-16.md#replacement-worker-on-26-december)
requires a separate Linux worker pass. Portable admission and source
loss passed under PostgreSQL 16 with the race detector. Both clusters
stopped after database and role cleanup. Native and Linux amd64 vet,
Linux test compilation and shell syntax passed. Guest launch remains open.

The [Linux unit log](https://github.com/Shapehost/shapebox/actions/runs/51864489278/job/160346921149)
at `8f938d2c2` recorded all six pending marker writer interruption cases.
These process exits do not establish installed rollback behavior.

### Decoder socket and recovery startup on 26 December

The [decoder socket fixture](../../compressed-publications-design.md#decoder-socket-fixture-on-26-december)
adds required subtests for a verified acknowledgement and an omitted
index in the Linux nodeclient job. Portable comparison and lost Seal
passed under the race detector. Native and Linux amd64 vet, Linux test
compilation and runner syntax passed. The socket cases still need Linux
execution. Installed measurement remains open.

The [separate-cluster job](https://github.com/Shapehost/shapebox/actions/runs/51870794903/job/160367270958)
at `1e39718fb` recorded 236 passes including fenced startup, CA switches
at four restore points and the compromised key preflight. This covers
fixture restarts with test keys. Independent custody remains open.

### Worker and supervisor verification on 26 December

The [recovery worker](../../reports/scheduled-fenced-2026-12-16.md#replacement-worker-on-26-december)
passed on Linux at `1e86c6ef4`. A separate [unit job](https://github.com/Shapehost/shapebox/actions/runs/51878273632/job/160391333737)
on that revision failed both Unix writer variants. The test recorder
hid the live request deadline and the server rejected the write before
the fixture could alter the reply. At `b524c8f76` the recorder forwards
deadline control. All twelve portable framing cases passed under the
race detector, including the captured reply. Linux compilation passed.
Both Unix variants still need a hosted rerun.

The [Linux worker log](https://github.com/Shapehost/shapebox/actions/runs/51875211225/job/160381451507)
at `21174b1f3` recorded the worker and lost Seal passes before the Unix
fixture and [Go receipt sender](../../compressed-publications-design.md#sending-decoder-receipts-on-26-december).
The sender passed portable race tests for deadline expiry, malformed
replies, changed pins, receipt ordering, caller mutation, comparison
and lost Seal. Native and Linux amd64 vet, Linux test compilation and
shell syntax passed. Installed measurement remains open.

The [isolated inventory job](https://github.com/Shapehost/shapebox/actions/runs/51875791324/job/160383296635)
at `61f590e76` recorded all six detached approval refusals. Swapped
signatures, wrong actor, wrong inventory, changed history and refusal
by either signer passed. No retained inventory was released.

### Worker receipt handling and scheduled copy interruption on 26 December

The [runtime adapter](../../compressed-publications-design.md#worker-receipt-handling-on-26-december)
passed portable race tests for selected and unrelated writes, bad
Write and Seal replies, a short write, an unsupported writer, helper
failure and a failed reconciliation after Seal. Native and Linux amd64
vet, Linux test compilation and runner syntax passed. The Linux job
must still verify that a damaged observer reply preserves a prepared
import while an incomplete helper acknowledgement prevents Seal.

The [earlier worker and portable cases](https://github.com/Shapehost/shapebox/actions/runs/51871446831/job/160369371774)
passed at `d2074f28e` before the adapter. At `42cf74c56` the
[separate-cluster log](https://github.com/Shapehost/shapebox/actions/runs/51869222609/job/160362106869)
records passes for `TestScheduledCopyAfterLocalRetention`,
`TestScheduledHookProcessExit` and `TestScheduledHookPayloadChange`.
Independent copy custody and installed recovery remain open.

### Cold handoff approvals on 26 December

The [cold process handoff](../../design/teardown-freshness.md#cold-handoff-approvals-on-26-december)
passed under the PostgreSQL 16 race detector with separate signing
processes for restart, lost reply, pin drift and seed drift. All ten
restart probes passed. The lost reply recorded nine predecessor and
eleven successor witness processes. The seven paired handoff cases
also passed. Paired issuer restart recorded 127 witness processes for
custody and 161 for signing. Both clusters stopped after temporary role
and database cleanup.

Native and Linux amd64 integration vet, Linux test compilation and
joint runner syntax passed. The isolated Linux job must still verify
the two approval accounts in the extended cold comparison and joint
lost reply. This work grants no authority to remove retained records.

### Multipart continuation and terminal interruption on 26 December

**S24.** Two regressions failed before the [collector change](../../../internal/snapshotstore/maintenance.go).
An empty prefixed listing spanning multiple windows skipped fallback.
A backward key marker in fallback allowed an abort before rejection.
The snapshot store race suite and node client multipart race tests
passed after the fix. Both listing modes also passed with decreasing
opaque upload IDs on a single key. These HTTP fixtures leave provider
qualification open.

**S08.** Linux amd64 vet, test compilation and runner syntax passed for
the [terminal interruption cases](../../design/upgrade-interruption-review.md).
The Linux job must still report all twelve boundaries. Process death
does not establish power loss durability or installed upgrade acceptance.

The [corrected unit job](https://github.com/Shapehost/shapebox/actions/runs/51879440325/job/160395197367)
at `46a945f6e` passed the legacy and v2 Unix writer cases after the
reply recorder preserved the live request deadline.

### Import history on 26 December

**S22 and S24.** The [PostgreSQL regression](../../../internal/machines/snapshot_recovery_page_integration_test.go)
reproduced a conflict on the original recovery route after 1,024 released
imports and one active restore. The [paged read](../../snapshot-recovery-view.md)
retained the active abort action, staging charge and catalog reference
counts. Equal timestamps crossed the page boundary without gaps or
duplicates. Missing and foreign anchors failed. The complete response
contract remains available without a query.

Focused race tests passed on PostgreSQL 16.16 for the store and HTTP
project checks. Client and CLI race tests covered the older server
response, exact cursor binding and display. Both dashboard JavaScript
suites passed all 110 tests, including refresh and project switching.
The temporary database stopped with zero test schemas left. Browser
execution against a live server and installed recovery remain separate.

### Cold enrollment revision on 26 December

The [cold handoff](../../design/teardown-freshness.md#enrollment-revision-across-cold-restart-on-26-december)
passed under the PostgreSQL 16 race detector with 29 fresh enrollment
challenges for restart and lost reply, and 25 for each drift case.
All four refused to return a scope with approval withheld. The lost
reply still used nine predecessor and eleven successor issuer processes.
All ten restart probes passed. No temporary role or extra database
remained before shutdown. Joint runner syntax passed. The isolated Linux
lost reply must separately show 29 enrollment challenges. L01 stays held.

### Chromium import history on 26 December

The [recovery browser fixture](../../snapshot-recovery-validation.md)
passed on loopback with PostgreSQL 16, Chromium and race builds of the
HTTP test and CLI. The history seed test and ten driver tests passed.
The browser returned `restore_paging=true` after API and CLI comparisons,
Older, Refresh and Latest. Switching projects cleared the cursor.
The server verified that neither protected target acquired a restore
reference and no restore command was admitted. Schema and credential
cleanup passed. The database stopped after a separate check found zero
fixture schemas. This exercise used seeded control-plane rows only.

### Collector acknowledgement on 26 December

**S24.** The [node](../../../internal/nodeclient/publication_collection.go)
now compares the assigned collector, project and submitted result with
the returned tombstone. Twelve acknowledgement cases passed under the
race detector for both fresh and replayed replies. PostgreSQL 16 race
tests verified the first and replayed completion after reassignment,
including the unchanged source identity, a single remote release and
refusal of changed accounting. The temporary cluster was stopped.

Linux amd64 vet and test compilation passed. The local worker fixtures
require Linux openat2 and failed during setup on macOS. Hosted execution
must verify the two lost acknowledgement cases, large plans and full
journals. An uncommitted report can leave work eligible again. A lost
reply after commit must leave the completed collection off the queue.

At `c1afff76b` the [node client log](https://github.com/Shapehost/shapebox/actions/runs/51879566591/job/160395541373)
records six passing decoder evidence cases including Unix worker and
missing index. This run predates the collector acknowledgement change.

The [isolated Linux log](https://github.com/Shapehost/shapebox/actions/runs/51881190299/job/160400660749)
at `499d31d61` confirms detached approvals in both paired comparisons
and the joint cold lost reply. The latter recorded nine predecessor
and eleven successor witness processes. Enrollment revision checks
were added later and require their own job evidence.

### Fenced origins and transfer recovery on 26 December

**S32.** The [separate-cluster run](https://github.com/Shapehost/shapebox/actions/runs/51876338060/job/160385053456)
at `386bc40b2` passed scheduled fenced recovery, including replacement
restore admission, truncated copy, corrupt chunk, wrong manifest and
takeover. It predates the [origin comparison](../../runbooks/disaster-recovery.md#fenced-origin-comparison).
Five focused race tests passed for target configuration, startup receipts,
equivalent origins, fenced receipt separation and takeover. The broader
local package run failed creating oversized retention fixtures. Full
retention coverage needs hosted verification. Routing and independent
installation evidence remain open.

**S19.** [Transfer admission and action tests](../../../internal/userclient/file_stream_recovery_test.go)
passed under the race detector. Conflicting replay flags and nested
identities prevented persistence or release of partial results. The
driver issued zero cleanup requests for a duplicate replay flag during
a simulated pin failure. The validated fresh admission still issued
one cleanup request. These checks use an HTTP fixture.

### Restore history index on 26 December

**S22, S24 and S36.** On PostgreSQL 16.16 the [page plans](../../../internal/machines/snapshot_recovery_page_integration_test.go)
used a 647,168 byte index for 8,192 released references with equal timestamps
and one active import. Both automatic and forced generic plans scanned
1,025 rows once with zero filtered rows. The latest scan touched 47 blocks
and the older scan below operation 2049 touched 46. These numbers cover
the reference scan only. The full older query used 12,346 block accesses
under automatic planning and 796 with the forced generic plan. Production
latency and fleet capacity remain unmeasured.

Race tests refused a mismatched project or original machine operation
on the extra row. The HTTP isolation checks and Chromium paging case
passed, including browser fixture schema and credential cleanup.
The [110 to 111 upgrade](../../../migrations/publication_restore_history_integration_test.go)
refused three conflicting definitions without advancing the ledger,
preserved the concurrently built index across replay and rejected the
older migration plan. Interrupted prebuild and repair also passed.
See [upgrade and rollback](../../operator/upgrade.md#publication-restore-history-0111).

### Recovery and interruption checks on 26 December

**S32.** Two [scheduled startup runs](../../reports/scheduled-fenced-2026-12-16.md#first-readiness-on-26-december)
passed under the race detector. Each covered four restores on a separate
cluster. The first readiness observations after verified source removal
were 1.390 and 1.154 seconds. Independent installed recovery remains open.

**S04.** The [joint fixture](../../../internal/machines/teardown_inventory_joint_integration_test.go)
requires both cold scenarios to refuse service pre-apply after administrator
demotion and verify it after restoration with unchanged plan files. The
detached case expects 241 issuer comparisons. This probes the issuer after
the walks. Installed custody and the final locked apply remain open.

**S08.** The [replacement fixture](../../../internal/serviceinstall/upgrade_swap_exit_linux_test.go)
requires 28 writer deaths across swap and restore with forwarding enabled.
It checks staged files, live names, backup identity and reacquisition of
three directory locks. Both Linux test binaries cross-compiled for amd64.
Hosted execution of both fixtures remains pending. Process exit cannot
establish power-loss durability or installed rollback readiness.

### Hosted case verification on 26 December

- **S04.** The [isolated Linux inventory log](https://github.com/Shapehost/shapebox/actions/runs/51883489150/job/160408124479)
  at `b52838fe4` records 29 enrollment challenges each for process restart,
  lost reply and joint lost reply. Each verified cold enrollment revisions
  and refused missing approval. The later pre-apply administrator checks
  still need their own results.
- **S08.** The [unit log](https://github.com/Shapehost/shapebox/actions/runs/51882160820/job/160403802482)
  at `043a8efc5` records all twelve terminal writer deaths from receipt
  sync to cleanup sync. Other tests skipped in the same job. This evidence
  excludes the later swap and restore interruption cases.
- **S22.** The [Linux client log](https://github.com/Shapehost/shapebox/actions/runs/51884507586/job/160411410610)
  at `fa66d0d25` records eight decoder contract cases, seven runtime cases
  and collection stopping at the first gap. The package passed without
  individual output for the other collector cases. The [runner](../../../scripts/ci/interruption-tests.sh)
  now requires 14 named collector tests and 28 subtests. Local selection
  matched the Go test inventory and all twelve acknowledgement variants
  passed under the race detector. Both lost reply cases, large plans and
  full journals still need explicit hosted results.
- **S32.** The [separate-cluster job](https://github.com/Shapehost/shapebox/actions/runs/51885248693/job/160413814361)
  at `572f8422d` passed scheduled fenced startup and disk restore admission
  including the worker after origin comparison changed. The earlier unit
  log at `043a8efc5` shows all six newest-backup retention cases. These
  fixtures leave independent installation and external routing open.

### Browser package correction on 26 December

The paging change at `fa66d0d25` modified a published M3 source. The
[Python check](https://github.com/Shapehost/shapebox/actions/runs/51884507586/job/160411410781)
detected the digest mismatch, also present at `a973369f7`. The correction
at `fc08c0cb0` restored the reviewed bytes. Both standard and cold source
checks passed locally against the original merge. The [current CI driver](../../../scripts/ci/snapshot_recovery_browser.mjs)
imports the published helpers and requires the new paging exercise.
The runner selection tests and Chromium fixture passed with
`restore_paging`, schema cleanup and credential cleanup. No published
digest changed and neither installed browser package was run.

### Snapshot chronology and recovery prerequisites on 26 December

**S01 and S04.** PostgreSQL 16.16 race tests passed three times for
[deleted pairs](../../../internal/machines/teardown_inventory_snapshot_integration_test.go)
and [fork review](../../../internal/machines/teardown_inventory_review_integration_test.go).
Each refused early and late requests across the two suites. Moving the
snapshot creation time one microsecond outside either bound also blocked
the complete history. Valid two-pair history remained readable.

**S08.** The [file replacement suite](../../../internal/serviceinstall/upgrade_swap_exit_linux_test.go)
now covers 22 interruptions without managed forwarding in addition to
the original 28. Each unmanaged case requires the network unit and its
backup to remain absent. Linux amd64 cross-compilation and runner syntax
checks passed. Process execution still needs hosted evidence.

**S32.** The portable replacement admission fixture passed three times
under the race detector including guest parser and boot artifact checks.
The [disk timing requirements](../../reports/scheduled-fenced-2026-12-16.md#disk-recovery-measurements-required-on-26-december)
still need a hosted run. No guest boot or independent recovery is claimed.

### Source shutdown and retention evidence on 26 December

**S01 and S04.** The [source check](../../../internal/machines/teardown_inventory_snapshot.go)
reconstructs the stop from the captured incarnation. PostgreSQL 16.16
race tests passed for ordinary history, fork review, mixed owners and
warm sources. Moving the stop request before admission or past observation,
moving completion past capture issue, and changing a request digest,
observation digest, applied receipt or compute release each refused
the entire affected history. This verifies database evidence only.

**S32.** Eleven [schedule tests](../../../internal/cprecovery/schedule_test.go)
passed under the race detector. A prior v1 record retained the exact
off-site timestamp. Duplicate timestamps, incorrect case and invalid
UTF-8 produced zero. Introducing a pending-copy marker after the scan,
during incomplete removal, at the final verified deletion or at the
deletion limit triggered a refusal and a fresh inventory. The tests
checked the snapshot timestamp, incomplete alert and completed deletion
count in the parsed metrics. See [retention](../../runbooks/control-plane-backup-schedule.md).

### Inventory and attribution on 26 December

**S07 and S09.** All 31 [LW18 tests](../../../scripts/lab/test_lw18_inventory.py)
passed, including ambiguous memory records. The 100 release source tests
passed with warnings treated as errors, including conflicting headings
and changes to the four vendored SPDX comments. The [replacement transfer](../../reports/android-builder-2026-12-16.md#replacement-package-inventory-on-26-december)
produced identical unsigned package inventory on two Python versions.
No lab, licence or signing decision follows from these checks.

**S04 and S32.** At `ad488e4ba` the [isolated Linux job](https://github.com/Shapehost/shapebox/actions/runs/51887475520/job/160420984422)
recorded service refusal after demotion and verification after restoration
in both detached and extended fixtures. The [separate-cluster job](https://github.com/Shapehost/shapebox/actions/runs/51887475520/job/160420883141)
recorded 238 passes. Scheduled startup reached readiness 1.121300688 s
after observed loss including probes, with zero artifacts. Three replays
took 1.149732519, 1.16368239 and 1.376528326 s. The disk recovery
replacement worker test took 2.84 s and stopped before launch. These
fixture timings do not establish end-to-end recovery on installed hosts.

### Deletion and stop completion on 26 December

**S04.** Eight PostgreSQL 16.16 integration tests passed under the race
detector. [Restart history](../../../internal/machines/teardown_inventory_restart_integration_test.go)
now checks the exact deletion request and digest, admission through
completion, reservation release time and the recorded result for the
current incarnation. A spontaneous terminal stop can have no stop row.
A present row with an empty operation ID failed review. Recorded stops,
including [implicit stops](../../../internal/machines/teardown_inventory_implicit_integration_test.go),
must confirm compute release and continued reservation ownership before
the next acknowledgment or final deletion. Ordinary, mixed, warm, fork
and four-owner fixtures passed. The disposable database was removed.
This review gives no authority to remove retained records.

**S22.** At `aaf31bd8a` the [Linux client job](https://github.com/Shapehost/shapebox/actions/runs/51887614961/job/160421318339)
recorded all 42 collection passes including subtests. The log names lost
replies before and after commit, a plan larger than one response, progress
replay and all three full-journal cases. This supplies the named results
missing from the earlier run at `fa66d0d25`.

**S32.** The [hosted disk fixture](../../reports/scheduled-fenced-2026-12-16.md#hosted-disk-fixture-at-0c1eeb32d)
reached the final checks in 5.343 seconds. Guest launch remains outside
that measurement.

### Control-plane file replay and upgrade interruption on 26 December

**S05.** The [offline replay](../../runbooks/release-n-format4.md#replay-control-plane-file-evidence-offline)
passed ten synthetic tests covering all five journal lengths, explicit
absence, fallback account IDs, changed file identity and an unjournaled
next file with correct bytes. The 56 installer and five backup planner
tests passed with the shared installer review check. INS-07 stays open
for account and file installation, durable journaling and installed replay.

**S08.** At `ad488e4ba` the [Linux unit job](https://github.com/Shapehost/shapebox/actions/runs/51887475494/job/160420916781)
recorded the exact 28 leaf cases of `TestUpgradeSwapProcessDeath`.
Both swap and restore covered write, file sync and rename for helper,
node, forwarding and preflight, then unit and configuration directory
sync. The job had 32 other skips. This evidence covers fixture process
death and leaves installed upgrade and rollback open.

### Managed network observation on 26 December

**S05 · LAB-09.** The [agent test](../../../cmd/node-agent/network_prepare_test.go)
passed under the race detector for a missing path, a nonempty directory,
a regular file, a symlink, a failed lookup and a failed preparation.
Three forwarding tests and the generated network, helper and node
[unit comparison](../../../internal/serviceinstall/m5_delivery_units_test.go)
also passed. These checks cover log classification, replay, lock loss
and unit bytes. The [reboot procedure](../../runbooks/r8-fresh-install-drill.md#8-node-reboot-10-min)
still needs first-invocation evidence from an authorized installed boot,
followed by qualification and a fresh heartbeat. No host was rebooted.

### Backup publication and restored startup on 26 December

**S08.** The [backup writer cases](../../design/upgrade-interruption-review.md#interruption-while-publishing-the-original-service-files)
compiled for Linux AMD64. The runner accepted all 19 synthetic pass names
and rejected each single skip, including both layout parents and the
top-level test. The 16 process deaths still require hosted Linux results.

**S32.** The [startup drill](../../reports/scheduled-fenced-2026-12-16.md#startup-refusals-with-matching-receipt-pins-on-26-december)
passed all four migration mismatch and three previous-attempt receipt
cases on PostgreSQL 16.16. Both use a pin matching the supplied receipt.
The runner now requires all seven cases by name.

### Upgrade swap coverage on 26 December

**S08.** The [Linux job](https://github.com/Shapehost/shapebox/actions/runs/51888775653/job/160425046325)
at `356446414` recorded exactly 50 swap and restore interruption cases.
The 28 managed cases and 22 unmanaged cases matched all expected file
and directory boundaries. Backup publication has a separate test added
later at `01cc31736`.

### Placement, restore and Android evidence on 26 December

**S14.** Five [placement cases](../../reports/lnx17-interrupted-placement-2026-12-14.md#replacement-during-deletion-on-26-december)
passed three times with PostgreSQL 16.16 and the race detector. Both
machine and disk quotas held during an uncommitted reservation release.

**S23.** The [lost seal cases](../../reports/m4-recovery-2026-12-16.md#interrupted-seal-and-conflicting-lookup-on-26-december)
compiled for Linux AMD64. The local worker run stopped at the Linux
`openat2` journal prerequisite. Named Linux results are pending.

**S31.** Live and archived Android report checks now reject the two
[ordering errors](../../reports/m0-10-checkpoint-identity-2026-12-14.md#setup-and-clock-ordering-on-26-december)
reproduced in simulation. Installed Android and two-host runs still
require separate authorized capacity.

### Installer continuity and restart checks on 26 December

**S05.** The [hosted Python job](https://github.com/Shapehost/shapebox/actions/runs/51890683259/job/160431167529)
at `e85eb6280` passed the original ten replay tests. All twelve local
tests passed after adding [previous journal checks](../../runbooks/release-n-format4.md#replay-control-plane-file-evidence-offline).
Of 25 length pairs, five allow the same prefix and four advance a single
file. The other sixteen refuse. The operator still supplies the prior
journal and its pin. No host files were installed.

**S08.** Two [directory checks](../../design/upgrade-interruption-review.md#directory-checks-before-rollback-intent)
compiled for Linux AMD64. The service lock runner requires both by name.
Linux execution remains pending.

**S12.** Four inventory and three cleanup tests passed locally. Twelve
helper observations with inconsistent approval or scope refused across
both generation outcomes. The [R2 procedure](../../runbooks/m1-follow-on-release-n.md)
still requires independent installed observations.

**S32.** The [separate-cluster job](https://github.com/Shapehost/shapebox/actions/runs/51891717156/job/160434464088)
at `01cc31736` passed all four wrong-plan and three stale-receipt startup
cases by name. The authorized recovery drill remains open.

### Restore verification and compute release on 26 December

**S32.** The [copied backup checks](../../reports/scheduled-fenced-2026-12-16.md#checking-the-copied-backup-on-26-december)
passed for both recovery points across four fenced startup attempts.
CI requires each target verification by name.

**S14.** The [interrupted stop test](../../reports/lnx17-interrupted-placement-2026-12-14.md#compute-reuse-after-interrupted-stop-on-26-december)
verified quota enforcement through rollback and reuse after a lost
commit reply. Both boot paths passed three times alongside interrupted
creation. Installed stop recovery and two-host placement remain open.

### Stop publication and node replay on 26 December

**S13.** The [stop checks](../../design/authorized-stop-retry.md#journal-continuity-and-applied-stop-reports)
preserve the manager's ownership if the lifecycle directory moves and
the node's applied terminal if a later report disagrees. Five PostgreSQL
16.16 tests passed three times under the race detector in 8.174 seconds.
They covered receipt replay, lost commits, rollback, failed startup and
later reports. The disposable cluster was removed.

The [interruption runner](../../../scripts/ci/interruption-tests.sh) selects
both new journal cases and seven new node restart cases. Both test
binaries compiled for Linux AMD64. Hosted execution remains pending.
LNX-24 still needs the installed interruption drill. Automatic retry
and helper restart repair remain disabled.

### Checkpoint timing and network progress on 26 December

**S28.** The [guest clock checks](../../reports/s28-clock-replies-2026-12-14.md#clock-sample-order-on-26-december)
rejected a reversed reply order previously accepted at `d9a3cd92c`.
The clock and guest transport selection passed ten shuffled race runs.

**S29.** The [ledger reader](../../reports/s29-network-cycle-evidence-2026-12-14.md#network-ledger-byte-counts-on-26-december)
accepted the real Go client's loopback output and refused incorrect
byte counts. Five Linux bundle tests remain unverified in this run.
Neither result supplies an installed cycle for M0-08 or M0-09.

### Restore accounting and applied shutdown replay on 26 December

**S23.** All fourteen pinned worker recovery cases passed on Linux
at `4dc38acc6`. The [accounting test](../../reports/m4-recovery-2026-12-16.md#helper-failure-accounting-on-26-december)
passed three times with PostgreSQL. Linux execution of the two new
worker backoff cases is pending.

**S13.** The [node job](https://github.com/Shapehost/shapebox/actions/runs/51894706269/job/160444047092)
at `d9a3cd92c` passed all seven `TestRuntimeReportAppliedStopAfterRestart`
cases, including recovery of the original applied receipt while flushing
a pending report. The host journal checks run in a separate job.

### Delayed restore acknowledgements on 26 December

**S23.** The [Linux job at `a93b7dc4e`](https://github.com/Shapehost/shapebox/actions/runs/51892865550/job/160438127148)
passed all fourteen pinned import recovery cases. The new
[terminal reporting checks](../../reports/m4-recovery-2026-12-16.md#delayed-terminal-replies-on-26-december)
cover a separate A6 failure mode. PostgreSQL replay and release passed
three race runs. The delayed worker cases later passed at `a8c25555a`.
Installed provider acceptance and release gates remain open.

### Schedule evidence and hosted recovery checks on 26 December

**S32.** The [local schedule comparison](../../reports/scheduled-copy-2026-12-14.md#seal-recheck-in-the-drill-record-on-26-december)
verified that the LW12 reader includes the seal recheck after successful
and interrupted copies. L12 still needs the independent recovery target,
custody evidence and an approved window.

**S08 and S13.** The [unit job at `5fb5f51d5`](https://github.com/Shapehost/shapebox/actions/runs/51893451377/job/160440015771)
passed `TestRestoreStoppedSwap/units_pin` and `config_pin`. The
[host runtime job at `d9a3cd92c`](https://github.com/Shapehost/shapebox/actions/runs/51894706269/job/160444047440)
passed both `TestAuthorizedStopLifecyclePublicationFailure` cases for
a displaced intent and a displaced terminal record. These are Linux
fixture results. Installed recovery remains open.

All 64 LW12 tests passed, including the payload pin checks and the
schedule objective boundary with a 250 ms recheck.

**S34 and S35.** The [workload comparison](../../reports/s34-recording-accounting-2026-12-14.md#session-and-snapshot-checks-on-26-december)
preserved all 16 Go session and budget verdicts. The reader refused
all 16 reports with the corresponding check removed. Installed capacity
and soak evidence remain outstanding.

### Lifecycle evidence on 26 December

**S31, S07 and S29.** The [Android simulations](../../reports/m0-10-checkpoint-identity-2026-12-14.md#left-swipe-and-interrupted-dwell-on-26-december)
caught changed button state and skipped steps and kept the interrupted
cycle's cause. The [pair review](../../reports/g0-decision-inputs-2026-12-16.md#selected-attempts-on-26-december)
separates the latest attempt from historical success. The
[network comparison](../../reports/s29-network-cycle-evidence-2026-12-14.md#witness-profile-on-26-december)
verified the selected workload and refused inconsistent evidence.
M0-10 and M0-12 remain open.

**S08 and S28.** The [Linux job at `01cc31736`](https://github.com/Shapehost/shapebox/actions/runs/51891717365/job/160434465270)
passed all nine managed and seven unmanaged cases of
`TestUpgradeBackupProcessDeath`. The [host runtime job at `5303fe4dd`](https://github.com/Shapehost/shapebox/actions/runs/51895458274/job/160446456593)
passed all five clock order cases including reversed observations and
the exact duration boundary. Installed restart and clock checks remain open.

### Interrupted launch on 26 December

**S13.** The [create review](../../reports/launch-cancellation-2026-12-16.md#interrupted-create-on-26-december)
now rejects work after interruption. The helper checks cancellation
after workspace creation and ownership changes. PostgreSQL 16 verified
reservation accounting through authorization retries, stop and deletion
with simulated runtime observations. LNX-25 remains open.

### Recovery and reservation checks on 26 December

**S32.** The [drill evaluator](../../reports/s32-recovery-timing-2026-12-14.md#publication-evidence-on-26-december)
rejects contradictory publication counts even when every summary check
passes. The installed restore and owner decisions remain open.

**S04 and S14.** Five PostgreSQL 16.16 tests passed three times with
the race detector. The [mixed history test](../../../internal/machines/teardown_inventory_mixed_integration_test.go)
first reproduced acceptance of a shutdown received one microsecond
before the stop request it named. The reader now checks that order
while allowing spontaneous reports. It requires terminal revision two
for stop and delete and the exact compute release time at the last
stop or, without one, deletion. Restart, implicit stop and four-owner
fixtures also passed. The [capacity test](../../../internal/machines/scheduling_restart_capacity_integration_test.go)
raced a cold restart and a create for one compute slot. Rollback let
the restart proceed. A lost reply after commit preserved the create.
Replaying the old stop kept the successor's charges intact. INS-46
and LNX-17 still require installed proof. No cleanup was authorized.

**S23.** The [node job at `a8c25555a`](https://github.com/Shapehost/shapebox/actions/runs/51897140065/job/160451832389)
passed both lost seal report formats, both delayed reply positions,
terminal acknowledgement and recovery after release.

### Soak and capacity replay on 26 December

**S35 and S34.** The [stream checks](../../reports/s35-soak-evidence-2026-12-14.md#file-transfers-and-step-latency-on-26-december)
verify transfer bytes and latency evidence before crediting sessions.
The [capacity comparison](../../reports/s34-recording-accounting-2026-12-14.md#machine-and-process-readings-on-26-december)
checked running counts, resident memory and garbage collection pauses.
OPS-01 and OPS-02 still need the approved uninterrupted soak, installed
capacity ladder and owner review.

### Viewer limits and VMM identity on 26 December

**S30 and S31.** The [template](../../android-limitations-and-fork.md#limitations-block-m6-05)
now discloses the native viewer's two-second minimum capture interval.
The Go template output retained all nine statements in the JavaScript
panel reader and kept acceptance pending. All 27 UI tests passed.
The display, acceptance and Android machine tests passed under the race
detector. Both vet configurations passed. The [managed driver](../../runbooks/android-managed-acceptance.md)
refused a template missing the new statement before creation. Require
matching releases. The [viewer decision](../../decisions-brief.md#still-open-after-5-december)
and installed application evidence remain open.

**S29.** The [network replay](../../reports/s29-network-cycle-evidence-2026-12-14.md#host-runtime-continuity-on-26-december)
requires distinct host VMM identities on one boot across all cycles.

**S13 and S23.** The [Linux job at `7abeef95d`](https://github.com/Shapehost/shapebox/actions/runs/51899626723/job/160459800342)
passed both new cancellation cases. The opt-in real boot was skipped.
The [node job at `a3f26094a`](https://github.com/Shapehost/shapebox/actions/runs/51896105237/job/160448525642)
passed both formats of `TestPublicationRestoreLostSealReportAndLookup`.

### Android attachment and upload evidence on 26 December

**S31.** The [regression checks](../../reports/s31-android-graphics-2026-12-14.md#attachment-and-upload-evidence-on-26-december)
distinguish per-user stream capacity from other refusals and require
a committed upload for the probe and each app. M6-02 and M6-04 remain
open pending installed evidence and the viewing protocol decision.

### Fork package isolation on 26 December

**S31.** [Fork removal and durable write regressions](../../reports/s31-android-fork-write-2026-12-14.md#fork-uninstall-and-failed-writes-on-26-december)
passed locally. The source must retain its probe after removal on the fork.
Both fixture apps now report failed writes even when new data is readable.
Historical APK pins remain unchanged. L15 still needs newly built fixtures
and installed results for M6-02 and M6-04.

### Literal text in the browser on 26 December

**S31.** [Chromium and UI checks](../../android-managed-text.md#literal-text-in-chromium-on-26-december)
verified the byte boundary, exact text submission and recovery after a
mismatched container epoch. The runbook now distinguishes that browser
fixture from the pending L15 focused-app delivery and replay evidence.

### Database retries and operation traces on 26 December

**S35.** [Acknowledgments and observations](../../reports/s35-database-outage-http-2026-12-14.md#pending-acknowledgments-and-reports-on-26-december)
replayed after refused and stalled PostgreSQL connections. M7-02 stays open.

**S34.** The HTTP API now records the admitted operation on snapshot delete,
snapshot and publication restore, publication management, damage fencing
and the main checkpoint routes. Checkpoint cancellation and deletion IDs
remain internal. Discovery refresh retains the request trace. The separate
cold recovery, repair and disposal routes still need review.

PostgreSQL 16.16 race tests matched deletion, cancellation and revocation
traces to the original operations on replay. The fork test passed synthetic
admissions through the response writer and exercised actual disclosure
lookups, including a missing template. The checkpoint middleware test
covered eight actions with and without command details. The store tests
checked cancellation and damaged deletion IDs against audit and operation
records. Telemetry, HTTP API and control-plane tests and integration vet
passed. Installed log collection, retention and soak evidence remain open.

### Recovery and repair traces on 26 December

**S34.** The [cold response writer](../../../internal/httpapi/checkpoint_cold.go)
now distinguishes launch, contained recovery, uncertain launch recovery
and disposal. Six ordinary recovery and repair actions and three retirement
and disposal actions also identify the admitted operation. Tests used
distinct IDs for earlier commands and the new action. Missing cold or
retirement commands retained request correlation without borrowing a
different command ID.

The HTTP API, control-plane and telemetry suites passed. Focused race
tests included PostgreSQL 16.16 route checks and synthetic response
records for the 13 mappings. Integration vet passed. The mapping tests
do not establish installed delivery or retention of the logs.

**S35.** The [first restore job at `cab98bfb4`](https://github.com/Shapehost/shapebox/actions/runs/51903455346/job/160472053076)
passed the disaster recovery tests before the SeaweedFS download returned
HTTP 403. The [job at `6a165a48f`](https://github.com/Shapehost/shapebox/actions/runs/51903936500/job/160473578510)
verified both archive and executable hashes and passed the missing store,
integrity mismatch and control cases in both publication formats on
disposable S3. The earlier revision requires its own result.

### Combined local checks on 26 December

At `0e3667a7877528384d0c61e907c35750d126ee06`, all eleven named Go
tests below ran under the race detector with integration tags on macOS
ARM64 and disposable PostgreSQL 16.16. No case skipped. The [hosted
machines job for #1426](https://github.com/Shapehost/shapebox/actions/runs/51899626723/job/160459800446)
reported a package pass only. The named results here are local.

| Scope | Tests |
| --- | --- |
| Store recovery and scheduling | `TestDatabaseOutagePendingAckAndReportReplay`, `TestUnconfirmedStartGrantRetryThroughDelete`, `TestSchedulingRestartBehindUnconfirmedCreate`, `TestTeardownMixedSnapshotOwners` |
| Checkpoint and recovery traces | `TestCheckpointAdmissionCorrelation`, `TestColdAdmissionCorrelation`, `TestCheckpointDisposalAdmissionCorrelation`, `TestOrdinaryCheckpointAdmissionCorrelation` |
| Snapshot and publication | `TestPublicationAdmissionCorrelation`, `TestSnapshotDeleteAdmissionCorrelation`, `TestRestoreResponseCarriesAndroidForkDisclosure` |

The [Android UI and Chromium checks](../../android-managed-text.md#literal-text-in-chromium-on-26-december)
passed again with 28 tests and zero skips. Six Go tests passed on the same
revision without the race detector. They covered upload continuity, fork
uninstall, desktop refusal scope, the passing app set, invalid swipe
timestamps and every M6-04 assertion failure case. The simulated apps
and API responses provide no installed guest, focused field or soak time.

The [restore retry for #1430](https://github.com/Shapehost/shapebox/actions/runs/51903455346/job/160477100557)
on the unchanged `cab98bfb4` verified both SeaweedFS hashes and passed
`TestPublicationRestoreOnDisposableS3` in both formats, including
missing store, integrity mismatch and control. This closes the earlier
download failure for that revision.

The [paired Linux builds](../../reports/merged-build-2026-12-14.md#linux-test-merge-on-26-december)
matched for the #1434 test merge. The comparison covers the archive
and companion with disposable publishers. REL-02 remains open.

## Upgrade authorization refusals

**S03 and S37.** The [registry](../../../internal/audit/actions.go)
separates refused administrator requests from successful grants.
The [window tests](../../../internal/audit/upgrade_refusal_test.go)
covered 64 concurrent requests, administrator and reason isolation,
session and target changes, and the exact 60-second boundary.
The audit package passed under the race detector. Both ordinary and
integration vet passed. The [PostgreSQL 16.16 test](../../../internal/audit/upgrade_refusal_integration_test.go)
passed under the race detector after correcting the absent operation ID
assertion to match migration 0078. It verified the chain after rollback
and cancellation, suppression across sessions, count recovery when no
database is available and failure accounting on a closed pool.

The [deployment work](../../design/upgrade-issuer-storage.md#remaining-deployment-work)
includes authenticated policy decisions, suppression coordination and
metric export. No production issuer is enabled. SEC-07 remains open.

## Cold review after the final callback

**S04.** On top of `6f4824526`, the [PostgreSQL fixture](../../../internal/machines/teardown_cold_source_integration_test.go)
returned a scope when either administrator lost the role during the last
local observation. The [final issuer snapshot](../../design/teardown-freshness.md#final-issuer-snapshot-on-26-december)
now refuses both cases and an unrelated append at the same point.
The role changes and restorations preserved the approved audit head.
All 15 source cases and seven paired handoff cases passed on PostgreSQL
16.16 with race detection. The late requester case also passed in
isolation. Integration vet and shell syntax checks passed. The
[Linux runner](../../../scripts/lab/teardown-joint-test.sh) now requires
the five new cases. Installed custody and the final check under the
original DATA lock remain open for INS-46 and L14.

## Boot shutdown timing and cleanup evidence

**S39 and S34.** The [measurement runbook](../../runbooks/m0-baseline-measurement-tools.md)
now separates timed shutdown, serial drain and verified resource removal.
The [fake host tests](../../../scripts/lab/test_boot_timing.py) distinguish
a timed-out wait with successful cleanup from a completed measurement
with a busy cgroup. Neither contributes a valid sample. A namespace
creation timeout leaves no serial log and fails run cleanup verification.
Locally 38 tests passed. The separate mount test skipped because it
requires `/dev/shm`. No guest was booted. M0-11 and INS-18 still need
dedicated-host measurements.

## Source loss and pointer timing on 26 December

**S23 and S34.** The [source loss scenarios](../../reports/m4-recovery-2026-12-16.md#terminal-abort-with-the-source-unavailable-on-26-december)
passed twice on PostgreSQL 16.16 with the race detector, including one
run through the focused CI selection. The [desktop measurement](../../reports/m0-interaction-deadlines-2026-12-14.md#split-desktop-headers-on-26-december)
regression failed with the earlier eligibility predicate and passed
with the type-byte check. Both Go vet configurations passed for machines
and the interaction client. M4-02 and M0-11 need installed measurements.

## Android launch and readiness evidence on 26 December

**S31.** The [live and archived reviews](../../reports/m0-10-checkpoint-identity-2026-12-14.md#launch-screenshots-and-readiness-on-26-december)
now reject repeated before and after PNG digests within one launch and
readiness that precedes the measured resume. M0-10 needs installed
cycles. The [paired Linux builds for the #1437 test merge](../../reports/merged-build-2026-12-14.md#cleanup-and-teardown-test-merge-on-26-december)
matched before these changes. Their disposable signatures provide no
production signing approval.

## Gate recommendations and Linux verification on 26 December

At `62fe6a5cc` the [G0 and G4 reviewers](../../reports/g0-g4-review-2026-12-26.md)
recommended holding both gates. A separate recount of the disk campaign
matched all 100 cycle IDs, 99 collections and zero failed events.
The current register and the baseline ledger differ on eight of 117
assigned findings. LAB-12, LAB-17, LAB-57, SNP-21 and SNP-24 now have
fixed status, SNP-25 is an accepted risk and SNP-59 and SNP-60 require
lab evidence. The baseline columns remain unchanged.

**S04.** The [isolated Linux job](https://github.com/Shapehost/shapebox/actions/runs/51907847990/job/160486020530)
ran on test merge `da03969f67d09367401363058958b2778de3ad04` for #1436.
All 15 `TestTeardownColdInstallationSource` subtests passed, including
`late_actor_demoted`, `late_admin_demoted` and `late_append`. These are
fixture results. They grant no authority to alter retained records.

## Installation, Linux and browser findings on 26 December

The [G1, G2 and G3 reviews](../../reports/g1-g3-review-2026-12-26.md)
at `62fe6a5cc` cover 16 tasks and 154 findings. The reviews retain
three bounded passes and recommend holding all three gates. BRW-17 now
distinguishes the historical installation from later browser simulations.
The LW4 runbook identifies the source tool while keeping both release
pins outstanding.

At `094b0f49e` the [offline cleanup reviewer](../../../scripts/lab/m1_restart_cleanup_review.py)
accepted 21 inconsistent precheck and helper observations. It now
requires a Ready plan and current heartbeat at both steps. The helper
plan cannot predate the node read. All eight restart tests passed,
including equal and advancing heartbeat times for changed and unchanged
generations. Three lab payload pin tests passed. The pinned writer and
payloads are unchanged. R2 remains held.

## Final three gate reviews on 26 December

The [G5 through G7 review](../../reports/g5-g7-review-2026-12-26.md)
covers the remaining 17 tasks and 431 findings at `62fe6a5cc`. Across
all eight gates the reviewers retained seven bounded passes among 50
tasks. All 702 assignments were reviewed. No gate closed. The
[owner decisions](../../decisions-brief.md#owner-decisions-on-26-december-2026)
allow signed RFB subject to installed measurements and specify independent
upgrade and rollback confirmation.

The Android driver reserves the built-in probe upload name for both
durable and ABI rejection fixtures. The configuration refusal and
passing app-set tests passed under the race detector. Vet passed for
the driver and command. These tests use simulated devices.

## Stage 1 observation on 26 December

The [stopped stack](../../../internal/hostruntime/stopped_stack.go)
has its own digest domain. The local helper exposes it separately from
running generation observations. The installer probe pins the helper
PID and requests the stack as the node account. Projection, invalid
inputs, route handling and handler inventory passed under the race
detector. Linux AMD64 vet passed for hostruntime, localhelper,
serviceinstall and the CLI. The privileged Linux probe still needs a
hosted run. This change confers no upgrade eligibility. Binding the
probe to resource continuity and checking restored startup remain open.

The [Linux timing job](https://github.com/Shapehost/shapebox/actions/runs/51908175212/job/160487052627)
at test merge `7ab19e534` ran all 39 boot timing tests without failure
or skip. This covers the Linux staging fixture only.

## Rollback heartbeat and stack comparison on 26 December

At base `2b7d57649` the [installer comparison](../../../internal/serviceinstall/upgrade_report_generation.go)
now derives the expected full digest from the signed plan and fresh
delegation for forward and restored helpers. The private health check
requires continuity before and after the stopped stack probe and across
the journal append. Production entry points remain held. Linux health
cases require hosted execution. Both comparison tests passed locally
under race detection and Linux AMD64 vet passed for serviceinstall.

The [rollback confirmation](../../design/upgrade-report.md#restored-restart-confirmation-in-postgresql)
and capability parser passed race tests. On PostgreSQL 16.16, separate
store instances registered and committed an ordinary heartbeat. Both
forward and restored confirmation suites passed under race detection.
Seven restored cases rejected the wrong generation, missing invocation,
null marker, pending marker, intervening sequence, second post and wrong
restart. An initial test tried to replace an unmatched commitment. The
test now verifies the conflict and sends the next ordinary heartbeat
before reusing the slot. The database was stopped and removed. This
exercise used test authorization callbacks and no installed services.

A six-zone hourly Scaleway catalog check found no stock for the prepared
Amsterdam EPYC 8124P configuration. Paris SSD inventory differs from
that configuration and lacks the independent NVMe device required by
[L18](../../runbooks/lw18-two-host-lab.md). The available Amsterdam
EPYC 8434P had low stock at €1.562 per hour. This observation establishes
neither two-host availability nor runtime qualification. No order was placed.

## Operator heartbeat audit on 26 December

The [unit](https://github.com/Shapehost/shapebox/actions/runs/51912696725/job/160501404807)
and [PostgreSQL other](https://github.com/Shapehost/shapebox/actions/runs/51912696725/job/160501405241)
jobs on the test merge of `dc45de7` both detected missing administrator
coverage. Registration and confirmation now commit their audit events
with the slot change. The client precheck grants no server authority.

PostgreSQL 16.16 race tests passed for both enrollment and registration
directions. Forced event rejection left registration empty and preserved
the accepted slot byte for byte on failed consumption. Successful retries
and both rollback prefixes recorded exactly one event per change with
matching session, administrator, node, direction and digests. Audit and
grant unit tests and vet of the four affected packages passed.
The [Linux job](https://github.com/Shapehost/shapebox/actions/runs/51912696725/job/160501405156)
passed all eleven installed restart heartbeat cases on the earlier merge.
These fixtures leave installed observer integration open.

## Installed restart evidence and operator checks on 26 December

At base `ad2615637` the [restart path](../../design/upgrade-report.md#first-ordinary-heartbeat-of-the-installed-service)
separates the first ordinary service invocation from the pending upgrade
acknowledgement. The operator tests used a loopback session server and
test registration callbacks. All 19 forward and restored cases passed
under race detection, including changed sessions, demotions, lost
replies and a second restart.

PostgreSQL 16.16 ran both enrollment confirmation and both issuer
registration suites under race detection. Both permitted rollback
prefixes confirmed. Removing the administrator role between heartbeat
and consumption prevented consumption. The disposable database was
stopped and removed. The grant parser tests and Linux AMD64 node-client
vet passed. Local host-stack reporting and generation deadline tests
require Linux openat2 and could not run on macOS. The Linux interruption
job requires eleven installed restart cases. Hosted execution, production
transport, installed rollback and running resource continuity remain open.

## Operator transport and hosted evidence on 26 December

At base `dc45de749`, [operator HTTP coordination](../../design/upgrade-report.md#operator-http-transport)
passed loopback tests with PostgreSQL 16.16 login and session checks.
The issuer and node were simulated in the HTTP test. Both directions
registered once, returned pending once and then confirmed. A different
session of the same administrator, an overlapping registration, the
wrong invocation shape and a repeated consume failed. The first
isolation fixture used a future intent and correctly failed confirmation.
The corrected fixture uses an intent one minute before registration.
All 16 concurrent poll contenders together acquired one handle.

Both registration suites and both enrollment confirmation suites passed
separately under race detection against PostgreSQL 16.16. The databases
were stopped and removed. Wire, client, coordinator, route inventory,
step-up classification and ten decoder seeds passed under race detection.
The inventory found 149 browser and 172 node routes. The full hosted
authorization matrix and installed upgrade remain open. No live reviewer
was configured.

The [Linux service job](https://github.com/Shapehost/shapebox/actions/runs/51911322276/job/160497044549)
on test merge `e35a9d3` passed the stopped-stack parser and both
privileged node-account probes. The [separate-cluster restore job](https://github.com/Shapehost/shapebox/actions/runs/51908806064/job/160489049386)
on test merge `35a6e66` passed source loss before release for control,
missing store and integrity mismatch, both terminal abort cases and
both fifth-failure cases. No restore target database remained. These
fixtures do not establish installed recovery.

## Installer observation lifetime on 26 December

The control plane now shares one registration claim across copies of
an installer review. Its deadline covers registration and subsequent
polls even when an HTTP request finishes. A new review requires fresh
independent evidence. The server still has no installed observer.

PostgreSQL 16.16 race tests exercised observation loss during a blocked
registration, a pending poll, an accepted heartbeat and blocked
consumption. The lock cases observed the database blocker before
cancellation. None returned proof or changed the slot after cancellation.
Both registration directions, HTTP coordination and handle isolation
passed. The audit guard, route inventory, sensitive route check and ten
decoder seeds also passed.

The [Linux service job](https://github.com/Shapehost/shapebox/actions/runs/51911915603/job/160498935007)
passed all nine stack cases for each of the target and restored helper.
The fixtures tested missing or incorrect stack evidence, observation
changes, restart, inode replacement and timeout alongside success.
They leave live resource continuity and running release open.

The [HTTP unit job](https://github.com/Shapehost/shapebox/actions/runs/51913889156/job/160505202515)
on the test merge of `b515cc5` also flagged a whole-stream read inside
the 16 KiB wrapper. The handler now uses fixed storage and checks for
overflow before parsing either message. The complete HTTP and audit
unit packages passed under race detection, including the body guard
and endless-stream seeds. Both HTTP integration tests passed again on
PostgreSQL 16.16 with the simulated reviewer.

## Restored resource continuity on 26 December

The private Stage 1 callback now compares the source process, cgroup
and rollback journal around the node-account probe. The Linux AMD64
installer test binary cross-compiled and the service test script passed
Bash syntax validation. The script requires all 21 cases in
[TestRestoredResourceContinuity](../../../internal/serviceinstall/upgrade_restored_continuity_linux_test.go)
including both permitted predecessors, an altered executable stamp,
a different invocation, changed limits and loss of the rollback intent.
Execution on Linux remains pending. These simulated observations do
not establish an installed rollback. The live writer still needs the
locked callback, running generation check and independent confirmation.

## Receipt replacement during issuer refresh on 26 December

The [PostgreSQL other job](https://github.com/Shapehost/shapebox/actions/runs/51916733821/job/160514291109)
on the test merge of `c2a2759` reached the byte-identical receipt
replacement and refused before the probe. The previous assertion
required one probe. The first refresh must now stop after one issuer
challenge and zero probes. Replacement on the final refresh still
requires a probe. Both cases require recovery and release the lock.

## Locked Stage 1 observation on 26 December

Both [audit unit tests](https://github.com/Shapehost/shapebox/actions/runs/51912696725/job/160501404807)
and the PostgreSQL other job originally failed on the administrator
checks. The replacement jobs 160509039639 and 160509039872 for
`8e3254362` passed.

The installer passes the original settled replay and reviewed digest
to the writer and checks the expected journal around the resource
scans. Linux AMD64 cross-compilation of the installer tests and Bash
syntax validation passed. The Linux service suite requires eight
locked journal cases, eighteen target continuity cases, receipt
replacement before replay, restored dispatch and refusal without a
continuity observer. Runtime results remain pending. The installed
envelope preflight remains closed pending the independent operator
channel and modern rollback hold. No installed drill or gate closure
is claimed.

## Modern rollback startup hold on 26 December

Both replacement jobs for `0220fb7d4` passed, including HTTP unit job
160511252453 and PostgreSQL other job 160511252821. The
[Linux service job](https://github.com/Shapehost/shapebox/actions/runs/51915973366/job/160511840494)
for `8f58d069b` passed all 21 restored resource cases including both
eligible rollback prefixes.

The agent now recognizes a separate root-owned selector and holds
qualification until installer release. Portable forward and rollback
echo, confirmation and capabilities tests passed under race detection.
Broader local heartbeat tests require Linux openat2. The node client
and grant tests cross-compiled for Linux AMD64 and Linux vet passed
for both packages and the agent. The interruption suite requires
25 held heartbeat cases, 24 channel cases and 28 selector cases.
Linux execution is pending. No selector was installed. Source support
checks, installer dispatch, operator proof, terminal retirement and
installed qualification remain open.

The [earlier Linux job](https://github.com/Shapehost/shapebox/actions/runs/51916733821/job/160514290939)
for `c2a2759` passed all 18 target continuity cases, all eight locked
journal cases, both restored dispatch checks and replacement before
replay. Its sole failed subtest was the same first refresh assertion
reported by the PostgreSQL job. The updated assertion awaits CI.

### S08 modern source restart review, 26 December

At `97353fedb` the replacement [PostgreSQL other job](https://github.com/Shapehost/shapebox/actions/runs/51918005398/job/160518423614)
and [Linux unit job](https://github.com/Shapehost/shapebox/actions/runs/51918005398/job/160518423731)
both passed. The Linux log explicitly recorded a pass for
`TestUpgradeIssuerLockedNext/first_refresh`.

The [modern rollback review](../../design/upgrade-report.md#holding-a-modern-rollback-before-qualification)
now has separate stopped registration, running confirmation and exact
selector retirement checks. The agent permits retirement after its final
reply and still rejects loss before confirmation. Portable race tests for
both heartbeat echoes, confirmation and capability parsing passed.
Linux AMD64 test binaries for serviceinstall, nodeclient and upgradegrant
compiled and vet passed for those packages and the node command. Hosted
execution of the 23 registration, 27 running review, 22 retirement and
two selector timing cases remains pending. Live dispatch, the operator
connection, terminal receipt integration and installed trials remain open.
No installed service or lab state changed.

### S08 independent rollback evidence, 26 December

At `d71ddfb4e`, the [node-client job](https://github.com/Shapehost/shapebox/actions/runs/51918151931/job/160518809849)
passed all 25 held heartbeat cases. The [Linux unit job](https://github.com/Shapehost/shapebox/actions/runs/51918151931/job/160518809903)
passed 28 selector and 24 channel cases. These counts precede the
retirement and timing changes in `149d56366`.

The [retained evidence implementation](../../design/upgrade-report.md#retaining-independent-evidence-for-a-modern-rollback)
passed 14 modern history cases, 14 signer and promotion cases and
15 storage cases, including a separate writer process and cold reopen.
Focused race tests also passed for legacy replay and successors, both
release catalogs and issuer review. Linux AMD64 serviceinstall tests
compiled and vet passed. The 19 Linux receipt cases still need hosted
execution. The independent operator store, installed dispatch and live
recovery remain unverified. No gate changed.

### S08 restored node dispatch, 26 December

At `149d56366`, the [Linux unit job](https://github.com/Shapehost/shapebox/actions/runs/51919004323/job/160521540934)
passed 23 registration, 27 running review and 22 selector retirement cases.
The [node-client job](https://github.com/Shapehost/shapebox/actions/runs/51919004323/job/160521541149)
passed all 27 held restart cases, including both selector timing cases.

The [private dispatch sequence](../../design/upgrade-report.md#dispatching-the-restored-source)
connects both restored helper paths to an independently supplied operator
review. Linux AMD64 serviceinstall tests compiled, vet and shell syntax
checks passed. Hosted execution remains pending for 25 identity, 24
observer and 25 dispatch cases. These fixtures substitute the operator
and service manager. Installed acceptance still requires the separate
operator integration and a real restart, heartbeat, recovery and inventory
advance. No installed apply was attempted.

### S08 operator exchange, 26 December

At `ee8204b63`, the [Linux job](https://github.com/Shapehost/shapebox/actions/runs/51919730409/job/160523893092)
passed 19 receipt, 14 history, 14 signing and promotion, and 15 storage
cases. This includes refusal after uncertain publication or promotion.

The [operator exchange](../../design/upgrade-report.md#installer-and-operator-exchange)
passed 112 portable cases under the race detector. These covered 25 TLS
stream cases, 24 installer attempts, 22 operator session cases, four
mutual TLS exchanges with authenticated HTTP fixtures, 29 archive cases
and eight independent pin checks. Linux AMD64 serviceinstall tests
compiled and vet passed for all three packages. Eleven installer adapter
cases await Linux execution. Fixtures do not establish deployment,
installed acceptance, production signing custody or readiness.

### S08 independent control-plane review, 26 December

At `5d71e0ae4`, the [Linux job](https://github.com/Shapehost/shapebox/actions/runs/51920569165/job/160526576125)
passed 25 restored identity, 24 restart observer and 25 dispatch cases.

The [control-plane review](../../design/upgrade-report.md#control-plane-heartbeat-review)
passed four source cases, 25 snapshot refusals, 11 handler cases and two
authenticated HTTP confirmation cases on disposable PostgreSQL 16.16
under the race detector. Both directions returned a pending handle before
the enrolled heartbeat, then the matching acceptance time. Replay failed.
Registration and consumption each left one audit record for the original
session. The fixture substituted the OIDC identity, issuer inputs, installer
observation and node. It used in-process HTTPS requests and real session,
CSRF and database checks. Integration vet passed. The observer remains
unprovisioned. No installed service was changed or release gate closed.

The [first operator CI run](https://github.com/Shapehost/shapebox/actions/runs/51921781513/job/160530494194)
rejected two calls named `Claim` under the outbox consumer guard.
At `9562cf523`, the TLS method is named `ReserveRegistration`. The
unchanged guard passed locally along with the focused operator race tests,
Linux AMD64 installer compilation and vet.

### S08 modern rollback proposals, 26 December

The [live review](../../design/upgrade-report.md#live-review-before-proposing-rollback-inventory)
now checks the restored process against independently retained restart
and operator evidence around replay. Issuer witness, cancellation,
rollback snapshot and modern history tests passed under the race
detector. The local run skipped the root ownership case. Linux AMD64
compilation, vet and shell syntax checks passed. The Linux service
lock job requires 24 new proposal cases, including a prior compact
rollback, loss of either observation and refusal of legacy fallback.
Hosted execution and installed qualification remain outstanding.

### S08 original helper after thaw, 26 December

At `9562cf523`, [PostgreSQL integration](https://github.com/Shapehost/shapebox/actions/runs/51922601323/job/160533261513)
passed with the outbox guard unchanged. The [Linux job](https://github.com/Shapehost/shapebox/actions/runs/51922601323/job/160533261161)
passed all 11 installed operator adapter cases.

The [post-thaw check](../../../internal/serviceinstall/upgrade_forward_observe_linux.go)
now compares the original helper's stopped stack between service and
resource observations. Ten new cases cover the probe and its authority.
Ten more require refusal for uncertain target and restored helper results.
Linux AMD64 test compilation, vet and shell syntax checks passed.
Hosted execution remains pending. Installed envelope apply stays disabled.
The current helper protocol has no distinct authenticated negative result.
An unavailable observation cannot authorize a candidate stop.

The [administrator audit checks](https://github.com/Shapehost/shapebox/actions/runs/51922769186/job/160533713890)
flagged the missing registration for the in-memory snapshot constructor.
At `6f13a0a69` both guards passed locally in unit and integration mode.
The authenticated PostgreSQL fixture again verified one registration
event and one confirmation event per session and direction under the
race detector. The constructor performs no database writes.

### S08 hosted review on 26 December

At `6f13a0a69`, both [unit tests](https://github.com/Shapehost/shapebox/actions/runs/51923895761/job/160537384318)
and [PostgreSQL integration](https://github.com/Shapehost/shapebox/actions/runs/51923895761/job/160537384487)
passed after registration of the read-only snapshot check. At `6f39f0890`
the [Linux job](https://github.com/Shapehost/shapebox/actions/runs/51924005876/job/160537790012)
passed all 24 modern proposal cases and 41 existing rollback review cases.
The fixtures cover restart comparison and evidence retention. They cannot
establish installed rollback.

At `14ae50375` the [Linux job](https://github.com/Shapehost/shapebox/actions/runs/51924281382/job/160538562470)
passed 73 forward observation cases including all ten new stopped-stack
checks. All ten target and restored helper uncertainty cases passed.

### Installed Android qualification on 26 December

The [Amsterdam drill](../../reports/android-qualification-2026-12-26.md)
matched the effective initrd for `099cfea86` in a current accepted Linux
smoke receipt. Offline comparison and independent cleanup checks passed.
This covers the qualification prerequisite for that installation only.
No registration or Android cycles ran. A future host needs fresh evidence.

At `0de866b9f`, the [Android registration pins](../../runbooks/release-n-lab02-install-tooling.md#pins-of-the-release-n-android-files-m6-s5)
matched the original B.3a verification output and the six artifacts in
the service review. The computed policy manifest was
`e19956b842ca2c56cf366d51495196a5173a0ec8360fba32e3bbbcc561afb85c`.
The Android, pin and format 4 suites passed 47, 11 and 56 tests respectively.
The format 4 commands reject another build record even with the same agent.
They still require a separate loose disk review. No live policy was issued.

### S08 rollback eligibility before intent on 26 December

The installed preflight and writer check the modern source manifest,
helper, issuer history and restart coordinator before publishing a plan.
Both apply the stricter rollback floors for a candidate that could have
started before its journal entry. The writer checks signed authority at
the actual intent time and repeats the selector check before recording
intent. An unreadable selector stops publication.

The Linux test binary compiled and targeted native service tests passed.
The [hosted job](https://github.com/Shapehost/shapebox/actions/runs/51928697143/job/160552510906)
passed all 30 cases at `33f1df27c`. Both resource envelope
holds remain. An ambiguous stopped-stack failure cannot authorize stopping
the candidate. Installed rollback still requires independent confirmation.

### S08 independent digest custody on 26 December

The [confirmation digest exchange](../../design/upgrade-report.md#independent-custody-of-rollback-confirmation-digests)
passed 43 cases with Go's race detector. Seven checked protocol separation,
28 checked the private store and eight used mutually authenticated TCP
loopback connections. A reader reopened the archive with fresh directory
descriptors and independently retrieved the digest on both sides of the
read. Duplicate publication, changed scope, read-only publication and
incorrect acknowledgements failed. The Linux service and grant test
binaries compiled. Hosted execution and independent installed custody
remain open. Neither envelope hold changed.

### S08 administrator exchange and custody on 26 December

The [retention callback](../../design/upgrade-report.md#prepare-operator-retention-before-registration)
passed 19 refusal cases and three [exchange cases](../../../internal/userclient/upgrade_custody_test.go)
with the race detector. The client used the test administrator session
with separate installer and custodian TLS connections. A read-only
custodian prevented release. Dropping the acknowledgement after the
custodian synced its pin also prevented release. A new reader recovered
the exact confirmation after that lost reply. The user client CI script
passed locally and both Linux test binaries compiled. The control plane
was a fixture. No installed restart or production custody was exercised.

### S08 operator connections on 26 December

At `1a2da1800` the [hosted source guard](https://github.com/Shapehost/shapebox/actions/runs/51930246249/job/160557456151)
accepted the custodian directory lock. The guard checks the exact single
nonblocking acquisition and rejects a different descriptor or mode.

The [operator client](../../design/upgrade-report.md#operator-connections-for-one-startup)
passed 50 preflight cases including two connection controls and five TCP
exchanges with the race detector. Forward and rollback succeeded against
the test endpoints. A wrong installer certificate pin, refusal by the
custodian and a lost acknowledgement withheld success. The user client
CI script reported 89 passes including parent tests. The Linux client
test binary compiled. Installed endpoint provisioning, independent
observation and a real service restart remain open.

### Android two-cycle composition on 26 December

The [comparison](../../reports/android-qualification-2026-12-26.md#composition-review-for-the-next-two-cycles)
reproduced the historical guest agent and bootstrap. Both changed at
`e4d81d215`. The current build checker also refused the historical
bootstrap verifier digest. No old record was modified. The signed
launcher probe passed a streaming bundle check and a private staging
check. Fourteen bundle tests, ten input inventory tests and targeted
template and observer tests passed. L15 remains open.

### S08 supervised listeners on 26 December

The [installer and custodian listeners](../../design/upgrade-report.md#supervised-installer-and-custodian-listeners)
passed 19 listener and 20 certificate identity cases with the race
detector. Seven operator exchanges exercised both directions and refused
incorrect installer or custodian pins. Cancellation during a stalled
handshake allowed a later independent connection. The user client CI
script returned 91 named passes including parent tests. All three Linux
test binaries compiled. The disconnected installer and closed socket
cases still need hosted Linux execution.

The [Linux job at 1a2da1800](https://github.com/Shapehost/shapebox/actions/runs/51930246249/job/160557455921)
passed seven custody stream, 28 pin storage and eight archive exchange
cases. The [job at 42d6e6585](https://github.com/Shapehost/shapebox/actions/runs/51930458582/job/160558042662)
also passed all 19 retention checks and the three operator custody cases.
These fixtures do not establish installed service ownership or release
the resource envelope holds.

### S08 authenticated operator integration on 26 December

The [Linux endpoint job at e4d81d215](https://github.com/Shapehost/shapebox/actions/runs/51931017961/job/160559820840)
passed five exchanges and 50 refusal cases. The separate
[PostgreSQL flow](../../design/upgrade-report.md#authenticated-operator-integration)
passed all five cases locally on PostgreSQL 16.16 with the Go race
detector. Forward and rollback returned the recorded acceptance time.
Custody refusal and restart changes before confirmation and after
retention returned no release result. Hosted integration and installed
recovery remain open.

### S08 process checks around confirmation on 26 December

The [restart observer](../../design/upgrade-report.md#restored-process-checks-around-confirmation)
now samples the restored processes and generation on both sides of
operator confirmation. The Linux AMD64 service installation test binary
compiled and the CI script passed shell syntax validation. Hosted Linux
execution must verify three refusals before confirmation and two after
confirmation with no peer release. These checks use fixture readers.
Independent installed observation and the rollback rehearsal remain open.

### S08 independent observation channel on 26 December

The [observation channel](../../design/upgrade-report.md#independent-observation-channel)
passed 18 stream tests under the race detector. Cancellation initially
exposed a return before socket closure completed. The stream now waits
for the concurrent close. The cancellation case passed 20 consecutive
runs. The user client CI script produced 96 named passes including
parents. Go vet passed for the grant and user client packages.

All six PostgreSQL 16.16 flow cases passed locally under the race
detector with separate installer, observer and custodian connections
for rollback. A different sequence at the observer produced no
confirmation audit event or release. Linux CI and independent installed
provisioning remain open.

The [hosted Python job at 97c926621](https://github.com/Shapehost/shapebox/actions/runs/51931582541/job/160561630707)
also passed all 14 Android probe bundle tests. L15 still requires
installed measurements.

### S08 Linux restart observation service on 26 December

The [Linux job at ead8b2c56](https://github.com/Shapehost/shapebox/actions/runs/51932473157/job/160564393850)
passed 19 listener, 20 certificate identity, seven endpoint exchange
and 25 earlier restart dispatch cases. These include the disconnected
installer and closed listener checks.

The [Linux observation service](../../design/upgrade-report.md#linux-restart-observation-service)
adds seven listener cases, five state checks and six dispatch cases.
The Linux AMD64 test binary compiled, Go vet passed for serviceinstall
and the CI script passed shell syntax validation. Hosted execution of
the new cases remains pending. They use agent-owned fixture directories
and simulated service readings. Installed supervision remains open.

### S08 observer readiness on 26 December

The [Linux job at 486a1acbc](https://github.com/Shapehost/shapebox/actions/runs/51933430178/job/160567438312)
passed all 30 dispatch cases, including all five process and generation
refusals around operator confirmation. This predates the directory
checks and the independent observation listener.

The [readiness protocol](../../design/upgrade-report.md#observer-readiness-before-installer-contact)
passed nine cases under the race detector. The updated CI command
required and found all eight named PostgreSQL 16.16 flow passes locally.
A different readiness registration and an explicit refusal both left
the installer and custodian queues empty, the heartbeat slot unused,
the archives empty and the audit log free of registration and
confirmation events for the node. Linux AMD64 compilation and vet
passed. Hosted readiness tests, installed supervision and the
interruption rehearsal remain open.

### S08 operator command on 26 December

The [hosted job at 6f0c2353b](https://github.com/Shapehost/shapebox/actions/runs/51934110007/job/160569589505)
passed 18 observation stream, 55 endpoint preflight and seven operator
exchange cases. It predates the readiness and command changes.

The [operator command](../../operator/upgrade.md#coordinate-a-supervised-upgrade-rehearsal)
now reads a pinned review document and private role keys on the
administrator host. All 24 document and file cases and the flag,
profile and coordination tests passed under the race detector. The
user client CI script produced 121 named passes including parents.
Linux AMD64 vet passed for the CLI, user client and machine packages
with integration tests enabled.

Both local PostgreSQL 16.16 runs passed eight cases under the race
detector. One used the reviewed client directly. The second started
the compiled CLI as a separate process for forward and rollback. It
reopened the existing profile, returned the fixed coordination result
and preserved the exact rollback confirmation. The child binary ran
without the race detector. These runs used loopback peers and fixture
process readings. Hosted CLI execution, independent provisioning,
installed service ownership and recovery remain open.

### S08 login pairing on 26 December

The [Linux job at c533294da](https://github.com/Shapehost/shapebox/actions/runs/51935022487/job/160572489932)
passed seven listener, 29 restart observer and 36 dispatch cases before
readiness changed. The required operator flow step passed at
[2f55f1aff](https://github.com/Shapehost/shapebox/actions/runs/51935662575/job/160574495599)
with readiness and at
[26f673682](https://github.com/Shapehost/shapebox/actions/runs/51936449668/job/160576987738)
with the compiled CLI. Neither run included login pairing.

The [review registry](../../design/upgrade-report.md#pairing-an-upgrade-with-an-administrator-login)
keeps the original HTTPS handler through login, registration and
confirmation. PostgreSQL 16.16 tests under the race detector accepted
only the reviewed session even when the administrator logged in again.
Concurrent startup and offers admitted one winner each. A busy
registration counted once at the 64-node limit. After expiration,
only an idle handle could make room for a new review.

All eight local operator cases passed again with the login reference
and a single handler. Both successful directions used the compiled
CLI. An additional live review could not replace either registration.
Audit unit tests and integration vet passed. The observer still needs
an independent source of installed evidence and a production supervisor
to select the event, offer the review and cancel on lost continuity.
No installed recovery or release gate changed.

### S08 supervisor connection on 26 December

The control plane can receive one reviewed observation on a
[private inherited socket](../../operator/upgrade.md#attach-the-control-plane-observer-for-a-rehearsal).
The feature stays off by default. Eight macOS descriptor cases and
15 stream cases passed under the race detector, including cancellation
during pairing and after receipt. Integration vet passed for the machine,
HTTP and control-plane packages. Linux AMD64 vet passed for the control
plane. Linux abstract and sequenced-packet refusals require hosted runs.

PostgreSQL 16.16 passed both packet directions and eleven operator
cases under the race detector. The compiled CLI ran without race
instrumentation. Forward and rollback passed with a separate supervisor
socket. Closing that socket after an accepted rollback heartbeat left
the heartbeat unconsumed, with no confirmation event or retained result.

The socket pair and handler ran in a test process with fixture
measurements. The control-plane executable still needs a supervised
startup rehearsal with independently measured evidence. Exclusive
service ownership and installed interruption recovery remain open.

### S08 compiled control plane on 26 December

At d5429f0fd the [hosted HTTP job](https://github.com/Shapehost/shapebox/actions/runs/51937724769/job/160581015995)
passed 13 review offer cases. At 1fa1ca799 the Linux steps for
[inherited descriptors](https://github.com/Shapehost/shapebox/actions/runs/51938778228/job/160584302928),
[review routing](https://github.com/Shapehost/shapebox/actions/runs/51938778228/job/160584303107)
and [operator flows](https://github.com/Shapehost/shapebox/actions/runs/51938778228/job/160584302898)
passed. Those steps predate the control-plane process fixture.

All eleven local PostgreSQL 16.16 operator cases passed with the
test process under the race detector. Three started a separate compiled
control plane with a private observer socket. Forward and rollback
successes used the compiled CLI. Neither binary used race instrumentation.
All three control planes shut down cleanly after SIGTERM.

An initial run called enrollment directly. The second run used the
[node HTTPS route](../../design/upgrade-report.md#authenticated-operator-integration)
in all three processes. Each returned 401 without a node certificate,
200 with the enrolled certificate and 409 for a duplicate. The stored
sequence and timestamp matched the accepted reply after the duplicate.
Loss of supervision still prevented rollback confirmation and retention.
Integration vet passed for the machine package.

The tests seed the node certificate inventory and use disposable
PostgreSQL schemas. They do not prove installed enrollment, process
ownership, independent host measurement or recovery after power loss.

### S08 fleet startup on 26 December

The [Linux descriptor job](https://github.com/Shapehost/shapebox/actions/runs/51938778228/job/160584302928)
passed all ten inherited socket cases at 1fa1ca799. The
[compiled operator step](https://github.com/Shapehost/shapebox/actions/runs/51939713592/job/160587248669)
passed at 4d1ecff7e. It required three mutual TLS node heartbeats
and three clean child exits. Neither run exercised delegated startup.

For [fleet exclusion](../../design/upgrade-interruption-review.md#fleet-exclusion-before-delegated-setup-on-26-december)
the local host path inventory, both teardown specifications, runtime
open checks and owner lock fence checks passed. Linux AMD64 vet passed
for hostruntime, the helper and node command. The new two-process
contention and cancellation cases require the disposable Linux CI job.
Installed service ownership, real cgroup transitions and rollback
across a power interruption remain open.

### S08 stopped fleet handoff on 26 December

The [Linux startup step](https://github.com/Shapehost/shapebox/actions/runs/51941069110/job/160591526474)
at 906a17d75 passed the competing process, alias and both cancellation
cases. It used a simulated preparation callback.

For the [stopped interval](../../design/upgrade-interruption-review.md#stopped-fleet-handoff-on-26-december),
15 scripted installer cases passed locally, including rollback, command
failure and loss of authority around dispatch. Linux AMD64 vet passed for
hostruntime and serviceinstall. The host path and reboot lock inventory
checks passed. The two-process handoff test awaits disposable Linux CI.
Installed supervision, running holder verification and a real upgrade
and rollback rehearsal remain open.

### S08 running fleet holder on 26 December

At 30b2dcc05 the [Linux handoff step](https://github.com/Shapehost/shapebox/actions/runs/51941784028/job/160593755205)
passed forward and rollback contention, busy, alias, lock loss and
missing-file cases. This step checked the stopped interval only.

The [unit job](https://github.com/Shapehost/shapebox/actions/runs/51941069110/job/160591526438)
at 906a17d75 found a stale runtime trust source check. The corrected
check follows both direct startup calls and still rejects trust loads
in closures or request handlers. It passed locally. The Linux service
job also requires the behavioral test with a replaced trust file.

For [running holder verification](../../design/upgrade-interruption-review.md#running-fleet-holder-on-26-december),
Linux AMD64 vet, both local inventory checks and all 15 dispatch cases
passed. Real child lock ownership and process observations require Linux
CI. Installed service exclusion and an end-to-end rehearsal remain open.

### S08 installer supervisor lifetime on 26 December

At cfa4a3653 the [Linux fleet step](https://github.com/Shapehost/shapebox/actions/runs/51943091881/job/160597943596)
passed the lock parser and all six child cases. These covered the
exclusive holder, release, another process with the same file open,
shared access, cancellation and an installer claim.

At cc11c43c3 the [unit job](https://github.com/Shapehost/shapebox/actions/runs/51942516436/job/160596143008)
and [other PostgreSQL packages](https://github.com/Shapehost/shapebox/actions/runs/51942516436/job/160596143098)
both caught the fleet method name reserved for the outbox consumer.
The unchanged outbox guard passed locally after the method became
`ClaimFleet`. No outbox consumer was added.

The [supervisor lifetime change](../../design/upgrade-interruption-review.md#installer-supervisor-lifetime-on-26-december)
adds a check after fleet release. All 16 scripted dispatch cases passed
locally, including loss of authority before start. The Linux parent
and child tests require hosted verification. Installed exclusion and
interruption rehearsal remain open.

The [reboot lock guard](https://github.com/Shapehost/shapebox/actions/runs/51944180205/job/160601396791)
caught two stale references after the rename. Both lock inventory tests,
the outbox guard and the dispatch cases then passed together locally.
Linux AMD64 vet passed for serviceinstall. CI also requires both
supervisor deadline cases for a late freezer return, with remaining
time and with the cleanup interval exhausted.

### S08 supervisor launcher on 26 December

At bb8d2fb2e the [Linux source guards](https://github.com/Shapehost/shapebox/actions/runs/51944590716/job/160602698909)
passed after both reboot lock entries were updated. The fleet exclusion
step passed in the same job.

For the [launcher rehearsal](../../design/upgrade-interruption-review.md#launcher-rehearsal-on-26-december)
Linux AMD64 vet passed for the CLI and service installer. The local
argument refusal, fleet dispatch, outbox and host path checks passed.
The compiled self-exec and refusal cases still need Linux CI. No
installed host, service manager or rollback was exercised by these checks.

### S08 rollback fleet observation on 26 December

The [supervisor unit job](https://github.com/Shapehost/shapebox/actions/runs/51945078119/job/160604098471)
passed at e9894a1b6. The [launcher job](https://github.com/Shapehost/shapebox/actions/runs/51945857352/job/160606553236)
passed at 3041cc7f1 with all eleven compiled launcher cases.

The [Linux observer](../../design/upgrade-report.md#linux-restart-observation-service)
now retains a separate fleet descriptor across source shutdown and rollback.
Linux AMD64 vet, shell syntax, host path inventory, outbox and fleet
dispatch checks passed locally. The added capture, restart comparison
and listener cases require Linux CI. Independent registration provisioning,
service exclusion and a timed installed rollback remain open.

### S08 supervisor image continuity on 26 December

The [launcher and installer](../../design/upgrade-interruption-review.md#launcher-rehearsal-on-26-december)
share the executable and channel checks. A forward timeout leaves the
supervised cleanup interval available. Linux AMD64 vet, shell syntax,
host path inventory, outbox and fleet dispatch passed locally. The two
image mismatch cases and delayed cleanup case require hosted Linux.
Neither the launcher check nor these fixtures perform an installed
freeze, update or rollback. The service exclusion requirement remains open.

### S08 service job conflicts on 26 December

The [Linux unit job](https://github.com/Shapehost/shapebox/actions/runs/51947099904/job/160610412563)
passed all 40 observer listener, source capture and restart comparison
subtests at 18fd78a62. The [dispatch tests](../../design/upgrade-interruption-review.md#conflicting-systemd-jobs-on-26-december)
used an injected command runner. Conflict propagation, argument checks,
deadlines, fleet dispatch, outbox, host path inventory and Linux AMD64 vet
passed locally. These results leave live service exclusion and rollback open.

### Linux release rehearsal on 26 December

The [Linux verifier](../../runbooks/release-n-lab02-install-tooling.md#disposable-linux-verifier)
uses a separate binary and record field. Test fixtures cover both profiles,
changed files, extraction, Android planning and receipt replay. The hosted
job must still prove a real double build and extraction. A retained release,
new disks, qualification, registration and installed viewer measurements
remain outstanding. Disposable CI signing cannot satisfy REL-02.

### Supervisor test isolation on 26 December

At 09d3d1f1c the [integration job](https://github.com/Shapehost/shapebox/actions/runs/51947638738/job/160612099226)
reported EOF before readiness in both executable drift cases. An earlier
[helper fixture](../../../internal/serviceinstall/upgrade_process_linux_test.go)
changes its filesystem group. Linux can reset process dumpability during
that change, affecting later procfs reads even after group restoration.
The fixture now runs in a separate process and must report an explicit
pass. The installer and both drift assertions are unchanged. Linux CI
must verify this diagnosis.

The [unit job](https://github.com/Shapehost/shapebox/actions/runs/51947638738/job/160612099279)
on that same revision reproduced both failures and passed the delayed
cleanup case in 0.10 seconds.

### Linux follow-up on 26 December

At 2f2fd1621 the [unit job](https://github.com/Shapehost/shapebox/actions/runs/51949090488/job/160616743565)
passed the isolated helper test, both executable drift cases, delayed
cleanup and the compiled launcher. The [integration job](https://github.com/Shapehost/shapebox/actions/runs/51949090488/job/160616743726)
also passed. At 0e29ea8f1 the [Linux release rehearsal](../../reports/android-qualification-2026-12-26.md#linux-release-and-plan-replay)
verified extraction and replayed the disposable Android builder plan.
Neither run exercised a retained installation.

### S04 approval sessions on 26 December

Six integration tests passed with the Go race detector on disposable
PostgreSQL 16.16. The [session checks](../../design/teardown-inventory-issuer.md#approval-sessions-on-26-december)
covered missing approvals, a single requester, swapped signatures,
revocation, expiry and a successful attributed export. Both ordinary
assignment and paired journal handoffs accepted independent sessions
with the second administrator signing first. The collector rejected
duplicate submissions and mismatched requests and held no database
connection while signing.

The existing simultaneous disclosure, lost commit reply and handoff
refusal tests also passed. The fixture used two seeded sessions and
local signing keys. Live authenticated transport, independent custody
and the installed review under the original lock remain open.

### S04 HTTPS approvals on 26 December

At faa46b226 the [unit job](https://github.com/Shapehost/shapebox/actions/runs/51950354712/job/160620650268)
and [PostgreSQL job](https://github.com/Shapehost/shapebox/actions/runs/51950354712/job/160620650307)
flagged the missing administrator inventory entries for signature
submission. Both local audit guards passed after the inventory update
at 0fc01a112. Disclosure still requires the audited transaction.

On disposable PostgreSQL 16.16 with the Go race detector, the
[HTTPS collector](../../design/teardown-inventory-issuer.md#approval-sessions-on-26-december)
accepted two separate administrator logins for both ordinary and paired
handoffs. The tests checked the resulting export event and refused swapped
and duplicate signatures. The session tests also refused stale authentication
at release. Step-up, route coverage and client preflight tests passed.
Two authorization matrix phases ran 262 cases over a catalog of 150 browser
and 172 node routes. Non-administrators were refused. An administrator
without an active offer received HTTP 409. The test keys and disposable
database establish no authority over retained markers.

### S04 signing a reviewed statement on 26 December

At 0fc01a112 the [PostgreSQL retry](https://github.com/Shapehost/shapebox/actions/runs/51951435470/job/160624023566)
passed with the administrator inventory entries.

The [operator signing tests](../../design/teardown-inventory-issuer.md#signing-a-reviewed-export-on-26-december)
passed under the race detector. The 25 signer cases covered both slots,
ordinary and paired statements, changed input, incorrect keys and bad
signatures. Eight client cases checked the sequence of session reads,
signing and submission. A replaced cookie or loss of administrator rights
prevented submission. A lost reply produced one POST.

On disposable PostgreSQL 16.16, both HTTPS handoffs passed with the
operator client. The wrong key never reached the signer. The detached
process refusal test and both administrator guards also passed.
The HTTPS fixture computes the review digest inside the issuer callback.
It cannot establish independent operator review or installed key custody.

### S04 operator submission on 26 December

At 0fc01a112 the [unit retry](https://github.com/Shapehost/shapebox/actions/runs/51951435470/job/160624023777)
passed both administrator guards. At a35251dd3 the [HTTP source guard](https://github.com/Shapehost/shapebox/actions/runs/51951813260/job/160625182753)
rejected a whole-stream read inside the 512-byte cap. A fixed buffer now
reserves one byte for overflow detection. The request guard and both
handler tests passed locally.

The [operator command](../../operator/node-teardown-plan.md#submitting-one-inventory-approval)
passed 36 race-tested cases against a TLS fixture. They include a real
client login to a simulated service, one accepted POST, invalid signed
bytes, file ownership constraints, revocation between session checks
and refusal without disclosure.

On disposable PostgreSQL 16.16 the [HTTPS test](../../../internal/machines/teardown_https_integration_test.go)
used a separate read of the ordinary assignment and paired histories.
The fixture checked the issuance second against its clock, reconstructed
the signed inventory and recorded an expected digest before the live offer.
An incorrect digest never reached the signer. Each export event recorded
the precommitted digest. The fixture shares the scope, signing authority
and database with the issuer. Independent installed custody, distribution
and the final locked host review remain open.

### S08 helper admission on 26 December

Both the candidate and the restored source now use the same
[two-step handoff](../../design/upgrade-interruption-review.md#helper-startup-admission-on-26-december).
The dispatch, release and transition tests passed three runs under the
Go race detector. These covered withheld or repeated release, expired
authority, command failure before and after the grant, refusal at each
check and uncertain cleanup. The Linux AMD64 test binaries for the
installer and host runtime compiled and passed vet. These local runs
exercised the dispatch protocol with a substitute gate.

The [Linux fixtures](../../ci.md) separately require actual child
processes in a disposable container and a notify service on a hosted
runner. Neither substitutes for the installed fault drill. Both releases
need compatible helpers and independent service control remains required.

At 70045b356 the [unit job](https://github.com/Shapehost/shapebox/actions/runs/51952944433/job/160628797672)
passed with the fixed request buffer. The [formatting check](https://github.com/Shapehost/shapebox/actions/runs/51953373896/job/160630037074)
at f196488f3 flagged one line in the operator hard-link test. The changed
Go files passed a local formatting check at ce4ee64c8.

### Linux admission and Android inputs on 26 December

At 5fd0c8141 the [activation fixture](https://github.com/Shapehost/shapebox/actions/runs/51955356086/job/160636327854)
lost both the temporary process and service cgroup before the first
membership check. The next fixture provisions the helper group on a
disposable runner and reports the main process exit status on failure.
The [host runtime guard](https://github.com/Shapehost/shapebox/actions/runs/51955356070/job/160636415940)
also flagged the relocated host-wide lock acquisition. The inventory
now identifies the acquiring function. Both reboot fence tests passed
locally. No workspace lock exemption was added.

The [Android inventory](../../reports/android-qualification-2026-12-26.md#input-inventory-before-a-new-allocation)
matched all six inputs independent of the guest agent. A retained release
and fresh disk build remain outstanding.

At 8506f99e4 all five [Linux startup cases](https://github.com/Shapehost/shapebox/actions/runs/51955870687/job/160638050148)
passed. The [temporary service](https://github.com/Shapehost/shapebox/actions/runs/51955870685/job/160637954218)
passed cgroup validation but the job query omitted its operation. The
installer now requests JobType for the job and retains Type for the
service. Linux amd64 vet passed for both packages. CI also requires a
sixth case that forces contention during the transfer. Installed
interruption recovery and external exclusion remain open.

### Systemd job verification and release relocation on 26 December

At 078f75e6b the [live activation test](https://github.com/Shapehost/shapebox/actions/runs/51956590169/job/160640201940)
passed with the corrected job property. The fleet exclusion step in the
[Linux guard](https://github.com/Shapehost/shapebox/actions/runs/51956590107/job/160640297482)
passed including forced contention. The next revision checks that the
original socket remains after refusal and caps diagnostic time at two
seconds to preserve cleanup time. This fixture uses a temporary sleeper.

The Linux release rehearsal now exercises the
[19-file relocation procedure](../../runbooks/release-n-format4.md#relocate-a-linux-amd64-build).
Both copies must reproduce the original record. Extraction and plan replay
use the second copy. No release or disk is retained by this workflow.

### Linux release copy and rollback dispatch on 26 December

At 2ca695d6d the [hosted rehearsal](https://github.com/Shapehost/shapebox/actions/runs/51957047523/job/160641624571)
verified the 19-file copy against the original build stdout. Extraction
verified 17 files, refused the wrong version and removed scratch. The
Linux companion remained unexecuted. The record digest was
`29aeafa7d4c829a9dbf3421b362a7868b750c1df161760999bbc6c23f01175b3`.
The disposable plan replay matched
`b9432943b2482d9cd377586a92c2dd2b5be89e9a8e71d180f91213385d82c4d3`.
Both copies were on the same ephemeral runner.

The [guest handoff](../../runbooks/release-n-lab02-install-tooling.md#prepare-a-disposable-android-build-guest-offline)
now exports just the verified guest agent on request. Fifteen extraction,
planning and initramfs tests passed locally. Linux amd64 vet passed for
[rollback continuity](../../design/upgrade-interruption-review.md#restored-helper-continuity-through-registration-on-26-december).
The Linux jobs must still exercise the export, archive readback and eight
additional rollback refusal cases. Installed acceptance remains open.

### S08 cgroup identity between reviews on 26 December

Previously each [stopped resource scan](../../../internal/serviceinstall/upgrade_continuity_linux.go)
compared the hierarchy twice but discarded the non-helper inode numbers
afterward. The [writer](../../../internal/serviceinstall/upgrade_writer_stack_linux.go)
now retains all seven cgroup identities and the forwarding group across
checks of one helper start. It records the sample only after rechecking
the root, protected journal and deadline. A restored helper has a separate
baseline. A replacement must stop review before the next workspace probe,
even when the limits and membership still match.

Linux amd64 vet and shell syntax checks passed locally. The Linux service
lock job requires replacement tests for the supervisor and persistent
groups on both startup paths and for forwarding at two journal stages.
No installed service ran. Resource envelope installations still require
a safe failed-probe recovery path and a full running generation.

### Rollback dispatch and Android handoff on 26 December

At f7559a101 the [Linux job](https://github.com/Shapehost/shapebox/actions/runs/51957933387/job/160644430438)
passed all eight additional rollback dispatch refusals, including selector
loss during the final resource check. The [guest export and restore readback](../../reports/android-qualification-2026-12-26.md#linux-guest-export-and-restore-readback)
also passed. These checks ran without an installed recovery or guest boot.

The [operator handoff](../../../scripts/lab/android_handoff.py) reproduces
the two builder files from separately pinned Linux stdout. Across five
focused Python suites 54 tests passed and the opt-in two-build test
was skipped. A read-only builder preflight found a matching Paris hourly
offer after 41 simulated rental and cleanup tests passed. No lease started.

### Stopped hierarchy and Linux review profiles on 26 December

At 69dd173f9 the [Linux service lock tests](https://github.com/Shapehost/shapebox/actions/runs/51958535312/job/160646274464)
passed all six additional cgroup replacement cases. Both helper starts
rejected supervisor and persistent group replacement. Both forwarding
journal stages rejected replacement between reviews.

At 246573b3d the [Linux handoff](https://github.com/Shapehost/shapebox/actions/runs/51959671789/job/160649837945)
reproduced both builder files byte for byte from the two pinned outputs.
The release record digest was
`de8bbf7ac99c68c6e5fc7eb11fcf8236d02c59669efa05ef11a4ccec0b4b05ae`.
The plan digest was
`2e82d740f50e4af11bbf2cfae088525b1c688aae41c797cab7df7a09e9d07913`.
The runner retained no artifacts.

The [Linux verifier profile](../../runbooks/release-n-format4.md#relocate-a-linux-amd64-build)
now reaches the installation review, Android qualification, registration
file preparation and DR identity comparison. Five local suites passed
127 tests with simulated release inputs. Linux CI now checks a synthetic
DR identity against the relocated build. This gives no installed DR or
Android acceptance. The separate loose disk review and pin changes
remain outstanding.

### Detached inventory exchange on 26 December

At 69dd173f9 the [first inventory job](https://github.com/Shapehost/shapebox/actions/runs/51958535323/job/160646273807)
verified the detached approvals but lost the custody reply during the
paired challenge. The child exited with status 1. The log cannot
distinguish a timeout from a rejected observation.

The child previously imposed a one-second timer on both enrollment reads
and signing. It now shares the parent exchange deadline, capped at 20
seconds. The fixture still checks export expiry and both observations.
The deadline boundary test passed locally and the Linux AMD64 integration
test executable compiled. Production custody
and release checks are unchanged.

The [same-revision rerun](https://github.com/Shapehost/shapebox/actions/runs/51958535323/job/160652516623)
passed both paired cases, including 72 enrollment challenges. The
[revised test](https://github.com/Shapehost/shapebox/actions/runs/51961241140/job/160654780228)
at ddb404e20 passed the deadline test, all 72 challenges and both
paired cases before a checksum correction superseded the job. The job
was cancelled. The [replacement run](https://github.com/Shapehost/shapebox/actions/runs/51962339110/job/160658317527)
at e2760b668 passed the deadline test, all 72 challenges and both paired
cases. The original cause remains unknown.

### Linux release transfer on 26 December

The [first Linux recovery comparison](https://github.com/Shapehost/shapebox/actions/runs/51960558214/job/160652607096)
at 157643898 and [second comparison](https://github.com/Shapehost/shapebox/actions/runs/51961241135/job/160654779850)
at ddb404e20 both verified the relocated 19 files, accepted a synthetic
DR identity and reproduced both Android builder files. The guest agent
matched across runs at SHA-256
`1da9864b85f05b22dda09e26155f3e51969aeb0d41eb07595646ae3ad4f48930`.
Each run had its own release record and plan. Neither retained a build
or tested installed recovery.

The [tooling test](https://github.com/Shapehost/shapebox/actions/runs/51960558202/job/160652607861)
found an outdated checksum for the Android registration script. The
corrected runbook passed all 11 local installation pin tests. The
candidate and release approvals remain unchanged.

Eight local tests covered the [transfer inventory](../../runbooks/release-n-format4.md#relocate-a-linux-amd64-build)
with synthetic inputs. The Linux rehearsal now compares against GNU
sha256sum before release replay and requires refusal of an extra file.

The [corrected tooling job](https://github.com/Shapehost/shapebox/actions/runs/51962141574/job/160657605823)
passed at fc0cf2caf. At ba251c653 the [Linux rehearsal](https://github.com/Shapehost/shapebox/actions/runs/51962641850/job/160659173644)
matched all 19 GNU checksums, refused the unexpected file and verified
the relocated release. Both builder files reproduced. The guest agent
matched the two earlier comparisons.

### Android disk readback on 26 December

Eleven synthetic tests passed for the [offline reader](../../../scripts/lab/android_agent_readback.py).
They covered pin mismatch, file replacement, loop attachments, size limits
and diagnostics. The hosted check uses the exported agent in a disposable
ext4 fixture. Installed acceptance still needs the actual B.3a disks,
independent comparison of the receipt and manifest, and qualification.

At a39cee03b the [hosted ext4 check](https://github.com/Shapehost/shapebox/actions/runs/51963695493/job/160662521829)
read the exported release agent from an unmounted 4 GiB fixture and
refused an incorrect agent digest. The verified SHA-256 matched
`1da9864b85f05b22dda09e26155f3e51969aeb0d41eb07595646ae3ad4f48930`.
The job built no Android data disk and retained no candidate.

### S08 rollback restart timing on 26 December

The first process observation can arrive after the systemd job returns.
Previously the writer checked only the lower time bound. The
[modern rollback check](../../design/upgrade-report.md#operator-coordination-on-26-december)
now brackets the start job and requires the observed invocation to fall
inside it before the first heartbeat authorization. The witness retains
its separate timeline. The Linux service lock job requires ten new
cases, including same-tick success, clock failure and a later invocation
that is already running when the listener accepts the connection.
Linux AMD64 vet and compilation passed locally. Installed rollback
and service exclusion remain open.

### S08 legacy rollback timing on 26 December

The private [legacy restart window](../../design/upgrade-report.md#restored-node-dispatch-under-the-rollback-lock)
now requires both process samples to place the invocation inside the
synchronous start job. It retains the earlier observer budget across
dispatch and final review. Twelve new cases cover invocation timing,
clock errors and regressions, observer ordering and expiry. Linux AMD64
vet, test compilation and shell syntax checks passed locally. Only the
fixture calls this window. Installed legacy rollback still stops at the
restored helper and has no node restart acceptance.

### S08 independent rollback evidence on 26 December

At 243327db8 the [Linux service lock job](https://github.com/Shapehost/shapebox/actions/runs/51964588387/job/160665315162)
passed all ten additional modern dispatch cases, including rejection of
a process that began after the job returned.

The [modern archive](../../design/upgrade-report.md#retaining-restart-observations-across-process-exit)
checks an independently published digest on both sides of each read.
The local archive tests passed 24 cases with synthetic evidence, including
cold reopen, lost publication reply and replacement by identical bytes.
Linux AMD64 vet and test compilation passed. The Linux suite now requires
the operator constructor cases and checks the real local archive in the
dispatch fixture with simulated digest custody. Installed dispatch still
needs an independently provisioned witness and operator confirmation
reader, service exclusion and a trusted launcher. No lab state changed.

**S08 · Witness digest custody.** The
[observer channel](../../design/upgrade-report.md#supervised-installer-and-custodian-listeners)
passed 12 local mutual TLS custody cases and two listener cases. A
dropped publication reply left a durable pin that a new read-only
connection verified after reopening the observation. Each role refused
the other's operations and copied record for the same plan. Focused
operator regressions, Linux AMD64 vet and test compilation passed.
These loopback fixtures use synthetic observations. Independent host
provisioning and a live read of the operator confirmation remain open.

**S08 · Independent confirmation read.** The
[Linux run](https://github.com/Shapehost/shapebox/actions/runs/51965259221/job/160667428090)
passed all 12 new legacy restart timing cases on `edca26f4a`.
The [live reader](../../design/upgrade-report.md#reading-a-committed-rollback-confirmation)
passed 28 protocol, 18 listener and 12 endpoint cases locally. The seven
operator endpoint cases now exercise cold rollback recovery over a
separate connection. A simulated control plane and real loopback TLS
confirmed refusal without a durable pin. A lost acknowledgement left
the original exchange failed even when the subsequent read succeeded.
Linux AMD64 vet and test compilation passed for all three packages.
A trusted supervisor still needs to provision independent identities,
bind the reader to the installed observer and demonstrate the entire
rollback under exclusive service control.

**S08 · Installed witness channels.** The
[constructor](../../../internal/serviceinstall/upgrade_witness_operator_linux.go)
now prepares the two pinned clients before shutdown and binds the
confirmation read after independent selection of the restored registration.
The local fixture passed 25 refusal cases and completed a confirmation
read, witness publication and read-only recovery over loopback TLS after
the caller changed both original identities and trust pools. Operator
endpoint and review regressions, Linux AMD64 vet and test compilation
passed. The Linux constructor tests still require hosted execution. The
private constructor has no production launcher yet. This leaves service
exclusion, real provisioning and the installed rollback drill open.

## S08 witness verification and S32 cleanup on 26 December

The [Linux unit job](https://github.com/Shapehost/shapebox/actions/runs/51966785416/job/160672275773)
on `45e1e4283` recorded 56 modern restart dispatch passes, including
the helper and swap paths and both custody failures. It also passed
27 constructor, 24 archive, 12 witness custody and two listener cases.
These predate the installed channel binding in `88abdbc72`.

The [separate-cluster job](https://github.com/Shapehost/shapebox/actions/runs/51967311182/job/160673932056)
on `d9e42361b` refused scheduled verification because cleanup of a known
scratch database was unverified. The job did not retain the PostgreSQL
error code. A privileged session is one reproducible cause. With a
privileged client connected, the former forced drop returned before
disconnect in a disposable PostgreSQL 16.16 fixture. The managed owner
now uses a [plain drop](../../runbooks/control-plane-backup-schedule.md)
under the existing cleanup deadline. The regression observed the active
drop before disconnecting the client and checked the absence of both
identifiers. The scheduled verification, refusal before writes, rename
and reuse checks passed. Both schema comparisons matched 132 tables and
both temporary clusters stopped. This covers scratch restore verification
only. Installed recovery remains held.

## S08 operator witness readback on 26 December

The [operator command](../../operator/upgrade.md) now supports a version 2
rollback review with a dedicated confirmation listener and read-only
custody identity. The [flow test](../../../internal/machines/upgrade_operator_flow_integration_test.go)
passed all 11 cases against disposable PostgreSQL 16.16. Three cases
used the compiled control plane and a mutual TLS node heartbeat. In
`observer_rollback` the compiled CLI served a new witness connection,
reopened the pin twice through the read-only peer and returned the
exact invocation and first acceptance time. The version 1 rollback
also passed. All three control planes and the database stopped cleanly.

The local suite passed 18 review cases, six exchanges and 52 additional
pin refusal checks. Linux AMD64 vet and test compilation passed for the
client and installer packages. The observer used synthetic service
measurements. This leaves real systemd restart, independent provisioning,
exclusive service ownership and installed interruption evidence open.

## S08 custody listener timing on 26 December

Both read-only endpoints rejected a first publication during the TLS
handshake because the new file changed the directory timestamp. The
[listener](../../../internal/serviceinstall/upgrade_listener.go) now allows
that transition only for a previously absent pin on the original private
directory. Eight local cases passed three times. Writers refused directory
changes. Readers refused unsafe permissions and replacement of existing
records with identical bytes. Linux AMD64 vet and test compilation passed.
The [earlier Linux constructor job](https://github.com/Shapehost/shapebox/actions/runs/51967881924/job/160675772172)
passed 27 installed operator fixture cases and 25 witness channel refusals.

**S32.** The [unchanged restore rerun](https://github.com/Shapehost/shapebox/actions/runs/51967311182/job/160676425737)
passed on `d9e42361b`. The original error remains unattributed.
The [new regression job](https://github.com/Shapehost/shapebox/actions/runs/51968614326/job/160678091614)
passed on `af840206a`, including the privileged disconnect, scheduled
managed role, both 132-table comparisons and scratch name and OID checks.
Both jobs stopped their two temporary clusters.

## S08 resource continuity during candidate recovery on 26 December

The [failed helper review](../../design/upgrade-interruption-review.md#failed-helper-continuity-on-26-december)
preserves the original target hierarchy across rollback intent. Linux
AMD64 vet and test compilation passed. The [Linux job](https://github.com/Shapehost/shapebox/actions/runs/51970939957/job/160685471686)
passed 11 new continuity cases, four recovery refusals with zero stop
calls and two wrong-digest refusals at `d09357385`. The stopped probe
cannot establish candidate-specific failure and the installed action
remains disabled for resource envelopes.

## S08 systemd manager freshness on 26 December

The [installer](../../../internal/serviceinstall/upgrade_manager_current.go)
requires exactly one negative NeedDaemonReload response per unit during
locked admission and after successful reload. Pending changes are expected
before reload. A stale response after reload stops journal progress without
recording a failed command or retrying the reload.

Eleven local cases passed three times. Linux AMD64 vet and integration
test compilation passed. The host projection needs a separate systemd
run. A current manager can still admit competing jobs. Exclusive control
and installed recovery remain open.

The [Linux operator job](https://github.com/Shapehost/shapebox/actions/runs/51969538169/job/160681042803)
passed 30 constructor cases, 55 channel checks, 18 review cases and six
confirmation exchanges at `de9488df2`.

## S08 candidate guest limits on 26 December

The [candidate limits probe](../../design/upgrade-interruption-review.md#candidate-guest-limits-on-26-december)
passed three local runs of the helper route, legacy and explicit
runtime profiles, 20 installer comparisons and the existing stopped
stack tests. Three independent changes to otherwise valid limits were
distinguished from 16 uncertain responses and one exact match.
Linux AMD64 vet and test compilation passed for the helper client,
CLI and installer. Linux process and staged CLI execution remain pending.
No installed service changed.

The [Linux custody job](https://github.com/Shapehost/shapebox/actions/runs/51970374706/job/160683664720)
passed all eight first-publication timing cases at `dae77682c`.

## S08 candidate verification window on 26 December

The private [helper review](../../../internal/serviceinstall/upgrade_helper_health_linux.go)
checks target limits before recording verification and requires the same
resource and process identities afterwards. The restored helper retains
the original stopped stack protocol. Linux AMD64 vet and test compilation
passed. Eight Linux runtime cases remain pending. Only the complete
incompatible reply should reach failed-candidate capture. Missing
support, transport failure, expiry, cancellation, resource drift, restart
and authority loss must produce neither capture nor verification.

The local route, comparison and stack tests passed again. The Linux
jobs now require explicit passes for the helper route, five process
cases, runtime profile calculation and staged candidate CLI. Installed
envelope apply remains disabled.

## S32 scratch refusal diagnostics on 26 December

The [restore verifier](../../../internal/cprecovery/restorecheck.go)
keeps the scratch identity and manual cleanup warning first when
verification and cleanup both fail. The typed restore refusal remains
available to direct callers. Unit tests passed three times for the
300-byte status limit and suppression of driver details.

On disposable PostgreSQL 16.16 a connected client prevented the drop.
The verifier returned SQLSTATE 55006 and left the database and session
usable. The rename, name reuse, wrong OID and confirmed absence cases
passed. The privileged disconnect and scheduled CREATEDB non-superuser
checks also passed. The fixture stopped cleanly. An earlier setup
attempt omitted the test password from the isolated dump subprocess.
It stopped after the dump failed. The original hosted incident still
has no recorded SQLSTATE. L12 remains open.

## S08 running generation checks on 26 December

The [running generation checks](../../design/upgrade-report.md#rechecking-the-running-node-before-each-grant-on-26-december)
cover two waits in the installer. Linux AMD64 vet and test compilation
passed. Twelve new runtime cases remain pending. The tests inject a
restart on either side of the probe, a different generation, an
unavailable probe, deadline exhaustion and file replacement at both
waits. They require zero heartbeat grants after uncertain registration
and zero releases after uncertain verification.

The [Linux manager job](https://github.com/Shapehost/shapebox/actions/runs/51971766704/job/160688092837)
passed 11 freshness cases and 24 reload cases at `18e31160f`, including
the missing reader and stale manager. These fixtures do not demonstrate
installed exclusion.

## S08 hierarchy through startup on 26 December

Linux AMD64 vet and test compilation passed for the [startup hierarchy
checks](../../design/upgrade-interruption-review.md#cgroup-identities-through-controlled-startup-on-26-december).
Seventeen transition cases and three rollback dispatch refusals await
Linux execution. The tests include an initially absent node group,
replacement of apparently identical helper subgroups and loss of
continuity immediately before rollback release. Installed action remains
disabled for resource envelopes.

The [operator integration job](https://github.com/Shapehost/shapebox/actions/runs/51969538169/job/160681042853)
on `de9488df2` passed all 11 flow cases including observer rollback.
Three compiled control planes confirmed mutual TLS heartbeats and
stopped cleanly.

The [route guard](https://github.com/Shapehost/shapebox/actions/runs/51972881784/job/160691578536)
failed on the new candidate limits GET. The same failure occurred on
`5de9dc75e` and reproduced locally. The corrected inventory accounts
for 121 routes. The JSON body harness covers 114. The candidate limits
query has a separate [fuzz test](../../../internal/localhelper/candidate_limits_test.go)
that passed seven seeds and 34,593 local executions. Hosted confirmation
remains pending.

## S32 scratch cleanup diagnostics on 26 December

The [PostgreSQL 16 restore job](https://github.com/Shapehost/shapebox/actions/runs/51973946852/job/160694931663)
on `5de9dc75e` passed both 132-table comparisons, privileged disconnect
and managed owner verification with CREATEDB. The name and OID test
passed in 5.57 seconds including the active-client diagnostic. Both
temporary clusters stopped. This fixture leaves installed recovery open.

## S08 release support on 26 December

The [release review comparison](../../design/upgrade-interruption-review.md#release-qualification-before-shutdown-on-26-december)
passed 22 local cases twice with an independently calculated digest
vector. An initial negative test repeated the fixture commit and failed
to change the manifest. The test now changes archive size. Candidate
limits and modern rollback history tests passed twice. Linux AMD64 vet
and test compilation passed. The installation still needs reviewed
release evidence, independent observation and exclusive service control.

## S08 independent prefix review on 26 December

Linux AMD64 vet and test compilation passed for the [journal reader](../../design/upgrade-interruption-review.md#independent-rollback-journal-review-on-26-december).
Fourteen cases await Linux execution, including a second attempt after
rollback, identical-byte replacement of the prior receipt during issuer
refresh, and attempted repair of an invalid issuer key or row by the
first guard callback. These checks do not authorize a restart.

The full hosted runs for `af840206a`, `de9488df2` and `dae77682c`
each finished with 21 successes and one skipped infrastructure check.
The required checks on `18e31160f` passed. Installed recovery and real
systemd interruption tests remain open.

## S08 independent registration on 26 December

The [corrected unit run](https://github.com/Shapehost/shapebox/actions/runs/51975337882/job/160699419411)
on `7427b389d` passed. The log shows two successful localhelper package
runs and the candidate limits comparison cases. The earlier route guard
failure is resolved on this revision.

The [stopped rollback constructor](../../design/upgrade-interruption-review.md#deriving-a-stopped-rollback-registration-on-26-december)
passed Linux AMD64 vet and test compilation. Fourteen cases await Linux
execution. The two positive cases compare the independently derived
registration with the writer's after swap intent and helper start. The
remaining cases include an identical-byte identity replacement and a
changed cgroup inode. No installed heartbeat or release was exercised.

## S04 independent enrollment reads on 26 December

The [extended cold comparison](../../design/teardown-freshness.md#paired-comparison-witnesses-on-26-december)
now provisions separate plan witnesses before disclosure. Each must
answer 144 challenges through the initial comparison and another twelve
during the final successful response after the fault probes. The runner
requires separate evidence for both scenarios. Local assignment replay
tests, shell syntax and Linux AMD64 integration test compilation passed.
The joint Linux run and actual challenge totals remain pending. The
extended issuer and direct enrollment observer still use simulated keys.

The [machines job](https://github.com/Shapehost/shapebox/actions/runs/51971766704/job/160688092966)
on `18e31160f` passed. That revision finished with 21 successful checks
and one infrastructure skip.

## S04 direct and qualified witness separation on 26 December

The extended cold drill now provisions independent direct and qualified
enrollment witnesses before disclosure. Each successful plan or pre-apply
control must use eight fresh challenges. Direct observation must stay idle
during qualified probes. The assignment issuer remains simulated. Local
replay tests and Linux AMD64 integration test compilation passed. The
joint run must establish actual challenge counts and timing.

The [corrected unit job](https://github.com/Shapehost/shapebox/actions/runs/51975932775/job/160701197740)
on `d987987ee` passed both localhelper runs. The [Linux job](https://github.com/Shapehost/shapebox/actions/runs/51976515354/job/160703009626)
on `a4a9b4fd5` passed all 17 hierarchy transitions, three dispatch
refusals, 12 startup generation rechecks and 20 candidate limit cases.
These are fixture results. Installed interruption proof remains open.

## S08 listener integration on 26 December

The [startup job](https://github.com/Shapehost/shapebox/actions/runs/51976157533/job/160701931970)
on `268e605e6` passed both localhelper runs and all twelve generation
rechecks. The [release review job](https://github.com/Shapehost/shapebox/actions/runs/51976950338/job/160704389797)
on `91df349c6` passed all 22 release support cases.

Both [listener paths](../../design/upgrade-interruption-review.md#two-rollback-readiness-signals-on-26-december)
now derive registration using the stopped observer. Linux AMD64 vet
and test compilation passed. Eight source readiness and four single-use
capture cases await Linux execution. The registration fixture now scans
the same underlying replacement files on both sides and requires the
complete attempt to match. No installed supervisor or restart was run.

## S08 rollback stage observation on 26 December

The [candidate limits job](https://github.com/Shapehost/shapebox/actions/runs/51975705994/job/160700501851)
on `e07dc81f8` passed both localhelper runs. The [rollback job](https://github.com/Shapehost/shapebox/actions/runs/51978368548/job/160708876148)
on `bfaf2e89e` passed 14 prefix and 14 capture cases. The
[listener job](https://github.com/Shapehost/shapebox/actions/runs/51980037096/job/160714148613)
on `5f4f21d88` passed eight source readiness, four single-use capture
and 14 restored capture cases.

The [stage observer](../../design/upgrade-interruption-review.md#synchronous-rollback-stage-observation-on-26-december)
binds both rollback branches to the writer's exact stage times and
the original journal files. The Linux suite requires 24 observer cases,
11 clock cases and two additional capture refusals. Installed exclusion,
dispatch timing, rollback heartbeat and interruption drills remain open.

## S04 independent enrollment counts on 26 December

The [first paired run](https://github.com/Shapehost/shapebox/actions/runs/51978756973/job/160710115488)
passed on `dc55b0d23`. With separate direct and qualified enrollment
witnesses, [the next run](https://github.com/Shapehost/shapebox/actions/runs/51979147797/job/160711371931)
on `ed9f47bb1` and [the repeat](https://github.com/Shapehost/shapebox/actions/runs/51980037081/job/160714148939)
on `5f4f21d88` both recorded 228 and 226 challenges for the two plan
observers after fault injection, 202 for direct enrollment and 64 for
qualified enrollment. The service observer reached 72 at the initial
comparison, 74 after demotion and 122 after restoration. The previous
closing message reported the initial 72. The assertions already required
122. The extended drill used a simulated assignment issuer.

Two [additional disclosures](../../design/teardown-freshness.md#detached-issuer-fault-tests-on-26-december)
require detached assignment witnesses for the selector and qualified
issuer probes separately. Both preserve the 256-challenge ceiling.
The Linux wrapper checks both subtests and the observed counts from
the previous full comparisons. The machines package took 492 seconds
before adding the two disclosures. Its aggregate timeout is now 16
minutes within the existing 25-minute job. Child deadlines are unchanged.

The [Linux comparison](https://github.com/Shapehost/shapebox/actions/runs/51984108034/job/160727100173)
on `499c01318` passed both additional disclosures. The extended case
repeated the 228 and 226 plan counts, 202 direct and 64 qualified
enrollments, and service counts of 72, 74 and 122. The fixture still
requires independently controlled custody for installed use.

| Probe | Issuer | Direct | First plan | Second plan | Qualified |
| --- | ---: | ---: | ---: | ---: | ---: |
| `selector_custody` | 239 | 162 | 96 | 94 | 0 |
| `qualified_issuer` | 105 | 38 | 14 | 12 | 64 |

## S08 and Android verification on 26 December

The [Linux rollback job](https://github.com/Shapehost/shapebox/actions/runs/51982436257/job/160721777666)
on `24de56d5d` passed 24 stage observer, 11 clock and 16 restored
capture cases. Dispatch timing and installed continuity remain open.
The [fresh Android build and independent receiver](../../reports/android-builder-2026-12-26.md)
verified the same revision through offline disk readback. L15 remains held.

## S04 extended fixture deadline on 26 December

The [joint Linux job](https://github.com/Shapehost/shapebox/actions/runs/52004822411/job/160793234356)
at `389edec71` reached 228 and 226 plan observations before its SQL
context expired during administrator restoration. The subtest ran for
120.98 seconds. The extended case now verifies the final export and waits
for the Linux child immediately after the service comparison. Its SQL
context allows three minutes for the complete run, including subsequent
issuer faults. The child retains its two-minute deadline. Individual
challenge deadlines, witness counts and the 16-minute package limit
remain unchanged. This change affects the isolated test only.

## S08 restored dispatch on 26 December

The modern writer uses its [stage observer](../../design/upgrade-interruption-review.md#synchronous-rollback-stage-observation-on-26-december)
for the restored helper dispatch after either rollback prefix. The writer
brackets the one-use monotonic observation. Health verification must
succeed before the observer can return the timestamp and journal to either
consumer. Both consumers independently reject a dispatch at or before
their original source capture. The Linux suite requires refusal cases
for changed files, repeated calls, stale timing and lost protection.
Installed provisioning, uninterrupted exclusion, protected replacement
files and the restored heartbeat drill remain open.

## S04 and Android staging results on 26 December

The [rerun](https://github.com/Shapehost/shapebox/actions/runs/52004822411/job/160799727379)
of the original extended case passed in 89.02 seconds. The
[revised Linux run](https://github.com/Shapehost/shapebox/actions/runs/52007105005/job/160800531524)
on `d868dc412` passed the extended case in 106.03 seconds. Both
independent disclosures repeated the counts recorded for `499c01318`
and [confirmed on the intervening revision](https://github.com/Shapehost/shapebox/actions/runs/52005872526/job/160796601287).
The test now requires each witness count separately and retains the
256-challenge ceiling. Independent custody remains open.

The [offline preparation](../../reports/android-builder-2026-12-26.md#offline-runtime-preparation)
matched all seven inputs and verified the runtime archive. The separate
workload, browser and registration gates remain held.

The [service lock job](https://github.com/Shapehost/shapebox/actions/runs/52009019483/job/160806869258)
at `367270ede` recorded 16 dispatch boundary, 25 restored helper,
47 stage observer, 19 restored capture, four single-use capture and
11 stage clock passes. This includes rejecting an invocation that
started before dispatch even when its state changed later. After
verified health, a publication timeout leaves the rollback pending
without a false source failure. The tests cover the local protocol.
They do not establish installed exclusion or heartbeat acceptance.

## S04, S08 and L15 follow-up on 26 December

The [Linux inventory job](https://github.com/Shapehost/shapebox/actions/runs/52010156853/job/160810406706)
passed at `40bb28985`. The selector custody counts were 239/162/96/94/0
and the qualified issuer counts were 105/38/14/12/64. This is fixture
evidence. Independent installed custody remains open.

The next S08 cases check stopped units after the supervisor responds
and include the final journal scan in the release deadline. For L15,
[registration replay](../../runbooks/release-n-lab02-install-tooling.md)
can compare the loose service review with a prior compressed review.
The retained build still needs fresh installed qualification, effective
initrd review and independently approved registration pins.

## Android and rollback verification on 26 December

At `d46bca9bc` the [Python job](https://github.com/Shapehost/shapebox/actions/runs/52013512555/job/160821212839)
passed all 50 Android registration tests and 11 install checksum tests
after both tool checksums were updated. The registration pins remain
unchanged. The [Linux job](https://github.com/Shapehost/shapebox/actions/runs/52013512555/job/160821212845)
reported 3,387 distinct required passes, including 21 dispatch boundary,
26 restored helper and 56 stage observer cases. This predates the
independent reader file checks. Installed qualification and rollback
remain open.

## Custodian lifetime and independent checks

At `d46bca9bc` the [extended inventory test](https://github.com/Shapehost/shapebox/actions/runs/52013512481/job/160821242222)
ran for 137.57 seconds. Both custodians reached their two-minute
limit during later SQL probes. The fixture now closes their inputs
and checks both exits immediately after the final custody challenge.
Cleanup remains a fallback on early return. The process limits and
witness counts are unchanged. A passing rerun alone would miss this
lifetime mismatch.

At `ecf8bce42` the [Linux job](https://github.com/Shapehost/shapebox/actions/runs/52014146173/job/160823200969)
reported 3,456 distinct required passes including 61 stage observer
and 12 source readiness cases. At `79caa23df` the [PostgreSQL machines job](https://github.com/Shapehost/shapebox/actions/runs/52014905442/job/160825705377)
passed the required checkpoint ownership step under race detection,
including claimed, advanced and missing ownership. These checks do
not establish installed rollback or a disposal policy.


## Installer stage transport and viewer measurements

The [Linux unit job](https://github.com/Shapehost/shapebox/actions/runs/52016349213/job/160830180785)
on `5677db9b7` passed 24 packet I/O cases, 14 valid packet cases,
29 request refusals, 24 reply refusals and five process exchanges.
The latter used a fixture handler and included wrong plan, wrong image,
refused boundary and invalid reply. These results predate independent
source comparison and the compiled CLI probe. Installed supervision,
exclusion and interruption testing remain open.

For M6-02 the [Android acceptance driver](../../../internal/androidacceptance/m604.go)
now retains the count and duration for each confirmed solo swipe.
The [reading guide](../../runbooks/android-managed-acceptance.md#reading-the-m6-04-measurements)
describes the viewer rate. Installed measurements and the operator's
interaction assessment are outstanding.

## Inventory exit verification on 26 December

At `02a258230` the [isolated Linux inventory job](https://github.com/Shapehost/shapebox/actions/runs/52016088609/job/160829352845)
passed all four paired cases. The extended case ran for 121.87 seconds
and completed after both custodians exited under their original
two-minute limits. The detached, selector custody and qualified issuer
cases took 93.35, 72.52 and 30.31 seconds. The full paired fixture
ran for 318.05 seconds. This verifies the changed fixture lifetime.
The retained installation still requires independent authority and
the original evidence before teardown.

The [rerun at the original revision](https://github.com/Shapehost/shapebox/actions/runs/52013512481/job/160830359355)
passed in 87.06 seconds for the extended case. That run stayed below
the process limit, so it did not exercise the longer fixture lifetime.

## Independent stage checks on 26 December

At `4a620e061` the [Linux job](https://github.com/Shapehost/shapebox/actions/runs/52017296948/job/160833218436)
passed 33 source digest cases, six process exchanges including a
mismatched source, eight forward journal checks and five local
observation cases. The latter covered a future sample, a changed intent
time, a future dispatch boundary, lost peer and a valid timeline.
The journal cases used standalone fixtures. Installed file ownership,
supervisor provisioning and live interruption remain unverified.


## Stop and create cancellation evidence on 26 December

On `ecf8bce42` the [host runtime job](https://github.com/Shapehost/shapebox/actions/runs/52014146173/job/160823200639)
passed both displaced lifecycle journal cases, the two same-owner
cancellation checks, both clone verification cases and eight partial
copy interruptions. The [node job](https://github.com/Shapehost/shapebox/actions/runs/52014146173/job/160823201054)
passed all seven applied stop restart cases. This resolves the hosted
execution question for those fixtures. The [ownership boundary](../../reports/launch-cancellation-2026-12-16.md#ownership-boundary-on-26-december)
has separate checks. LNX-24 and LNX-25 remain open for installed evidence.

## S08 listener readiness on 27 December

The independent observation supervisor checks its borrowed TCP socket,
server identity and client trust before sampling the source fleet.
It copies the public certificate chain and trust pool, checks the socket
again before publishing the source digest and after the callback, then
checks the restored registration before dispatch. A failure during
readiness invalidates the attempt. The caller retains the socket and
signer. These checks do not prove that the remote operator can connect.

The [Linux fixtures](../../../internal/serviceinstall/upgrade_restore_observation_listener_linux_test.go)
cover invalid sockets and keys, reuse of the enrolled identity, callback
failure, cancellation and changes to the caller's trust material.
Installed supervision, interruption and recovery still require proof.

## S04 approval times and X13 disconnected replay on 27 December

Online inventory export now reads database time after locking both
admin sessions. The audit window begins at the latest of statement
issuance and the two session creation times. For all bounded events the
recorder checks both the timestamp stored in the row and database time
at the final chain update. This covers clock changes during a lock wait.
The
[session cases](../../../internal/machines/teardown_sessions_integration_test.go)
require future timestamps on either session to leave the reviewed tip
unchanged and return no inventory. The fresh pair must still commit
one attributed successor. Independent evidence custody remains open.

The [restart fixture](../../design/independent-client-review.md#operation-replay-across-process-exits)
now commits both transitions while the API and client processes are
absent. The PostgreSQL fixture stays online. Hosted verification of
both changes is pending.

## Supervisor stage admission and session isolation on 27 December

The independent supervisor now constructs its own stage observer from
the reviewed plan, supplied directory pins and original observation.
It checks the grant, node, installation and generation before serving
the installer's first request. The child waits for the source digest.
The parent consumes the stage socket synchronously, then handles
forward retirement or restored observation. A lost release reply
requires recovery and leaves any published evidence intact.

Linux tests require a real child to receive no digest on an unbound
source, failed guard or missing roots. The CLI remains rehearsal only.
Independent input provisioning, continuous service exclusion, live
upgrade and interruption evidence remain open.

The [independent client](../../design/independent-client-review.md#operation-replay-across-process-exits)
now exercises HTTP logout and tests the revoked session alongside a
second session for the same account across process replacements.
Hosted verification remains pending.

At `3368d613d` the [unit job](https://github.com/Shapehost/shapebox/actions/runs/52020098396/job/160842243784)
passed all nine stage exchanges and the compiled launcher rehearsal,
including missing, aliased and ordinary-file stage descriptors.
The Android acceptance and documentation packages also passed. This
run predates the new installed observer and targeted logout cases.

## Independent installer review on 27 December

The modern installer now constructs its own observer under the launcher's
deadline. The [installer pins](../../../internal/serviceinstall/upgrade_installer_observation_linux.go)
must match the writer's initial installation, release keys, source identities
and ordered issuer history. The supervisor and installer compare a digest
that also covers the reviewed observation, original fleet identity, node CA
and enrolled certificate. Each reader retains its own paths and callbacks.
A missing stage socket cannot select legacy operation for a modern source.

The independent reader rechecks its directory pins and supervision through
dispatch, the three process comparisons, authorization, confirmation and
receipt retention. A failed check after a side effect requires recovery.
The new Linux cases await CI. External provisioning, continuous service
exclusion, installed dispatch and interruption evidence remain open.

The [Linux unit job at a106624dc](https://github.com/Shapehost/shapebox/actions/runs/52020825447/job/160844539847)
passed 14 listener preflight cases, nine process exchanges and all five
poll cases. The earlier [integration job at 794e45df6](https://github.com/Shapehost/shapebox/actions/runs/52020106180/job/160842339467)
failed in the stage probe. The child reported a refused exchange with no
syscall detail. The bounded interrupted-poll retry is now also present at
`3da87c595`. The earlier error does not establish its cause.

## Child cleanup and project replay on 27 December

At `3ded7de98` the [launcher rehearsal](../../../internal/serviceinstall/upgrade_launcher_linux.go)
uses the same deadline for its supervisor packet and child process. The
child caps thaw at the forward deadline plus thirty seconds even if the
owner grants more time. The Linux tests check that exact boundary, a
one-second overrun and real forward expiry. Only the probe can revoke
immediately after a failed exchange. Installed cleanup remains unverified.

The disposable [stage admission fixture](../../../internal/serviceinstall/upgrade_stage_begin_linux_test.go)
checks two directory readers in a private root. It tests agreement, trust
mismatch, a pending marker and a replaced configuration directory. It
calls the observers directly. These checks and the [project replay test](../../design/independent-client-review.md#project-creation-after-response-loss)
await hosted results. Installed transport and release gates remain open.

The project replay check now requires both loss after headers and a
deliberate disconnect before headers. The latter requires one deliberate
abort after a successful handler response so an unrelated panic cannot
satisfy the test. The API exits between attempts, leaving PostgreSQL up.

## Independent stage admission and ownership on 27 December

At `a9f5fedac` the [unit log](https://github.com/Shapehost/shapebox/actions/runs/52020402566/job/160843189753)
shows all 14 observation listener preflight cases passed, including
closure, cancellation and trust changes during readiness. At `ac656634c`
the [HTTP log](https://github.com/Shapehost/shapebox/actions/runs/52021632668/job/160847152721)
shows the four preview combinations and the two-session restart case
passed. The [inventory continuation](../../design/independent-client-review.md#inventory-continuation-across-a-commit)
case came later.

At `c61161332` the [stage transport test](../../../internal/serviceinstall/upgrade_stage_transport_linux_test.go)
uses two processes with separately opened directories and synthetic
source observations. The installer must accept a matching begin and
refuse a different process start. Closing either exchange before the
plan must wake readers without delivering rollback evidence.

The installer checks independent service ownership again after closing
its fleet and DATA handles. An ownership failure must permanently
refuse further work, even if cancellation arrives at the same time.
Cancellation alone permits a bounded cleanup recheck. These checks await
CI. The external service exclusion mechanism, installed interruption
rehearsal and rollback proof remain outstanding.

## Running service agreement on 27 December

At `30d219990` both upgrade readers bind the [running service observations](../../../internal/serviceinstall/upgrade_restore_fleet_linux.go)
to the private stage exchange. A matching helper alone could previously
hide a different node invocation. The comparison now includes both unit
observations, both process start and executable identities, the forwarding
unit when present and the cgroup device and inodes. The installer compares
the result with its live sample before requesting admission. Capture times
can differ but cannot precede an observed service change.

The [field checks](../../../internal/serviceinstall/upgrade_running_digest_linux_test.go)
at `88a8bc956` vary 54 fields individually. The isolated transport test
also changes only the node start ticks while keeping the helper fixed.
Hosted runs are pending. Agreement at admission cannot guarantee
continuous service exclusion or establish installed upgrade safety.

The [replacement integration job](https://github.com/Shapehost/shapebox/actions/runs/52023050897/job/160851713114)
at `3da87c595` passed. Its main serviceinstall suite completed in 84.838
seconds. That job reports package results only. It cannot identify the
cause of the earlier probe failure at `794e45df6`.

## Parent lifetime and create timing on 27 December

At `ac656634c` the [unit job](https://github.com/Shapehost/shapebox/actions/runs/52021632668/job/160847152692)
passed 12 stage exchange cases including the probe and three observer
refusals. All six installed observation preflight refusals passed.
This predates the new [parent supervision checks](../../design/upgrade-interruption-review.md#parent-supervision-on-27-december).

At `555f6a3d3` the hosted tests must verify grant scope, asynchronous
revocation, retirement after reaping and refusal after owner loss during
readiness. The [timer comparison](../../../internal/hostruntime/r8_create_timing_test.go)
at `91b8f2aed` exercises 156 synthetic timer prefixes and their legacy
projections through the Python R8 reviewer. It also requires 16 invalid
events to fail. These results await CI. Installed interruption, rollback
and release decisions remain open.

## Independent online approval review on 27 December

At `cbe8e60f9` the [private reader](../../design/teardown-inventory-issuer.md#independent-review-before-online-collection-on-27-december)
reconstructs the inventory without the issuer signing key. The session
tests cover a stale audit tip, invalid signature, invalid time window,
missing review, changed statement, failed commitment, abandoned callback
and changes to the independent scope during commitment or collection.
Both the ordinary assignment and paired-only HTTPS cases must match
the precommitted digest and produce one attributed export. Hosted
PostgreSQL results are pending. This does not authorize removal of any
retained installation.

## Private launch and fork admission on 27 December

At `1c3ea63b3` the [unit job](https://github.com/Shapehost/shapebox/actions/runs/52024151183/job/160855123631)
passed the four begin cases covering success, digest mismatch, a marker
and a replaced root. At `96b64574c` the [supervisor tests](https://github.com/Shapehost/shapebox/actions/runs/52024747570/job/160857036818)
also passed owner loss, concurrent cancellation, owner cancellation
before and after success, the cleanup limit and late cleanup.

At `2a6a88ad5` the [private parent](../../../internal/serviceinstall/upgrade_parent_linux.go)
checks a canonical completed report only after observation admission
and child exit. The [child adapter](../../../internal/serviceinstall/upgrade_installed_child_linux.go)
compares its independently derived scope with the public ticket.
CI must confirm 24 child cases and eight response cases. Matching
a report still requires independent receipt comparison. No installed
command is enabled. Service exclusion, external provisioning, custody
and installed interruption evidence remain open.

For M4-03 the [HTTP fixture](../../../internal/httpapi/snapshot_fork_integration_test.go)
uses synthetic shutdown and disk reports. PostgreSQL CI must confirm
202 admission, replay, project and role isolation, disclosure of copied
credentials and reset keys, and the durable queued command for the pair.
It cannot verify guest boot, actual credential resets or Android isolation.
The findings summary now compares all 55 accepted IDs against the
[S43 table](beyond-beta.md). No disposition or gate changed.

## Separate administrator acknowledgements and Android admission on 27 December

At `54c60df90` the [unit job](https://github.com/Shapehost/shapebox/actions/runs/52023253718/job/160852280228)
reported 3,743 distinct required passes, including 203 top-level tests.
Installer comparisons passed for reordered rows, changed prior count
and digest, changed release keys and missing modern sources. These
checks predate the six [child admission cases](../../../internal/serviceinstall/upgrade_installed_admission_linux_test.go)
at `24866cbe6`. The latter use a refusing service owner to check the
effective deadline and stop before DATA access.

For S04, `e3c71268a` requires [separate acknowledgements](../../design/teardown-inventory-issuer.md#independent-review-before-online-collection-on-27-december)
for the requester and second administrator. Both the ordinary and
paired-only fixtures must refuse partial delivery, recipient or digest
substitution and a changed scope during either delivery. The HTTPS
fixture uses separately pinned test recipients. Operational custody
and authenticated provisioning of each recipient remain open.

For M4-03 the [Android admission fixture](../../../internal/httpapi/snapshot_fork_integration_test.go)
at `24866cbe6` checks the queued runtime profile, kernel and initrd and
the disclosure of copied Android identifiers, keys and app data. It supplies synthetic
disk observations. Hosted results for these new cases are pending.
First boot and independent inspection of the restored disks remain open.

## Independent restart and inventory results on 27 December

At `96b64574c` the [PostgreSQL HTTP job](https://github.com/Shapehost/shapebox/actions/runs/52024747570/job/160857036881)
passed operation restart in 3.72 seconds. Both project-create retries
passed across a restart, with the response discarded or the client
disconnected. Inventory continuation passed in 1.17 seconds. The
Linux and Android fork admission cases came later.

## Decision records and the security floor on 27 December

**CKP-02.** In [pass A2](../../reports/r8-fresh-install-drill-2026-12-10.md#5a-pass-a2-second-vm-product-state-install-fails-the-same-way-teardown-passes)
the never-enrolled VM used a withdrawn ticket. Product check and apply
archived nine objects over 15 steps. Receipt verification checked 16
items without problems. The result was `cp_unverified`. This was a
minimal VM without a runtime. The deliberate lab02 drill and the
enrolled L14 scenario remain open. No retained marker can be removed.

At `f158dd9ad` the [decision reader](../../../internal/nodeteardown/decision.go)
refuses duplicate names, case aliases and null fields. Direct callers
must supply a valid decision and remain responsible for its file digest.
CI must confirm 17 decision cases and the direct Linux interlock.

**REL-05.** The node used to accept a lone completed outcome as grounds
to raise the floor. At `f158dd9ad` the [floor reader](../../../internal/nodeclient/security_floor.go)
requires the same terminal structure and marker file checks as reporting.
It checks again after syncing the temporary floor. CI must demonstrate
deferral on a late marker, ambiguous JSON, missing or malformed digests,
writable files and extra links. The service owner must still exclude
concurrent changes through rename. K7 keeps beta reporting in place.
No freshness guarantee or startup enforcement was added.

## Transport and timer evidence on 27 December

At `5d3534abd` the [isolated transport job](https://github.com/Shapehost/shapebox/actions/runs/52026446527/job/160862436556)
passed matching admission, source mismatch and independent node restart.
The [timer job](https://github.com/Shapehost/shapebox/actions/runs/52026446527/job/160862436482)
reported 156 detailed prefixes, 156 legacy projections and 16 refusals.
Neither job qualifies an installed service.

At `53c4fb7f1` the [unit log](https://github.com/Shapehost/shapebox/actions/runs/52028601351/job/160869344804)
shows 54 digest field cases, nine lifetime cases, 24 child cases,
six owner admission cases and eight response cases passed. The job
failed in all four parent probes, as at `5d3534abd` and `5288d4d55`.
The failure occurred before the parent accepted a stage probe.
The separate transport pass does not resolve it.

At `028a6e120` the [snapshot driver](../../runbooks/m3-05-offline-snapshot-readback.md#pins)
checks assignment and start continuity through fork readback. Its lab
pins await merge. The [journal reader](../../reports/s26-journal-compare-2026-12-14.md#descriptor-capture-on-27-december)
collects only from a separately pinned tree with caller-supplied identity.
Both sets of Python fixtures await CI. Installed evidence remains open.

## Android exposure evidence on 27 December

The [managed driver](../../../internal/androidacceptance/driver.go)
at `85efdaab3` requires paired ADB ports on IPv4 and IPv6 addresses
before machine creation. A canceled or inconclusive connection check
cannot pass. The [observer](../../../scripts/lab/android_acceptance_observer.py)
at `fe87d0264` refuses incomplete process reads and reports host matches
by PID. A deleted runtime still counts as a host match. A deleted VMM
cannot satisfy executable identity. Hosted tests are pending.

The [26 December package](../../reports/android-builder-2026-12-26.md)
predates these checks. Preserve that build and its original pins.
Stage the new observer with a matching driver and fresh hashes before
attempting L15. Independent verification of the vantage point, the
node's routes and the managed guest boundary remains required.

## Hosted evidence and Linux admission on 27 December

At `53c4fb7f1` the [PostgreSQL HTTP job](https://github.com/Shapehost/shapebox/actions/runs/52028601351/job/160869344873)
passed both `TestSnapshotForkAdmissionHTTP` and
`TestAndroidSnapshotForkAdmissionHTTP`. They check replay, disclosure,
durable admission and disk pair binding. The Android case also checks
the profile, kernel and early boot identity gate. Neither boots the fork.

At `1ae9daaf3` the [node client job](https://github.com/Shapehost/shapebox/actions/runs/52029240058/job/160871421707)
passed all 20 cases in `TestSecurityFloorPendingUpgradeDefersRaise`
and `TestSecurityFloorLateUpgrade`. This covers local floor decisions.
Installed upgrade supervision and release approval remain open.

At `fc2adea46` Linux admission requires one usable MemAvailable reading
and preserves 256 MiB beyond the reservation. At `f3f93f5a7` the
[soak report](../../runbooks/soak.md#accounting-evidence) distinguishes
unmeasured inode headroom from a complete series. At `80f95a153` the
[isolation fixture](../../security/threat-model.md#linux-isolation-rechecks)
reuses prior evidence across 14 synthetic cases. These changes await CI.
The [placement matrix](../../runbooks/lw18-two-host-lab.md#m2-placement-and-contention-lnx-05)
still requires an authorized pair. No installed assignment changed.

## Hosted checks and transfer evidence on 27 December

At `1ae9daaf3` the [unit log](https://github.com/Shapehost/shapebox/actions/runs/52029240058/job/160871422092)
shows all 17 teardown decision cases and six interrupted or refused PUT
cases passed. The same job failed in four parent probes, also seen at
[`9bf02d900`](https://github.com/Shapehost/shapebox/actions/runs/52028033629/job/160867518558).
The [node client](https://github.com/Shapehost/shapebox/actions/runs/52029240058/job/160871421707)
passed file and directory sync retry and reopen for both rotation and
certificate recovery. These fixtures do not establish reboot durability.

At `4380aec40` the [Linux guards](https://github.com/Shapehost/shapebox/actions/runs/52032764944/job/160882948937)
passed 14 admission and 14 isolation cases. The [isolated transport job](https://github.com/Shapehost/shapebox/actions/runs/52032764944/job/160882949334)
passed all four parent cases and all three transport cases.
The [Python job](https://github.com/Shapehost/shapebox/actions/runs/52032764944/job/160882949275)
passed 33 Android observer, 22 snapshot readback, three pin and nine
inventory capture tests without skips in those files. Across the wider
job, 93 skips and 11 listed failures remain outside that result.
The snapshot pins still await merge.

At `14ebcbbd1` the [metrics reader](../../../scripts/lab/service_split_smoke.py)
checks the connected PID and root UID before the GET. The
[bridge fixture](../../../internal/guestfilestreambridge/malformed_upload_linux_test.go)
checks digest, offset and missing final frame failures against the guest
engine. At `a50f03132` the [busy fixture](../../runbooks/checkpoint-fault-gates.md#pins-of-the-lw5-tools)
binds partial and release evidence to one admission. These additions
await hosted execution. Installed K4 still needs the typed refusal and
same-request retry. No workload, fault or access was authorized by this review.

All previously pending ledger entries now identify evidence or a remaining
requirement. This records the scope of review only. Baseline statuses,
the eight gate holds and the 20 outstanding installed assignments stand.

The [machines job](https://github.com/Shapehost/shapebox/actions/runs/52027024117/job/160864279778)
at `5288d4d55` passed the ordinary and authorized cases of both
`TestTeardownSessionHandoff` and `TestTeardownHTTPSApprovals`.
These results precede the later delivery acknowledgement changes.

The [unit container](https://github.com/Shapehost/shapebox/actions/runs/52032764944/job/160882949414)
at `4380aec40` reported successful soak and Android acceptance packages.
The Android source guard rejected duplicate port literals and the
documentation suite found stale references. The [other integration job](https://github.com/Shapehost/shapebox/actions/runs/52032764944/job/160882949540)
also failed on those references. It reported no failing PostgreSQL case.
The [earlier diagnostic](https://github.com/Shapehost/shapebox/actions/runs/52029925936/job/160873687483)
at `2cf734afb` reached the inherited descriptor check and stopped before
the supervision acknowledgement in all four cases. At `890bf087b`
the driver shares the Android runtime constants and the parent fixture
starts in its own unit process. Verification is pending.

## Supervision and inventory windows on 27 December

At `53c4fb7f1` the [machines run](https://github.com/Shapehost/shapebox/actions/runs/52028601351/job/160869344846)
passed both ordinary and authorized session handoff and HTTPS approval
cases with delivery acknowledgement changes. The [unit run](https://github.com/Shapehost/shapebox/actions/runs/52028601351/job/160869344804)
still failed all four parent cases. At `1ae9daaf3` the teardown decision
checks also refused an invalid direct decision and non-lab use.

At `890bf087b` the [unit job](https://github.com/Shapehost/shapebox/actions/runs/52034544784/job/160888733147)
verified 3,891 distinct required passes, including all four supervised
parent cases in their own process. The [format, vet and documentation job](https://github.com/Shapehost/shapebox/actions/runs/52034544784/job/160888732834)
passed. The earlier failure mechanism remains unconfirmed. The same
fixture change is under review at `623598dd6`, `a4040f2bd`, `2c26fb1a9`
and `37cf5a044`.

S03, S04 and S08 have further source changes awaiting hosted tests.
At `8e0219c52` and `b134ecfa2` both sides copy trust before owner callbacks.
Live projections count elapsed time through sealing. Historical review
still reconstructs at the recorded instant. Both inventory handoffs carry
the intersection of session windows beyond audit commit. At `803031e92`
the read-only node comparison checks the independent signed bounds after
the last locked observations. Boundary fixtures simulate expiry. These
changes grant no installed apply, upgrade or marker removal authority.

## Authenticated export and private installer checks on 27 December

At `b4be24d2a` the [unit run](https://github.com/Shapehost/shapebox/actions/runs/52034429833/job/160888381743)
verified 3,831 required passes including all four supervised parent cases.
At `890bf087b` the [PostgreSQL other job](https://github.com/Shapehost/shapebox/actions/runs/52034544784/job/160888733278)
also passed, including the documentation package. This covers all three
jobs that failed at `4380aec40`.

At `97ea2fb9f` the HTTPS approval fixture keeps each export successor and
uses a new issuer and reader without the login contexts. For each history
it expects three signed responses and six refusals across administrator
demotion, restoration and an audit change. The signer must also stay within
the signed deadline. The [G2 comparison](human-review.md#g2-selection-on-27-december)
records the changed A3 sample. GOV-01 remains open.

At `1797c3c24` and `daf96da1f` the private child adapter checks exact ticket
bytes and EOF, descriptor separation and canonical output. Only anonymous
pipes qualify. Hosted tests are pending for both additions. The writer
fixture uses a synthetic receipt. No installed command is registered.

## LW7 supervisor fixture on 27 December

At `b98776d17` the [Python job](https://github.com/Shapehost/shapebox/actions/runs/52034650039/job/160889044431)
passed all eight metrics capture tests and 46 LW5 payload tests with
no skips in those files. LW7 reported a missing limit file during restore
despite a successful restart. The fake system manager exposed the kill
before deletion finished. At `4d6f1a976` it moves the simulated group
after the lower limit readback and supplies the replacement on the next
status read after restore. Both runbooks pin the same reviewed test bytes.
The host payload and refusal on restore failure are unchanged. Hosted
replay remains pending.

## Plan custody and supervised exchange on 27 December

At `4d84a52fe` the HTTPS fixture challenges ordinary plan and pre-apply
signatures separately after authenticated export. Paired review checks
the signed plan and refuses a qualified request without an independent
client. The plan and workspace digests are synthetic. The supervised
pipe fixture exchanges a synthetic proposal and receipt and requires
rejection of one extra response byte. Both additions await CI.

The [G2 review](../../reports/g2-integration-delta-2026-12-27.md)
accounts for 75 changed rows through `947a585cb`. The [candidate readback](../../reports/android-builder-2026-12-26.md#candidate-identity-and-collection-limits-on-27-december)
identifies the retained disks and separates the older driver's limits
from the current collection requirements. Registration remains held.

## Authenticated paired inventory on 27 December

At `890bf087b` the [isolated Linux and PostgreSQL run](https://github.com/Shapehost/shapebox/actions/runs/52034544801/job/160888706698)
passed the four paired cases using detached approvals. The qualified
issuer case observed 105 issuer challenges, 38 direct enrollment
challenges, 14 and 12 plan challenges and 64 qualified challenges.
These counts precede the new HTTPS case.

At `db58c8afd` and `b32ae3e8b` the new case obtains two separate
administrator sessions under the parent deadline. It expects one
session-attributed export, 16 independent approval witness challenges
and 32 enrollment challenges in addition to the counts above.
The isolated child reviews the paired inventory and first reopened plan.
The issuer exercises qualified pre-apply after the child exits. CI must
confirm the named case and its challenge counts. Installed pre-apply
under the node's original lock and actual teardown remain outstanding.

The separate `TestTeardownJointHTTPSLockedInventory` case uses a fresh
database, two new sessions and a separate export. It requires the full
Linux service walk including the locked comparison, then checks issuer
refusal after demotion and a new response after restoration. Its CI
checks require 241 issuer and 122 service enrollment challenges.
This is pending disposable fixture work. No installed data is involved.

## Session issuance and Android observation on 27 December

At `b4c03ccd1` the private U2 issuer checks session identity and
freshness for issuance and replay. The PostgreSQL fixture requires a
single attributed refusal across two sessions, no residual grant state
after refusal and byte-identical replay without a second success event.
The stale and changed genesis cases precede the real policy conflict
to detect premature suppression. A refresh callback ages an otherwise
live session beyond its limit. The stale caller must receive no bytes
and a fresh caller must recover the original grant. CI confirmation
is pending. No public
issuer or installed authorization was enabled.

At `0a0814ac9` the [Android collection requirements](../../reports/android-builder-2026-12-26.md#candidate-identity-and-collection-limits-on-27-december)
cover both host process scans and the listener inventory. Synthetic
observer cases await CI. The retained build remains unqualified.

## Export audit guard and guest listener checks on 27 December

The [unit job](https://github.com/Shapehost/shapebox/actions/runs/52036556278/job/160895262283)
at `947a585cb` found that the audit inventory still named the export
wrapper. At `aad4466ad` the guard follows both administrator checks into
`releaseTeardownExportWindow` and still requires `node.inventory.export`.
Replacement runs are pending.

At `148567300` the guest readiness check and external observer use the
same numeric listener grammar as the host. The guest command and observer
pipe tests cover exact limits and one extra byte. The Python fixture
checks partial rows and warning output. See the [collection limits](../../reports/android-builder-2026-12-26.md#candidate-identity-and-collection-limits-on-27-december)
before using the retained build. Hosted verification and installed
qualification remain open.

## Parent regression results and additional acceptance cases on 27 December

The hosted unit logs include the blocked, after-wait and wrong-reply
cases in `TestInstalledParent`. The table gives distinct required passes
from the service suite. Each run also skipped the separate infrastructure
acceptance job. These totals do not establish installed service ownership.

| Revision | Required passes | Top-level tests | Subtests |
| --- | ---: | ---: | ---: |
| [b4be24d2a](https://github.com/Shapehost/shapebox/actions/runs/52034429833/job/160888381743) | 3,831 | 209 | 3,622 |
| [623598dd6](https://github.com/Shapehost/shapebox/actions/runs/52035620204/job/160892220647) | 3,831 | 209 | 3,622 |
| [a4040f2bd](https://github.com/Shapehost/shapebox/actions/runs/52035625955/job/160892238420) | 3,865 | 211 | 3,654 |
| [2c26fb1a9](https://github.com/Shapehost/shapebox/actions/runs/52035634547/job/160892267132) | 3,872 | 212 | 3,660 |
| [37cf5a044](https://github.com/Shapehost/shapebox/actions/runs/52035640989/job/160892324028) | 3,891 | 213 | 3,678 |
| [890bf087b](https://github.com/Shapehost/shapebox/actions/runs/52034544784/job/160888733147) | 3,891 | 213 | 3,678 |

Three new cases await hosted confirmation.

- S04 at `24adf8143` sends the review or pre-apply purpose explicitly
  from the Linux caller. The fixture issuer checks it against its own
  expected step before signing. An incomplete, unknown or switched
  purpose must fail. Version 1 still refuses inventory-based teardown.
- U2 at `d98b61e1d` holds the audit head while the session exceeds the
  authentication age limit. The same PostgreSQL backend must be waiting
  on both sides of the deadline. The caller must receive no grant and
  the transaction must retain no new head, outcome or audit event.
- M6-05 at `aa81efa56` exercises both guest inspection paths and the
  Python observer through the Go driver with synthetic command replies.
  The [runbook](../../runbooks/android-managed-acceptance.md) requires
  effective guest verification before any installed claim. The older
  disk pins and registration hold remain unchanged.

## Original installation descriptor and Android output on 27 December

At `6d118267e` the [DATA comparison](../../design/teardown-freshness.md#original-data-lock-during-inventory-comparison-on-27-december)
retains a private duplicate of the original lock. The service tests
require isolation after the caller reuses buffers and a host callback
modifies its plan copy. The joint runner requires the ordinary refusal
and paired descriptor observations. Hosted results remain pending.

At `6aad68fa7` the Android startup command uses a named buffer so pipe
copy cannot bypass the 65,536-byte limit through a promoted reader.
The startup pipe and both Docker inspection fixtures cover the limit
and one extra byte. CI confirmation, actual inspection sizes and fresh
guest qualification remain outstanding.

## Forward receipt and Android release binding

The [supervisor](../../design/upgrade-interruption-review.md#parent-supervision-on-27-december)
at `2c1673d2e` retains its forward observations through receipt verification.
Independent review found an extra prior directory could reuse the previous
receipt. The fix compares the observed prefix and times. The 18 Linux
cases reconstruct that prefix from a writer fixture. Actual child handoff,
continuous exclusion and installed recovery remain open.

The [managed procedure](../../runbooks/android-managed-acceptance.md#release-readback-before-credentials)
binds the driver to a full service replay and offline guest readback.
At `da9a6b7d5` the hosted check supplies synthetic Python receipts for a
matching and a foreign revision to a Linux driver with empty standard
input. CI is pending. No new disk, live acceptance or installation is
claimed. The existing candidate and all gate decisions remain unchanged.

## Paired inventory authority

At `cdb860da2` the [paired reader](../../../internal/nodeteardown/inventory_paired_revalidation.go)
derives authority from the verified issuer reply on each walk. The
qualification challenge and execution key remain independently pinned.
The final locked comparison uses the last verified observation. The joint
fixture exercises this path without supplying cached administrator state.
The runner requires all eight direct reader cases including refusal of
ambiguous sources, replay, outage and successor change. Static review found
no increase in expected challenge counts. Hosted verification is pending.
This provides no installed transport or permission to apply a plan.
Keep the version 1 refusal and retained installation unchanged.

## Session retirement, observer handoff and issuer review

At `52c5623fa` Android acceptance attempts both logouts before report
publication. Previously an error during the second login could strand the
first session and a failed logout could leave a passing report. Independent
review also identified success on HTTP 202. The TLS fixtures cover nine
cases including storage failure and both unexpected 2xx responses.
A lost login reply may require administrator reconciliation.

At `5207d7b61` the 19 forward receipt cases observe actual appends
before publication and challenge same-byte inode changes. The observer
runs without installed roots, socket or fleet lease. At `b3d6b0d9b`
the private paired issuer retains its original context through one
response attempt. The restart fixture challenges an incorrect purpose
and a duplicate invocation. No new endpoint is active.

The [A2 observer](../../runbooks/m3-installed-fault-matrix.md) at
`bf41ef171` binds a fresh creation response to a live stream, checks
4401 and the next ticket denial, then checks the same login. The prior
session deletion case alone cannot demonstrate membership removal.
These changes await hosted execution. Installed acceptance remains held.

GitHub recorded 22 successful checks and one skipped infrastructure
check on each of `623598dd6`, `2c26fb1a9` and `37cf5a044`. The machines
PostgreSQL jobs were 160892220640, 160892267100 and 160892324027.
The required checks on `a470f9297` passed while the Python job
160895041267 was still queued. This does not resolve its prior cgroup
fixture failure.

## Paired request and browser fixtures

At `c517f6906` the [paired request](../../design/teardown-freshness.md#paired-request-and-issuer-selection-on-27-december)
separates the supervisor selection from the qualified challenge. The
joint runner requires all three domains and ten exchange cases in each
qualified mode. At `8ef966abf` the dashboard tests use a loopback TLS
relay for native Chromium terminal and desktop closes. The relay supplies
synthetic membership and denial results. It checks the cookie, CSRF,
origin and ticket body. Both suites await hosted verification. Actual
membership changes, installed issuer custody and teardown remain held.

On `a4040f2bd` the machines PostgreSQL job 160892238587 passed,
bringing the total to 22 successes and one skipped infrastructure check.

## Qualified HTTPS transport

The [private exchange](../../design/teardown-freshness.md#private-qualified-https-exchange)
at `ba37d9b8d` requires the original state root and lock, including
when a replacement directory contains the old lock. Independent review
identified that an in-memory certificate alone could survive replacement
of the identity file. The client now also checks the file and digest.
The issuer retains a separate request copy across its signing callback.

The joint workflow at `d00c580ae` requires 20 client cases, nine state
continuity cases and eight client and handler interoperability cases
under the race detector. Hosted results remain pending. The handler
and precomputed answer are separate from installed provisioning.
No issuer route, lab access or gate approval follows.

## Locked service exchanges and foreign browser comparisons

At `71dcd5420` the isolated Linux service comparison uses the paired
exchange for nine history challenges, one qualified review and one
pre-apply request. The PostgreSQL parent matches bytes against its own
pins and rejects repeated nonces. The private history issuer checks
the settled client on both sides of signing. Only the detached signature
returns through the fixture pipe. The TLS handler remains unregistered.
Combining the installed service identity, network transport and live
custody under one lock remains outstanding.

At `da6875200` the [A1 observer](../../../scripts/lab/m3_fm_a1_observer.mjs)
validates fixture identifiers before requesting 14 paired comparisons.
It brackets each capture with a same-document login and membership check.
Synthetic comparator and callback tests await hosted execution. BRW-16
still requires approved owner controls, confirmed absent IDs, live browser
captures and the separate A2 removal and restoration evidence.

## Supervisor regression verification

On `a470f9297` the [hosted Python job](https://github.com/Shapehost/shapebox/actions/runs/52036480261/job/160895041267)
passed all 36 tests in `scripts/lab/test_lw_lab02_payloads.py` with
zero skips or listed failures. This includes the ordered cgroup removal
and recreation simulation. It grants no installed supervision credit.

## Service identity and foreign profile continuity

The isolated fixture at `217062ed5` requires all eleven exchanges to
traverse a service UID process and the mutual TLS relay under DATA.
Review identified an unbounded supervisor read and a delayed worker
exit report. The paired phase now bounds replies, notices early exits
and waits for the worker before restoring the fixture. The issuer still
runs outside the container. Live route selection, supervisor provisioning,
installed exclusion and interruption recovery remain unverified.

At `560a3b2fe` A1 retains one browser document and login across the
whole sweep. The Chromium fixture checks login rotation, project access
changes and navigation. Its six upgrade rows are synthetic. Both the
Linux and browser suites await hosted results. No lab, teardown or
membership change is authorized by these tests.

## Hosted administrator and DATA checks on 27 December

At `26d4887f8` the [unit job](https://github.com/Shapehost/shapebox/actions/runs/52039057414/job/160903280309)
passed the audit package with the administrator guard pointing at
`releaseTeardownExportWindow`. The [isolated inventory job](https://github.com/Shapehost/shapebox/actions/runs/52039057348/job/160903350896)
verified refusal after demotion and success after restoration in both
the detached and extended scenarios.

At `9d5e684b4` the [joint inventory job](https://github.com/Shapehost/shapebox/actions/runs/52042084476/job/160912924288)
reported the original DATA descriptor held through final host observations
in all three service comparisons. The HTTPS approval case completed
241 issuer and 122 service challenges, including the demotion refusal
and restoration. These results precede the service UID TLS relay.

At `aad4466ad` the [HTTPS approval job](https://github.com/Shapehost/shapebox/actions/runs/52039056192/job/160903258152)
also passed the locked comparison and the demotion and restoration checks.
The [machines job](https://github.com/Shapehost/shapebox/actions/runs/52039056230/job/160903260765)
passed both the session expiry case during history refresh and the
upgrade operator flow.

At `e9564de61` the [Python job](https://github.com/Shapehost/shapebox/actions/runs/52039054888/job/160903255583)
passed all 36 supervisor, six LW7 format 4 and four review exit cases.
At `89df6d3fc` the [joint inventory job](https://github.com/Shapehost/shapebox/actions/runs/52039054402/job/160903251785)
passed the locked HTTPS case with 241 issuer and 122 service challenges,
including demotion and restoration. Both revisions recorded 22 successful
checks and one skipped infrastructure check.

## Upgrade grant and Android observer checks

At `55fd82018` copies of a launch grant share one claim and the original
scope, owner check and revocation signal. The isolated Linux job requires
five cases including 16 simultaneous claims and refusal after owner loss.
This does not prevent independent grants for the same services. An
independent owner and installed interruption evidence remain outstanding.

At `d17d4d71d` the [observer inventory](../../../scripts/lab/android_observer_inventory.py)
pins the committed bytes of eight modules, including the network import
of the boot helper. The Linux release job compares a separate staged
copy to that inventory. The [runbook](../../runbooks/android-managed-acceptance.md#verify-the-observer-stage)
requires independent retention of the inventory and verifier digests,
SSH host verification and a read-only check before each invocation.
Hosted results remain pending. No candidate disk or qualification changed.

## Supervisor delivery and custody on 27 December

The administrator guard flagged the paired inventory observer in
[PostgreSQL integration](https://github.com/Shapehost/shapebox/actions/runs/52042257497/job/160913484053).
Review traced the read to the matching export and fresh signature check.
The guard now records that specific read-only operation. Replacement
runs are pending.

The [paired session](../../../internal/machines/teardown_inventory_paired_session.go)
at `88cf46679` holds admission through HTTP publication. Earlier review
found that the session could advance before a failed write. The
`a4900193a` tests require cancellation, failed publication, concurrent
admission and refusal at missing custody and database boundaries.
The joint fixture separately carries the original approval through issuer
restarts and waits for the child's DATA lock observation before pre-apply.
These paths still need hosted execution and installed supervision.

The [upgrade lease](../../../internal/serviceinstall/upgrade_owner_lease_linux.go)
at `d6bc7cadf` coordinates participating parents through receipt review.
At `5d558eb01` the managed Android driver requires a matching comparison
and independent qualification receipt before login for release-bound runs.
Hosted checks are pending. Independent observation of the running target,
fresh registration and installed cycles remain open. No retained disk,
installed service or release decision changed.

## Chromium gateway and upgrade handoff on 27 December

At `26be06f30` the [unit job](https://github.com/Shapehost/shapebox/actions/runs/52039055426/job/160903282021)
passed the audit package. The revision finished with 22 successful checks
and one skipped infrastructure check. At `def140b35` the [unit job](https://github.com/Shapehost/shapebox/actions/runs/52039372011/job/160904248380)
passed Android acceptance, runtime and guest protocol packages.
At `7856095bf` the [observer exposure job](https://github.com/Shapehost/shapebox/actions/runs/52040087629/job/160906527528)
passed the complete capture and six refusals covering host ADB, guest
wildcard, publish-all, partial guest and host output and guest diagnostics.
These are fixture results. The retained Android candidate is unchanged.

At `f6071ad58` the [activating helper](../../../internal/serviceinstall/upgrade_activating_linux.go)
retains the systemd job and unit observation across fleet lease release.
Previously a different job could pass with the same process and invocation.
The Linux suite requires 18 synthetic target and rollback cases. A stable
job cannot establish who submitted it or prevent merged jobs.

At `226c08ea5` the private HTTP tests exercise success, missing supervision,
short writes, write and flush failures and cancellation during flush.
At `506a763c6` the [native browser test](../../../internal/httpapi/gateway_browser_integration_test.go)
uses the real handler for six upgrade denials. Review separated the browser
timeout from the database setup deadline. Hosted execution remains pending.
The comparator still uses synthetic upgrade rows. A complete installed
capture, active removal and restoration remain outstanding.

## Browser isolation and Android placement on 27 December

At `7856095bf` the [machines job](https://github.com/Shapehost/shapebox/actions/runs/52040087629/job/160906527683)
passed session expiry while waiting for the audit lock and during history
refresh. The revision finished with 22 successful checks and one skipped
infrastructure check. At `6b11747d7` the [isolated inventory job](https://github.com/Shapehost/shapebox/actions/runs/52040850314/job/160908968454)
reported the original DATA descriptor held through final observations
three times. The locked HTTPS test passed with 241 issuer and 122 service
challenges. This predates supervised HTTP publication.

The [native browser fixture](../../../internal/httpapi/gateway_browser_integration_test.go)
at `a2301be74` replaces the six-request CI selection with all 14 route
pairs. Terminal metadata previously hit the Origin refusal before the
membership check. The new positive control requires the authenticated
operator read to succeed and the missing-token read to fail. The
foreign profile must reach the exact authorization denial. The synthetic
comparator test remains separate. Hosted results and installed evidence
are pending.

At `98b0ab54d` the [driver](../../../internal/androidacceptance/driver.go)
checks placement against the reviewed node generation. Review found
that a transient mismatch could be missed and an empty scan could
clear another node. At `1dca5e41f` a change during fork deletion also
blocks restart. The hosted job requires six drift cases at `a985f83c9`.
No candidate was repinned. Fresh qualification, registration, independent
guest observation and the two-cycle trial remain open.

## Direct supervised HTTP exchange on 27 December

At `26d4887f8` the [machines job](https://github.com/Shapehost/shapebox/actions/runs/52039057414/job/160903280349)
passed the upgrade operator forward, rollback, observer loss and readiness
refusal cases. That revision finished with 22 successful checks and one
skipped infrastructure check.

Earlier joint tests terminated TLS before invoking the supervisor.
At `ad40f6535` and `b059db03c` the locked HTTPS fixture forwards
the original service connection to the private HTTP handlers. Both
sides limit the exchange to 20 seconds. At `dd86089c9` the supervisor
also bounds pipe reads and writes and compares the signing input with
the authenticated request. The [joint job](../../../scripts/lab/teardown-joint-test.sh)
must report nine history replies and both qualified replies, 241 issuer
and 122 service challenges, demotion refusal and restoration. Separate
cases retain issuer restart coverage. Hosted results are pending.
No installed provisioning, recovery authority or removal of retained
records follows from this fixture.

## Protected branches and earlier relay verification on 27 December

At 03:32 UTC the effective rules on main at `5840dc061` and the
integration branch at `338161069` each matched all four rules and
parameters in [ruleset 29519131](https://github.com/Shapehost/shapebox/rules/29519131).
Both branches reported protection. The five strict checks still require
Actions app 15368 and the administrator bypass remains limited to pull
requests. Neither head moved since the [merge review](../../ci.md#enforcement-through-pr-1292).
The [register comparison](human-review.md#register-comparison-through-097746714)
does not supply the outstanding human review.

At `0b3002453` the [unit job](https://github.com/Shapehost/shapebox/actions/runs/52046929754/job/160928661673)
passed the audit package. At `00080ede4` the [PostgreSQL job](https://github.com/Shapehost/shapebox/actions/runs/52046925082/job/160928629821)
also passed that package with integration tags. The [Linux job](https://github.com/Shapehost/shapebox/actions/runs/52046925072/job/160928626499)
reported all eleven service UID mutual TLS exchanges under DATA in each
of three comparisons. The HTTPS case passed with 241 issuer and 122
service challenges. The [Node job](https://github.com/Shapehost/shapebox/actions/runs/52046925082/job/160928629847)
passed 465 tests across 32 files with no skips or listed failures.
These results cover the earlier relay and synthetic upgrade comparisons.
They predate the direct TLS handler and native 14-pair browser changes.

## Idle revocation and interrupted authority on 27 December

At `26d4887f8` the [unit job](https://github.com/Shapehost/shapebox/actions/runs/52039057414/job/160903280309)
passed the audit package and reported 3,922 required service test passes.
At `cef64e47d` the [joint inventory job](https://github.com/Shapehost/shapebox/actions/runs/52048230307/job/160932811972)
passed the eleven-request session and supervisor approval tests. Three
comparisons reported nine history requests and two purpose-bound service
requests across issuer restarts. HTTPS reported 241 issuer and 122 service
challenges. This predates direct forwarding to the private HTTP handlers.

The following changes await hosted execution.

- S04 at `df13378ca` reserves the export before signing. Require refusal
  after uncertain delivery in a separate process and on marker loss before
  signing, during signing and during publication. The fixture retains a
  directory pin outside the processes. Installed custody and protection
  against storage rollback remain open.
- S08 at `f10b8fdf9` monitors the owner lock during a blocked callback and
  child wait. Require cancellation, child reap and monitor exit before
  release. Independent owner notification remains mandatory.
- At `9edbd2ff6` the [Android admission checks](../../runbooks/android-qualification-review.md)
  reject cached and replayed launches. No installed receipt or candidate
  changed.
- S20 at `74ff59abe` adds [A2 idle transport checks](../../runbooks/m3-installed-fault-matrix.md)
  in Chromium with conditional restoration. L03 remains held.

## Review of supervisor and upgrade boundaries on 27 December

At `cef64e47d` the [isolated stage job](https://github.com/Shapehost/shapebox/actions/runs/52048230291/job/160932812317)
failed before exercising the parent because its fixture tried to create
a directory on the read-only root filesystem. The parent now uses a
private temporary directory with mode 0700. At `146440af9` the
[source guard](https://github.com/Shapehost/shapebox/actions/runs/52052489951/job/160946589687)
reported an unclassified lock. The guard now pins the one nonblocking
exclusive acquisition of the dedicated supervisor lease and checks
mutations of that call. Ordinary workspace writers still require the
reboot fence. Hosted retests are pending.

- S03 at `c70f71efd` carries the locked heartbeat and certificate deadlines
  through the audit wait. Require refusal without committed history or
  audit changes, byte-identical retained replay and successful retry
  with renewed evidence.
- S04 at `2d3e0b626` checks the export marker and exact request at signing
  and checks custody around HTTP delivery. No route was registered.
- S08 at `2add447eb` adds [offline comparison](../../runbooks/resilience-drills.md#compare-a-class-ii-rollback-offline).
  Review identified missing qualification artifacts and identical source
  and target binaries as invalid even with recomputed hashes.
- S20 at `380126723` and `e3274f884` uses the compiled CLI for both
  conditional changes. Both Chromium cases must report matching
  receipts. The close bound includes the administrator call.

These changes await hosted execution. The installed holds remain in force.

## Recovery point selection and cleanup on 27 December

The [source guard](https://github.com/Shapehost/shapebox/actions/runs/52052873648/job/160947819898)
passed at `d6d1889b7` before the new cancellation cases. The
[unit job](https://github.com/Shapehost/shapebox/actions/runs/52052872623/job/160947818857)
at `ba0633f4f` found stale security citations and four browser header
values that the route inventory treated as paths. The authorization
matrix now identifies those values and the B1 table keeps its line numbers.
Retests are pending.

- S13 at `3770fe2cf` checks cancellation before the launch guard and after
  it returns. Require cleanup without starting a process in both cases.
- S35 at `ea56c8e7c` checks tenant labels, action names and ordered drain
  pairs. Pair validation alone cannot detect two absent events.
- S32 at `5126da0df`, `ed5b01c62` and `89b02ae92` compares the retained
  manifest digest before database creation in the disposable drill and
  checks fresh authority before publishing results. The separate-cluster
  job must report correct and incorrect custody selections on each of
  four attempts. It does not execute the full shell drill.

Only pinned verification returns the manifest digest. It identifies the
backup and checks the public identities, without identifying a particular
wrapping of the same keys. The fixture shares a trust domain. Historical
LW12a records with empty key evidence cannot establish this comparison.
No installed custody, L12 recovery time or 72-hour soak is claimed.

## Supervisor records and missing cleanup on 27 December

- S04 at `e5dca8b15` compares the original enrollment, qualified client,
  signed inventory and approvals, response key, witness and reservation
  directory with a separately pinned record. The publisher exits before
  use. The cold fixture coordinator supplies both the inputs and digest.
  Independent installed authority, final locked approval and teardown
  remain open. A loss during marker creation can spend the export.
- S08 at `5a144385d` and `f1b72a569` requires the original directory and
  lock file identities. Copies of one supervisor pin stay busy until
  clean retirement. Test replacement with a separate latch and loss of
  the kernel lock before reaping. A second supervisor with a new pin
  cannot observe the first latch. Direct service starts remain outside
  this mechanism. Keep the installed launcher disabled.
- S32 at `927de3975` adds two compiled CLI invocations to each fenced
  rehearsal. Require empty stdout on a wrong point and compare the
  correct digest and public keys on success. Include this time in the
  rehearsal. Compare only runs with equivalent checks.
- S35 at `a1726ccae` follows labeled workload events through deletion or
  preservation even if both drain rows disappear. The archive alone
  cannot reveal deletion of all events for a machine.

Hosted execution is pending. These checks do not change gate status.

## Hosted comparisons and managed restore on 27 December

At `31b00f24d` the [joint inventory job](https://github.com/Shapehost/shapebox/actions/runs/52046927835/job/160928725067)
reported three fresh pre-apply issuer comparisons, each with six custody
processes and ten witness comparisons. The [Chromium job](https://github.com/Shapehost/shapebox/actions/runs/52046927873/job/160928637866)
passed fresh and replayed previews, native and dashboard operation stream
replay and all 23 desktop workflow cases. This predates the new supervisor
record and compiled membership change checks.

Pending hosted verification on the newer branch:

- S04 at `053c114d0` requires the original record and marker through all
  eleven replies and refuses reopening in each full joint scenario.
- S08 at `3b36fdc33` and `606e44f2a` exercises kernel lock loss with a
  blocked child. An attempted exchange with an unverified result keeps
  the supervisor busy. Only a verified retirement permits reuse. A refusal
  in preflight still requires intact ownership to release the pin.
- M0-10 at `f41c82ffb` checks the checkpoint owner on every poll and the
  admitted resume command during the wait for running. Require a valid
  pending response and five immediate refusals. The retained Android
  candidate is unchanged. No installed cycle is credited.
- S32 at `99568d899`, `36c65c39a`, `38d9e7bcb` and `41880d348` adds a
  [hosted managed restore](../../../scripts/ci/managed-restore.sh).
  The full disposable CLI path must show a retained revoked session,
  retired certificates, revoked nodes, expired bootstrap, one verified
  publication and all six startup refusals. Verify cleanup independently
  of the drill result. A successful fixture cannot close installed L12.

## Hosted issuer evidence and dashboard selection on 27 December

At `27ea5fe71` the [isolated Linux job](https://github.com/Shapehost/shapebox/actions/runs/52046926923/job/160928715588)
required eight mutual TLS interoperability cases, nine state continuity
cases and twenty transport cases under the race detector. At
`d6d1889b7` the [joint job](https://github.com/Shapehost/shapebox/actions/runs/52052873767/job/160947907274)
passed the detached, extended and HTTPS locked inventory scenarios.
Each matched nine history and two purpose-bound service requests.
These revisions predate the retained supervisor record.

The [combined dashboard fixtures](../../../scripts/ci/README.md#dashboard_browserpy)
were absent from the hosted Node job. Changes at `925bdd337`,
`463558bb3`, `6e3a3d029` and `6df6f10df` require four explicit
browser passes with independent cleanup and scenario checks. The OIDC
fixture checks a committed revocation and preserves the unrelated
bootstrap session. The snapshot browser waits for the response it just
requested even when the previous page had identical rows. Hosted
execution is pending. This uses static builds, a synthetic issuer
and seeded control-plane data. Installed wake, off-host recovery and
organizational provider deployment remain separate.

## Isolated upgrade retest on 27 December

At `d6d1889b7` the [isolated transport job](https://github.com/Shapehost/shapebox/actions/runs/52052873648/job/160947819990)
passed after the parent fixture moved its lease directory to private
temporary storage. Both pipe cases passed. The parent reported contention
across exec and release after reaping in all four cases (success, blocked,
after wait and wrong reply). Stage transport passed success, source mismatch
and node restart. This resolves the earlier read-only fixture failure.
The run predates downgrade and unlock cases, retained supervisor pins and
the requirement to block reuse after an uncertain exchange. It did not
exercise an installed service manager or verify rollback on a live node.

## Stop, launch and publication checks on 27 December

The private Linux stop comparison at 4249052f3 keeps disk metadata and the
start, launch and shutdown records from the original challenge. Delivery
spends the approval before comparing those observations. The isolated
fixture changes data without changing length and replaces three records
with identical bytes. It also unlocks or downgrades each of four retained
leases while waiting and after the root sync. The identity fixture uses
a locked directory and cannot verify the production identity pathname.
The public retry remains disabled. Separate prelaunch tests inject
cancellation and I/O failure during each clone directory sync and check
cleanup and retained bytes. The clone uses a test writer.

At 4701cdb42 the node checks saved results first and examines at most three
pending publications per pass. Only an exact byte backoff response permits
another probe. Tests cover a successful independent upload, storage refusal,
lookup failure and resumption after three deferrals. This covers existing
journal entries. New admission and collection can still wait behind them.
This does not explain the historical snapshot capture failures in SNP-59.
Independent review tightened the route controls and CI pass requirements.
Hosted execution is pending. LNX-24, LNX-25 and installed gates remain open.

## Android frame coverage and snapshot diagnosis on 27 December

At `6fc082d2e` the [Android viewer](../../../internal/androidacceptance/rfb.go)
counts distinct pixels across all rectangles for each non-incremental
request. The 65 by 2 fixture starts with a complete image and then sends
overlapping columns across two updates. Closing before the last column
must fail. Delivering it later must replace the old pixels on both rows.
The handshake tests also reject matching but out-of-range dimensions.
These are driver checks. The retained candidate is unchanged. M6-02 and
M6-04 still need measurements from a matched build and installed viewer.

At `93a4a5fb7` a failed create in the [snapshot helper](../../../internal/hostruntime/persistent_snapshot_store.go)
emits `snapshot_capture_failed` after lock release. During L02 and L09
correlate its `stage` with the authenticated operation and existing trace.
A refusal at `source_profile` covers routing or profile matching. A refusal
at `stopped_source` covers the stopped journal and shutdown proof. Neither
identifies the exact failed predicate. Record the stage and sanitized
operation sequence, check whether intent and ready records exist, and
verify the independent operation before and after restart. A missing event
cannot establish success or show that the call reached the helper.
The test requires both profile modes, lock release, unchanged refusals
and no capture event for a deletion. Hosted checks are pending. The 47
historical calls remain unexplained.

The [unit job](https://github.com/Shapehost/shapebox/actions/runs/52046926925/job/160928645150)
also passed the audit package at `27ea5fe71`. The infrastructure acceptance
job was skipped. It contributes no acceptance evidence.

## Revocation and recovery evidence on 27 December

At 271c4b9c3 the browser observer requires the exact ticket endpoint,
JSON media type and unauthorized response bytes after a 4401 close.
Worker-controlled pages and intercepted admissions are refused. Tests
split a valid denial across chunks and append an extra byte in a later
chunk. L03 still requires the installed browser, unchanged login,
independent removal receipt and restoration of membership.

At d8ae4502a the managed recovery rehearsal verifies a pinned backup on a
temporary database before target creation. It requires the seed inventory
totals and confirmed scratch deletion. A restore diagnostic blocks startup
even with a matching receipt and successful exit. The six refusal probes
compare complete stderr and require empty stdout. Key checks expect the
fixture's owner-role warning before refusal. Receipt checks run earlier.
Hosted execution is pending. A synthetic recovery cannot verify the
scheduled recovery points, installed guest or key custody required by L12.

## Hosted checks and retained prefix review on 27 December

The [Node job](https://github.com/Shapehost/shapebox/actions/runs/52046929754/job/160928662092)
at `0b3002453` passed 451 tests in 30 files. That revision predates the
A2 browser observer. The isolated inventory jobs at
[99e3878b0](https://github.com/Shapehost/shapebox/actions/runs/52046930010/job/160928638931),
[979dadb6f](https://github.com/Shapehost/shapebox/actions/runs/52046927727/job/160928635740)
and [c6bd5e009](https://github.com/Shapehost/shapebox/actions/runs/52046928746/job/160928638457)
passed paired original disclosures, swapped records, missing proof and
refusal at each position. All four revisions had 22 successful checks
and skipped infrastructure acceptance. These jobs predate the
[ordered disk reader](../../design/retained-teardown-chain.md#reading-a-retained-prefix-under-lock)
and its new refusal cases. L01 and INS-46 remain held.

The [unit job](https://github.com/Shapehost/shapebox/actions/runs/52055744618/job/160957025898)
at `6dbbbd2f8` exposed shifted resilience citations, a disconnected
operator flag path in the recovery CLI and stale soak, command and
latency fixtures. The corrected branches restore citation targets,
route legacy verification directly from the flag and give each
successful workload its own label and cleanup. The [replacement unit job](https://github.com/Shapehost/shapebox/actions/runs/52058415944/job/160965542449)
at `0344da993` passed the recovery CLI, resilience drill, docscheck and
soak packages. At `bc1294599` snapshot cleanup must precede
machine drain. Preserving one failed machine cannot hide another
owner's failed cleanup. L11 still needs a continuous 72-hour recording.

At `f5573797b` the private stop handoff checks backend identity and
accepts only the exact post-exit timeout while the caller remains live.
The synthetic fixture exercises a foreign backend refusal and models
the matching session return separately. Public callers request no
handoff. Approval delivery, terminal publication and installed recovery
remain outstanding. All new tests await hosted execution.

## Private publication and recovery readiness on 27 December

At `d6d1889b7` the replacement [upgrade transport job](https://github.com/Shapehost/shapebox/actions/runs/52052873648/job/160947819990)
passed TestInstalledStageTransport including success, source mismatch
and node restart. The five required checks passed. This isolated job
does not establish installed upgrade continuity.

At `ca0e56e12` the managed recovery runner requires verified TLS health
and database readiness at the restored origin before recording recovery
time. The [probe](../../../internal/machines/recovery_drill_https_integration_test.go)
uses loopback and the target certificate. L12 still requires an independent
installed guest. Launch cancellation now precedes workspace creation and
cgroup acquisition. Both changes await hosted execution.

At `7aa7436b0` the [private publication exercise](../../design/authorized-stop-retry.md#private-publication-exercise)
adds exact readback after independent review found a same-inode change
could precede the first file stamp. The isolated runner requires 23
named outcomes including refusal of both rewritten records. Hosted
execution is pending. The public retry remains disabled.

## Hosted handoff evidence and joint publication on 27 December

At `8a47544dc` the five required checks passed. The [unit job](https://github.com/Shapehost/shapebox/actions/runs/52052874436/job/160947824002)
ran the upgrade handoff checks for target and restored services.
The [inventory job](https://github.com/Shapehost/shapebox/actions/runs/52052874386/job/160947821070)
passed all six paired HTTP publication cases, including short response,
write, flush and cancellation failures. Installed upgrade and teardown
acceptance remain open.

At `d849acb74` the [isolated job](https://github.com/Shapehost/shapebox/actions/runs/52054116836/job/160951778711)
passed six PostgreSQL stop approval scenarios, including both commit
acknowledgement faults. The new [publication scenario](../../design/authorized-stop-retry.md#private-publication-exercise)
at `d154bf386` adds a fresh stop grant, exact lifecycle replay and
descriptor checks. It awaits execution and retains database reservations.

At `af2357c88` the [retained review](../../design/retained-teardown-chain.md#reading-a-retained-prefix-under-lock)
checks local continuity between disclosures. At `3b18007ec` the
[offline release check](../../runbooks/release-n-format4.md#recheck-offline)
requires both pinned digest maps before either verifier. Both await
hosted regression results. Original installation records, signing key
custody and independent backup verification remain outstanding.

## Stop completion and upgrade timing on 27 December

The [documentation job](https://github.com/Shapehost/shapebox/actions/runs/52058416467/job/160965546647)
at `b954882a1` found four live node client references pointing to blank
lines. The replacement heads for #1573 through #1577 cite the CA reads,
trust checks, enrollment issuer selection and SAN comparison. Hosted
rechecks are pending.

At `7b7ea64d8` seven more private publication cases cover stale session,
lost flock, displaced journals and equal-byte replacements. Refusal after
an injected unlock cannot restore the lock. At `9617681a4` the isolated
child checks shutdown provenance with the inventory reader. At `2fa0a1edf`
the [completed scenario](../../design/authorized-stop-retry.md#private-publication-exercise)
adds original running admission, terminal submission and receipt replay.
At `84bc8a033` the upgrade parent refuses a missing wait observation or
completion beyond it. These cases await hosted execution. Full reboot
inventory, installed interruption and upgrade continuity remain open.

## Hosted checks and acceptance scope on 27 December

The five required checks passed at `7dc251a2c` and `d849acb74`.
The [first unit job](https://github.com/Shapehost/shapebox/actions/runs/52054115061/job/160951774653)
passed the HTTP API package. Its summary gives no individual browser
result. The [second unit job](https://github.com/Shapehost/shapebox/actions/runs/52054116857/job/160951781394)
passed the parent lease downgrade case alongside success, blocked child,
post-wait and wrong-reply cases. These are isolated service tests.

At `29f6f00ca` M0-04 and M2-04 reference the same [Amsterdam receipt](../../reports/android-qualification-2026-12-26.md#accepted-linux-smoke-receipt).
It verified Linux smoke and cleanup only. M6-04 refuses four historical
signed durable hashes. Re-signing changes the digest, so review fresh
source and build receipts before accepting a new sample. The archived
ARM-only control retains its previous scope.

At `7f4cb8b37` only a pass with all probes deferred for byte retry can
request collection while pending work remains. It examines at most three
pending uploads. A mixed pass returns immediately. The full journal case
combines cancellation refusal with another project's collection.
The multipart sweep still requires an idle poll. Hosted tests are pending.
Installed fairness and independent provider evidence remain outstanding.

At `a757bf9b6` deferred passes use a 15-second work budget and retain
the normal one-minute reporting reserve. Tests require both the deadline
and a combined collection error with the original refusals. These tests
await CI. No latency guarantee follows from context deadlines. The SNP-01
reference now points to paged assembly. Its status and severity are unchanged.

## Android durable writes and retained review on 27 December

At `d849acb74` GitHub recorded 22 successful checks and skipped the
infrastructure pilot. The [replacement unit job](https://github.com/Shapehost/shapebox/actions/runs/52054113762/job/160951791272)
also passed at `35cedfcc7`.

At `e7dfddf81` one decoded failure from the expected package ends the
durable assertion. At `de0537f7d` both apps preserve failed writes in
process memory and saved activity state. The [hosted job](../../../scripts/ci/android-durable-models.sh)
at `efad288cd` exercises both JVM models and compiles the activities.
M6-04 still requires rebuilt samples and device evidence, including
cold reads. Unsaved failures can be lost when the process dies.

At `c14640d09` the release driver checks the reviewed launcher pin.
The locked teardown review also refuses cancellation during DATA
validation before the second disclosure or final return. The two
local cancellation cases use synthetic disclosures. Hosted execution
is pending. Neither change authorizes installation or marker removal.

## Durable record integrity on 27 December

At `dd08e1a77` release runs selecting M6-04 require the Kotlin and JNI
packages as durable apps before reading credentials. Ordinary development
runs may still select one app. The supported set remains an owner decision.

At `177e4c983` and `8b3fffbfc` the fixtures distinguish a missing
directory from a damaged installation. A leftover temporary record
invalidates a previously readable generation. Both apps preserve read
failures across activity recreation and require exclusive temporary file
creation. JNI also checks the previous generation before replacing it.
The [hosted job](../../../scripts/ci/android-durable-models.sh) now includes
a two-process Linux JNI exercise. Results are pending. It cannot verify
Android filesystem behavior, concurrent pathname changes, power loss
or the installed fork and resume sequence. L15 remains held.

## Release checks and stage confirmation on 27 December

At `8a47544dc` the [isolated job](https://github.com/Shapehost/shapebox/actions/runs/52052874436/job/160947823886)
passed both pipe probes, four parent cases and the matching source,
source mismatch and node restart transport cases. It predates the
overlap case. At `b25c5238f` both observers check the peer and source
again after the protected callback and check installed state after the
source returns. The client also checks for lost supervision or a failed
second request during confirmation. At `f8e233ba9` a second begin in
the callback must fail both requests with only one packet sent.

At `fc43992d3` the host verifier must have safe execution permissions
before use or transfer. At `78d22b10d` verification and extraction
require the exact wrong-version diagnostic. Extra errors invalidate
the negative control. Keep other writers excluded. Production signing,
custody and installed upgrade continuity remain open.

At `b9a3b3fb5` live and replayed Android reports reject collection
before verification finishes. Fixtures cover the lower bound and two
nanoseconds early for two and 100 cycles. At `39698d47f` the driver
refuses ambiguous configuration fields and readiness timeout overflow.
All new tests await hosted execution. M0-10 still requires 100 installed
cycles after a successful pilot.

At `53ce4d970` the release driver checks the launcher after both offline
receipts and before credentials. The hosted fixture has a synthetic
launcher. A development control must reach the empty credential input.
The same input in release mode must stop at the launcher check when
both receipts agree. The revision and qualification refusals remain
separate. Hosted confirmation and use of the reviewed APK are pending.

## Linux staging and checkpoint evidence on 27 December

At `8a7f71bb3` the [boot harness](../../../scripts/lab/boot_smoke.py)
keeps the manifest kernel digest and the generated configuration digest
through disk preparation. A changed file cannot become its own reference
at first measurement. At `2df079a42` disk readback requires the exact
marker and newline on stdout and only the debugfs banner on stderr. A
thread list must be present for the seccomp check. M0-02 still requires
a dedicated repeat.

At `9230b9a14` the [XFS reader](../../../scripts/lab/checkpoint_xfs_writes.py)
rejects conflicting copy records, impossible statfs counters and partial
pass lines. The historical log still lacks individual write timings.
M0-05 requires installed workload and independent hardware measurements.

At `35df28605` disk and network replay reject a replacement VMM that
predates its source on the same host boot. At `51ab5e9b3` and `452c216c4`
the [live observer](../../../scripts/lab/managed_checkpoint_fixture.py)
requires root-owned single-link backing files before and after collection.
Both readers check for separate memory and state identities. Historical
metadata cannot establish ownership or link count. Regenerate the staged
source inventory at the selected revision. M0-09 still needs witnessed
network and independent host evidence. Static review covered the changes.
Hosted regression tests are pending.

### 27 December · Snapshot and stop verification

At `d849acb74` the [HTTP job](https://github.com/Shapehost/shapebox/actions/runs/52054116857/job/160951781214)
passed Linux and Android fork admission. The [restore job](https://github.com/Shapehost/shapebox/actions/runs/52054116901/job/160951780176)
passed the control, missing store and integrity mismatch cases before
release, terminal cleanup through abort and the fifth counted failure
for both typed failure classes. These PostgreSQL fixtures leave the
[two-host exercise](../../runbooks/lw18-two-host-lab.md) open. M4-02
still requires an independent target with the source off.

Through `03091bd79` the same-host fixtures compare synced markers on
distinct disks, check early and tenant identity against the original
restore command and require the verified publication digest for a
managed restore or import abort. Cancellation replays must retain the
same source, backend, operation and cleanup debt. Static review covered
the fixture changes. Hosted tests and installed runs remain pending.
M4-03 and M4-04 remain open.

The [source guard](https://github.com/Shapehost/shapebox/actions/runs/52061093802/job/160974049350)
caught a missing directory sync after reading back stop records. At
`6c0589f7b` the publisher syncs the journal directory before rechecking
names. The joint test requires retained ownership on either readback
sync failure. The replacement guard job 160987540360
was queued at review time.

### 27 December · Publication and Android acceptance

Through `5dea6102f` the [provider fixture](../../runbooks/object-store-provider-acceptance.md#verify-stored-objects)
checks referenced stored bytes on both disks and distinguishes missing
objects from digest mismatches. Incomplete HTTP reads invalidate the
observation. The managed publication fixture also compares both SQL
reservations with the admitted operation and checks backend identity on
replay. M4-02 still needs independent storage, source power evidence,
actual refusal and successful boot after repair.

For M6-03 the Android driver checks the fork hostname digest against
the admitted machine. The observer checks machine ID syntax and verifies
distinct directories for Android data, runtime, Docker, containerd and
import on the data disk. Regenerate the staged driver and observer
inventory together before use. Static review covered the changes.
Hosted tests and installed source and fork measurements remain open.

### 27 December · Independent observations and runtime continuity

At `0344da993` the [isolated Linux job](https://github.com/Shapehost/shapebox/actions/runs/52058415928/job/160965617256)
passed the qualified and locked HTTPS inventory cases. The
[restore job](https://github.com/Shapehost/shapebox/actions/runs/52058415999/job/160965543112)
verified managed CLI recovery, authority replacement, fenced state and
six startup refusals. At `c8deb419c` the [Chromium job](https://github.com/Shapehost/shapebox/actions/runs/52058414646/job/160965539718)
passed the idle, OIDC, account recovery and snapshot recovery fixtures
with credential cleanup and no residual fixture schemas.

Subsequent changes through `26a35ba6c` require separate recipient
acknowledgements in the HTTPS fixture and check effective launch policy
in the upgrade observer. Android checkpoint review compares the runtime
from each resume with the following suspend and records both digests.
Static review covered all three changes. Hosted checks remain pending.
S04 still requires independent custody and the original installation
records. S08 still requires exclusive installed ownership. M0-10 still
requires a matched build and a successful two-cycle pilot before 100
managed cycles.

### 27 December · Stop journal readback and creation timing

The [isolated job](https://github.com/Shapehost/shapebox/actions/runs/52060982283/job/160973709583)
at `6b3a2faba` passed disk sync and six joint approval cases including
exit after the work directory sync. That run preceded publication.
Through `996e03a6c` two more cases exit after syncing the intent or
terminal entry. A fresh process in the same disposable container must
take the workspace lock and read the matching journal bytes. PostgreSQL
must retain the pending stop and all reservations across readback.
This checks process exit on tmpfs. Power loss, installed recovery and
public retry remain outside the fixture.

The launch path now checks cancellation during cgroup acquisition and
between limit writes. Linux tests use temporary limit files. The
[R8 procedure](../../runbooks/r8-fresh-install-drill.md) measures the
observed interval through deletion and the final resource sweep against
an independently supplied window. Hosted tests and installed proof for
LNX-24 and LNX-25 remain pending.

The [documentation check](https://github.com/Shapehost/shapebox/actions/runs/52065338157/job/160987540643)
found a stale network witness citation. The four affected branches
now cite the tracked empty-file policy. Provider and Android citations
were also checked against their current source locations. No finding
changed severity or disposition.

### Soak PID and latency evidence on 27 December

S35 and S34 reviewed two ways a [soak report](../../runbooks/soak.md)
could understate risk. At `2b60c0a6d` a missing final helper PID reading
cannot stand in for zero on an identified node. Single and combined
fixtures cover missing observations and invalid input. At `39989486e`
a rank in the infinite bucket carries an explicit overflow flag.
At `6f4353b95` and `55e3b8bc0` the report checks retained histogram
endpoints, including the elapsed sum against the bucket deltas.
A reset between endpoints can remain invisible. Hosted tests are pending.
OPS-01 and OPS-02 still require measured reference capacity, the reviewed
smoke and an uninterrupted installed soak with drain evidence.

### Recovery receipts and hosted Linux results on 27 December

At `aa62bbbf6` the [scheduler](../../runbooks/control-plane-backup-schedule.md)
checks the previous hook result before retaining a success timestamp.
The [LW12a procedure](../../runbooks/control-plane-dr-drill.md) remains
on hold. At `bd1bea738` the evaluator checks the eight ordered restore
stages against the receipt and outer wall clock. At `0aa83be7d` and
`1408473b9` both custody paths require the selected manifest digest.
The off-host path reads one direct CLI document. A public identity
and matching digest alone cannot establish independent custody.
Hosted tests pending. No installed RPO or RTO measurement was taken.

At `6c0589f7b` the [Linux inventory job](https://github.com/Shapehost/shapebox/actions/runs/52065335588/job/160987613467)
passed all eight joint stop approval cases including `completed`, both
`intent_readback` and `terminal_readback` in the publication test, and
`TestLaunchWorkspaceCancellation`. This predates the new process reopen
and cgroup limit cases. L04 still needs installed interruption evidence.
The [format, vet and documentation job](https://github.com/Shapehost/shapebox/actions/runs/52060980813/job/160973733793)
passed at `023e6d94b`.

## Release provenance and recovery guidance on 27 December

The [first](https://github.com/Shapehost/shapebox/actions/runs/52060982366/job/160973705602)
and [second](https://github.com/Shapehost/shapebox/actions/runs/52060982366/job/160973705987)
Linux AMD64 jobs built the CI merge `726253673abfc189ffe304f11b365ba72135e204`
for head `6b3a2faba`. Each checked 18 files, all three receipts, five
binaries, 24 Go modules, 28 attributions, four browser licences and 63
vendor payloads. The [comparison](https://github.com/Shapehost/shapebox/actions/runs/52060982366/job/160978906713)
required distinct disposable publishers and matching payloads.

| Payload | SHA-256 |
| --- | --- |
| Archive (59,712,499 bytes) | `a2d90bb96407387a55178cebdd159bf204cb37a806b92668930b0eb614dd61ce` |
| Companion | `2f423231289e85c7d6232ab06ac54e32878c270d7c38b73e9a8c0f58114744e4` |

These builds predate the [producer checks](../../signed-release-archives.md)
in `0b8039418` and `0cbcf22ec`. The noVNC release, patch identity and
exact file names are now checked before generating the browser inventory.
The shipped RFB file hash matches both entries in the provenance record.
Independent static review passed. Hosted regression tests remain pending.
Production custody, signing and installed lifecycle evidence remain open.

At `adf3615e7` the [operator guide](../../operator/backup-restore.md)
distinguishes the backup manifest from the startup receipt and historical
release floor. Installed artifact verification cost still needs measurement.
The [documentation job](https://github.com/Shapehost/shapebox/actions/runs/52067408847/job/160994142463)
passed at `f7feab4ed` after the citation correction.

## Machine acknowledgement and dashboard state on 27 December

S42 extended the [creation crash test](../../reports/m2-create-crash-2026-12-16.md#post-acknowledgement-extension-on-27-december)
through a third kill and mTLS acknowledgement replay. At `994a5c130`
and `c373a6b16` the CLI checks direct reads and watch snapshots with
the same decoder. At `917ae88c4` the dashboard rejects ambiguous
operation fields and requires a current running observation for Android
actions. A stopped guest can have a current observation. Verify that
the applications panel closes and that explicit stop and reservation
information remain available. Hosted tests are pending. L04 and L18
still require installed cleanup and two-host scheduling.

The CI results for [49d6beb16](https://github.com/Shapehost/shapebox/actions/runs/52058415828),
[56d174615](https://github.com/Shapehost/shapebox/actions/runs/52058416421)
and [023e6d94b](https://github.com/Shapehost/shapebox/actions/runs/52060980813)
each showed 22 successful checks including formatting, vet and docscheck.
CI infrastructure acceptance was skipped on each revision.

## Scheduling and start authority on 27 December

S14 removed false pool exhaustion and closed a stale pending-state check
during a start grant. The [PostgreSQL acceptance cases](../../scheduling-capacity-evidence.md#large-pools-and-concurrent-start-grants-on-27-december)
await hosted execution. The approved hourly host was unavailable in all
six checked zones. No installed roles or release gates changed.

## Restart reservations and cleanup on 27 December

S13 added [restart and cleanup checks](../../reports/m2-lifecycle-review-2026-12-14.md#restart-and-cleanup-authority-on-27-december)
and [late launch handling](../../reports/launch-cancellation-2026-12-16.md#final-inspection-and-restart-handoff-on-27-december).
Independent source review covered lock order, overlap expiry, interrupted
staging and cleanup ownership. Hosted execution is pending. M2-03 and
LNX-25 remain open for installed work.

## Network limits and observer identity on 27 December

At `fa2b1cdc8` the [runtime receipt checks](../../../internal/hostruntime/network_receipt_limits_test.go)
bind reported limits to the effective profile. Previously a complete but
different limit set could pass. Live Linux probes require all five values.
Historical evidence may omit limits only for shapes without explicit
network settings. At `84f613dd5` the control plane checks limits during
[placement and grant issuance](../../../internal/machines/network_integration_test.go)
and checkpoint rebind review. A session must still refuse an allow retry.
The named host and PostgreSQL cases at `9a7bb8090` await hosted execution.

The [format 4 observer](../../runbooks/lw-format4-observer-pins.md) at
`9aca0cf32` adds link and limit checks with synthetic fixtures. It remains
on hold. Acceptance still needs measured per-guest enforcement, the
second tenant and cleanup under L06. N2 and L18 are unchanged.

The [source guard job](https://github.com/Shapehost/shapebox/actions/runs/52065335673/job/160987540360)
at `6c0589f7b` passed the journal path guards and their negative cases.
The [restore job](https://github.com/Shapehost/shapebox/actions/runs/52067409506/job/160994228308)
at `f7feab4ed` received HTTP 502 during image acquisition. Its rerun is
pending. At `865317d86` the managed recovery script bounds retries to the
pinned downloads before creating any fixture.

### 27 December 2026 · Restore retries and owner review

[M4-02](../../reports/m4-recovery-2026-12-16.md) adds manifest, failure
history and settlement checks. The [operator hold](../../operator/checkpoint-damage.md#fence)
at `49aad05e7` keeps a damaged ownership journal separate from D7 across
later diagnoses. No disposal or record changes are authorized. Hosted
regressions are pending. The [seven review questions](human-review.md#start-here)
prepare SEC-01. No review verdict, release or lab change follows.

### 27 December 2026 · Capacity reports and checkpoint history

SNP-14 at `b890a56f1` adds a [node-reported HTTP 507 count](../../runbooks/alerts.md#object-store-capacity-during-publication)
to the admin inventory. No provider text or object identifier is added.
At `f39a57998` and `68ec6f67d` the fixtures cover invalid values, the
16 KiB request boundary, older workers, authenticated delivery and access
after administrator demotion. The [named tests passed](../../reports/g2-integration-delta-2026-12-27.md#storage-refusal-evidence) at test merge `ad5c645`. Ambiguous responses
and an independent qualified provider remain open.

CKP-10 at `c8e4799cb` exercises a one-row admin page after later D1 and D4
observations. The original journal damage must still block recovery and
remain visible to the operator. Tenant access must fail. This check grants
no authority to alter records. The [named PostgreSQL step](https://github.com/Shapehost/shapebox/actions/runs/52084377929/job/161048346550)
passed on 27 December at 09:44 UTC for `4acf6415e`. It required a pass
for `TestCheckpointDamageJournalHoldSurvivesLaterDiagnoses`.

### 27 December 2026 · Android interruption and service policy

M0-10 at `f90458c19` stops before relaunch on a repeated cold boot ID.
After resume, a failed readiness, exposure or clock observation stops
the cycle before new input and predecessor collection. The fixture at
`1e0c45f54` checks the second cycle. Separate simulations replay earlier
observations at cycle 100. At `dbd8ed901` the [cleanup review](../../runbooks/android-managed-acceptance.md#verifying-source-deletion)
requires the entire ordered set of checkpoint IDs and verified manifests.
At `2dd10d12e` CI requires cases covering reversed creation order, partial
cleanup and extra or substituted records. Independent static review passed.
Hosted execution is pending. No candidate changed and neither the two
installed cycles nor the subsequent 100 have been demonstrated.

S08 at `e184ba3c3` checks the [effective launch policy](../../design/upgrade-interruption-review.md#effective-launch-policy-on-27-december)
for both services. The temporary Linux units and refusal cases await CI.
Installed control, revocation behavior and rollback remain open.

The [Python rerun](https://github.com/Shapehost/shapebox/actions/runs/52065334933/job/161020830448)
at `cec5e830d` is queued after the pinned qualification fixture reported
94 seconds against a 95 to 99 second expectation. The separate Bash 3.2
expectation is macOS-specific. The
[restore rerun](https://github.com/Shapehost/shapebox/actions/runs/52067409506/job/161010633591)
at `f7feab4ed` is also queued. Neither result is counted as a pass.

### 27 December 2026 · Shared soak observations and revocation policy

OPS-01 at `685b581dc` rejects a scrape starting one nanosecond before the
latest request in a preceding batch. At `68e8e8b54` a truncated final
batch fails even if another tenant has the missing target. At `bda748069`
the [optional pressure check](../../runbooks/soak.md#storage-pressure-command-frequency)
measures command completion gaps within shared workload time and checks
for conflicting snapshot claims. The regressions use synthetic clocks.
An uninterrupted 72-hour run, storage measurements and independent
review of actual load remain open.

S08 at `def951c5e` verifies effective success, restart prevention and
forced restart sets. The [systemd v255 formatter](https://github.com/systemd/systemd/blob/v255/src/systemctl/systemctl-show.c#L1210-L1250)
prints numeric statuses and includes empty sets with `--all`. Hosted
execution of the temporary unit checks and the soak regressions remains
pending. No installed takeover or revocation is claimed.

### 27 December 2026 · Hosted provider and Android verification

At `61de684acedbe50e85f4a372c9060a6baa751ef1` the
[Python suite](https://github.com/Shapehost/shapebox/actions/runs/52067409519/job/160994146955)
passed 55 LW9 lab tooling tests, 39 Android acceptance observer tests
and five Android observer inventory tests with zero skips in those files.
The [unit job](https://github.com/Shapehost/shapebox/actions/runs/52067409519/job/160994146848)
passed the Android acceptance package, the named fork operation binding
test and all seven Python observer exposure cases. This revision includes
`b9a3b3fb5` and `39698d47f`. It predates the new pilot stop and complete
cleanup checks. Independent provider readback, installed fork behavior
and the 100-cycle run remain unverified.

### 27 December 2026 · Recovery targets and browser controls

At `1ab92358d` both `./internal/soak` and `./cmd/soak-harness` passed
locally under Go 1.27.3 with `-count=1 -p 1 -timeout 3m`. These package
tests leave the 72-hour workload open.

The [integration job](https://github.com/Shapehost/shapebox/actions/runs/52071749235/job/161007950117)
at `1d2020cf3` failed both citation tests. The restore references now
point to the scoped lookup, inserts and audit commit. The [replacement integration job](https://github.com/Shapehost/shapebox/actions/runs/52084378328/job/161048347607)
for `d99335d9f` tested merge `9e4c348` and passed the docscheck package in 82.468 seconds.

S32 at `72874ed4e` checks the driver and client targets before backup
or recovery. CI requires the connection identity test and each refusal
case to pass. S20 at `d8d25b4c2` requires a matching owner generation
and transport opening result for masked HTTP and WebSocket denials.
Hosted checks, installed recovery and installed revocation remain open.

### 27 December 2026 · Observer age check

The [Python job](https://github.com/Shapehost/shapebox/actions/runs/52068584043/job/160997903209)
at `b97ce7b1b` measured 94 seconds on both attempts. The pinned fixture
replaces the fractional second with `.123456789`, which can advance the
timestamp and leave the measured age below the 95-second minimum.
At `07d908919` the CI launcher delays just that test when setup would
start near a second boundary. Scheduling can still delay setup further.
Hosted confirmation is pending. No installed qualification is inferred.

### 27 December 2026 · Android deadlines and stop publication coverage

S31 at `90b1f6fc3` bounds all seven polling callbacks and checks the
deadline after each read. A ready reply at the deadline used to pass.
At `37742ba15` the separate M6-04 loop rejects cancellation, late return
and exact-deadline confirmation before it records a swipe window.
The simulated clock cases await hosted execution. The retained Android
pair still needs replacement for installed credit. The guest at
`24de56d5d` predates the listener validation at `84046d5c2`, explicit
Docker publication policy at `d9cbad015` and inspection limits at
`6aad68fa7`. Rebuild from one reviewed revision and verify the same
guest executable for startup and readiness before the two-cycle pilot.

The [hostruntime job](https://github.com/Shapehost/shapebox/actions/runs/52065336443/job/160987619491)
passed at `57c27ba7f` without a named `TestStopVerificationPublish`
pass. The same publication source is present at `d456c7198`. At
`ee032f89a` CI requires the expanded fixture, including intent and
terminal readback errors and each write barrier. Execution is pending.
Fixture success alone cannot establish installed shutdown safety.

### 27 December 2026 · Acknowledgement replay and measurement integrity

S42 verified the [fourth control plane](../../reports/m2-create-crash-2026-12-16.md#post-acknowledgement-extension-on-27-december)
at `b293b6278` on hosted Linux with PostgreSQL. Replaying a receipt
did not execute a command. Installed machine cleanup remains open.

S34 at `0f93a5652` checks the terminal session, epoch and text frame
on every reply. At `eea777f50` the desktop reviewer bounds traffic
by the number and size of Raw rectangles and the client test exercises
a failed receipt write. At `1fc6f3cb5` the boot receipt hashes the bytes
it parsed even if the profile path changes during input validation.
Hosted verification and dedicated host measurements remain open.

### 27 December 2026 · Hosted recovery and earlier Python fixtures

At `f7feab4ed` the [separate-cluster job](https://github.com/Shapehost/shapebox/actions/runs/52067409506/job/161010633591)
passed scheduled fenced disk recovery, disaster recovery and publication
restore from disposable S3. The managed CLI drill confirmed HTTPS health,
database readiness, authority replacement, fenced state, six startup
refusals and cleanup of its containers, network and volumes. This covers
the probe introduced at `ca0e56e12`. It predates the new custody parser
at `1408473b9` and does not establish installed recovery.

At `cec5e830d` the [Python rerun](https://github.com/Shapehost/shapebox/actions/runs/52065334933/job/161020830448)
reported 39 boot timing tests, 62 LW12 payload tests and three LW12 pin
tests with no skips or listed failures in those files. The 104 observer
tests included one listed shell-version failure on Linux. This run
predates the boot profile changes at `1fc6f3cb5`.

### 27 December 2026 · Joint Linux campaign review

At `f7feab4ed` the [Python job](https://github.com/Shapehost/shapebox/actions/runs/52067408847/job/160994142760)
passed 95 tests across seven files with zero skips and no listed failures.
These covered boot staging (23), disk progress (14), historical collection
(13), network cycle counts (21), witness control (8), XFS measurements
(5) and the managed checkpoint fixture (11). The historical fixture
rejected backing aliases and foreign ownership. The results do not
establish ownership on a historical installed run.

At `f11cff9e0` joint replay checks both copies of the resume identity
against the observed assignment, epoch and generation. Machine and node
placement must stay consistent through cleanup. Both two-cycle and
100-cycle synthetic reports exercise the checks. At `d5323c748` the
isolated Linux job also requires the root-owned disk and network bundle
fixtures without skips. Hosted execution remains pending. Regenerate
the source inventory before staging. L08N and independent host proof
remain open.

The [unit job](https://github.com/Shapehost/shapebox/actions/runs/52071094686/job/161005879458)
at `b293b6278` exposed a missing Android operation status and changed
release fixture hashes after the noVNC metadata update. At `151a7b6c8`
and `fcb116b55` the release test compares both measured hashes and the
Android fixture supplies the pending admission status. The production
decoder and browser provenance checks remain unchanged. The
[replacement unit job](https://github.com/Shapehost/shapebox/actions/runs/52080083255/job/161034528495)
on test merge `abcbb84ed` passed both affected packages. Its package
summaries do not identify each individual test.

The [PostgreSQL machines job](https://github.com/Shapehost/shapebox/actions/runs/52080083255/job/161034528399)
on that same merge passed `TestTeardownApprovalSessions`,
`TestCheckpointDamageFenceRequiresSourceExitedRevisionOne` and
`TestUpgradeOperatorFlow` by name. The full machines suite passed in
2,350.464 seconds. The PR head `fcb116b55` had 23 successful checks
and one skipped infrastructure pilot. This precedes the journal hold
history test and supplies no installed teardown or upgrade evidence.

### 27 December 2026 · Publication import and retention

At `b46d9235b` the [hosted Python job](https://github.com/Shapehost/shapebox/actions/runs/52067411069/job/160994149523)
passed seven import abort tests and eleven publication restore tests
without skips. These tests cover the release binding at `03091bd79`.
They predate the following changes.

- S23 at `0cd51a080` and `4ff68e3d4` compares the prepared import
  record with the inbox command and its digest, then rechecks the
  original bytes after a cold restart.
- S23 at `17d08d554` and `24e8ff160` requires the frozen command,
  requested abort replay, ordered drain and release, and a matching
  removal receipt. A FIFO cannot block the import record open while
  the node is suspended.
- S24 at `c0ac71b56` rejects a replacement operation while polling
  R1 and a disappearing or changed collection start. The
  [driver pins](../../runbooks/object-store-provider-acceptance.md#pins-of-the-lw9-drivers)
  cover the revised source and tests.

Hosted regression checks remain pending. A local publication restore
cannot establish independent provider durability or a second host boot.

At `2d72ee5c6` the [unit job](https://github.com/Shapehost/shapebox/actions/runs/52069288589/job/161000133052)
passed the soak package in 13.604 seconds. That revision includes the
helper PID and latency checks through `55e3b8bc0`. It predates the
pressure gap checks. No installed latency or 72-hour result is claimed.

### 27 December 2026 · Release disclosures and Android inputs

At `30852e1c3` and `0ebf0b1c7` the source checker compares the entire
notice preamble, including Apache-2.0 for Shapebox and MPL-2.0 for the
modified noVNC source. The tests remove, replace and repeat each claim.
Independent inspection matched the producer and its two final newlines.

At `758e089a5` the hosted comparison uses the verified
`aa529424173d9920a8e1d1ab8989f1d0b34eedb6` Go sources as overlays.
The previous producer must reproduce the original golden values, then
the new values with the reviewed 1.7.0 fixture. The current producer
must reproduce those same new values without overlays. This check is
specific to the migration review branch. Both hosted comparisons passed.

At `fe6e8037d` the disposable rehearsal checks the final staged
observer and records [matching inputs](../../runbooks/android-managed-acceptance.md#commands).
The synthetic refusal probe provides no installed qualification.
Production signing, publication and both Android campaigns remain held.

For L06 the [revised network digest](../../reports/format4-lab-payloads-2026-12-15.md#l04-l06-and-l07-read-only-observer-candidates)
matched an independent reconstruction from the committed substitutions
and the value in job 161034496391. The three historical inputs and the
other two derived digests were unchanged. Job 161048342049 passed the export tests.

### 27 December 2026 · Route coverage and placement cancellation

At `26442a5ed` the HTTP API job requires four authorization tests,
five named subtests and both route summaries. Skips and known defects
fail this step. Compare the logged checkout revision with the candidate
before using these results in [owner review](human-review.md#start-here).
A hosted pass cannot supply the owner's verdict.

At `6bf8ce381` S09 compares the upstream archive URL and rejects
additional package checksums. The [migration replay](https://github.com/Shapehost/shapebox/actions/runs/52081989805/job/161040707293)
passed at `212e3bf9d` on its original review branch.

[Job 160994148380](https://github.com/Shapehost/shapebox/actions/runs/52067410501/job/160994148380)
at `613790a6d` returned a bad connection during the caller deadline
case. The test stopped before checking the retry budget and partial
admission. At `0b6322190` placement retains both causes when the
driver drops a connection after cancellation. A deterministic test
covers direct and wrapped connection errors, a live caller and a genuine
capacity refusal. The PostgreSQL timing and zero-row assertions remain
unchanged. Hosted regression results are pending.

### 27 December 2026 · Stop journal readback and restored cold starts

At `3c6522cbf` the [isolated Linux job](https://github.com/Shapehost/shapebox/actions/runs/52067968442/job/160995922010)
passed all ten joint approval cases. The log confirms a fresh helper
verified each journal after exit following intent and terminal publication.
Cgroup cancellation passed before setup and at the memory, CPU and PID
limits. These fixtures do not establish installed recovery.

At `d21864585` the [private stop method](../../design/authorized-stop-retry.md#private-publication-exercise)
rechecks ownership after both readback barriers. Six new cases change the
shutdown request, launch record or disk mode after a successful sync.
Both Linux runners require each named pass. Public retry stays disabled.

At `29d695484` and `955f5b8ef` local and publication restore fixtures
compare the restart admission, running machine and inbox command.
Generation two must have a fresh assignment and operation while retaining
the original disk owner and command digest. The qualified node generation
may change. Guest identity, boot and both marker checks still apply.
At `58d3fe414`, jobs `161081840884` and `161081843762` each passed
all six late shutdown, launch and disk changes. Python job `161081843897`
passed 13 publication restore tests including the restart binding.
The [independent restore](../../runbooks/lw18-two-host-lab.md#m4-02-installed-restore-evidence)
requires separate source power and target evidence.

### 27 December 2026 · Independent store refusals and placement checks

At `fce6ddd45`, `f039ac81b` and `d7df93342` the [LW9 readers](../../runbooks/object-store-provider-acceptance.md#verify-stored-objects)
require typed missing-object responses and unambiguous GET framing.
The interruption driver checks absence again while frozen and disarms
the verification timer before signal delivery or thaw. Fake service
cases include a missing bucket, conflicting object identity, a delayed
probe and an ambiguous response after freeze. No live fault was injected.
The [driver hashes](../../runbooks/object-store-provider-acceptance.md#pins-of-the-lw9-drivers)
cover both clients and their tests. At `c542e1eba`, Python job
`161081838960` passed all 62 LW9 tests with no skips, including the
ambiguous and stalled frozen reads. Live provider evidence remains open.

[Job 161034499804](https://github.com/Shapehost/shapebox/actions/runs/52080081515/job/161034499804)
expected the former inline placement loop.
[Job 161039720985](https://github.com/Shapehost/shapebox/actions/runs/52081673508/job/161039720985)
also identified the moved administrator read. The guard at `d99335d9f`
checks the Ready generation in both callers and the locked result in
the shared selector. At `4acf6415e` audit coverage follows the paged
operator read. These checks leave the damaged journal hold intact.
The updated [release replay](https://github.com/Shapehost/shapebox/actions/runs/52084379051/job/161048342347)
passed on `8dbc727fa`. All three invocations of
`TestBuildWithoutCompatIsByteIdenticalToPreU1` passed. The job verified
the relocated 19-file release, refused an extra file and rejected a
wrong guest agent digest in the offline ext4 fixture. The later migration
overlay has its own replay. The [replacement unit run](https://github.com/Shapehost/shapebox/actions/runs/52084377017/job/161048433870)
on `58344e911` passed the machines and audit packages. This revision
precedes the paged operator read guard.

### 27 December 2026 · Snapshot capture and restart evidence

At `2a2c71051` the [paired fixture](../../runbooks/lw18-two-host-lab.md#m4-02-installed-restore-evidence)
uses one fresh challenge per run. Previously a coherent marker pair
from an earlier run could match. At `593659945` the fixture checks
shutdown identity, manifest digests, local records and catalog replay.
At `50e245ab2` the restarted source must still contain the original
marker pair and queue before divergence. CI requires four marker tests
and a two-image ext4 queue round trip. The Go and Python comparison
at `2c6f32805` includes twelve altered captures. Hosted results are
pending. No independent boot or source power interval was observed.

[Unit job 161034528495](https://github.com/Shapehost/shapebox/actions/runs/52080083255/job/161034528495)
passed both `internal/androidacceptance` and `internal/releasebuild`
at `fcb116b55`. The historical archive replay remains a separate check.

### 27 December 2026 · Queue integrity and hosted results

At `45e40f0b1` the paired guest syncs both records and their
directories. It checks paths, link counts and device assignments
before rewriting existing files. The host compares the expected
digests of the fixed upload and index. The former checksum command
could follow an entry supplied by a restored index. At `35bbf1023`
Linux CI requires rejection of a changed index, mixed generations
and linked files. The ext4 test extracts both trees onto one filesystem.
It cannot prove distinct live mounts or exclude concurrent path changes.
Hosted results remain pending.

[Python attempt two](https://github.com/Shapehost/shapebox/actions/runs/52068584043/job/161041061173)
at `b97ce7b1b` passed with no file retries. The runner reported 4,008
tests, 93 skips and 11 listed failures. The observer file ran 104 tests
with one listed failure. This rerun predates the scheduling change.
[Machine integration](https://github.com/Shapehost/shapebox/actions/runs/52069931224/job/161002192649)
at `aa5294241` passed the PostgreSQL suite in 1,981.953 seconds.

The 50 milestone IDs match the baseline at `5840dc061`. Restored
the original tracker lines for M2-03, M4-02, M7-03 and M7-05 after
batch numbers replaced them. M6-02 keeps the revised native RFB
acceptance text. No task or gate changed state.

### 27 December 2026 · Late registry records and Android cycle timing

The [fresh installer](../../../internal/serviceinstall/apply.go)
previously checked emptiness during planning and only directory
identity during apply. A journal could appear at the same inode.
At `78df489bf` the installer rechecks the protected directories and
reads at most one registry name before creating the install journal,
before optional enablement and before starting the helper. An occupied
registry requires recovery. Preserve any intent and records. An existing
installation may replay with its own records. The checks cannot exclude
a concurrent writer after the last observation. At `55c7ce4a1` Linux
CI requires the directory and ordering cases. Installed recovery and
teardown authority remain open.

At `38ec632d2` and `8cf94c5e0` the [Android reviewer](../../../internal/androidacceptance/cycle_completion.go)
bounds each cycle using the adjacent assertions and the earliest
possible end of the prior cycle. The old run total could include time
after cleanup or count a gap twice. CI requires live and saved report
checks at two and 100 simulated cycles. Hosted results are pending.
No installed cycle was measured.

[Unit job 161034526098](https://github.com/Shapehost/shapebox/actions/runs/52080083776/job/161034526098)
at `151a7b6c8` passed `internal/releasebuild`. This does not cover the
separate historical archive replay.

### 27 December 2026 · Upgrade stop policy and recovery citations

At `5e49f280a` the [upgrade reviewer](../../design/upgrade-interruption-review.md#effective-launch-policy-on-27-december)
checks effective stop deadlines, final kill and exit behavior.
The temporary helper probe at `5c4d71a36` and `604c511bd` checks
service state and cgroup membership across stop. The stop command
has a 50-second budget within independent cleanup. CI requires the
activation and running policy refusals. Hosted checks remain pending.
This fixture does not establish exclusive service ownership or installed
rollback.

[Documentation job 161048339387](https://github.com/Shapehost/shapebox/actions/runs/52084376010/job/161048339387)
found three blank citation endpoints after the recovery procedure
expanded. At `20285bc8a` the design notes, verification report and
findings register point to the current instructions. The historical
revision citation is unchanged. The [replacement check](https://github.com/Shapehost/shapebox/actions/runs/52087109499/job/161057028341)
is pending. The [archive replay](https://github.com/Shapehost/shapebox/actions/runs/52087106809/job/161056991521)
at `913ce0672` passed. Both this run and `212e3bf9d` reported the
original archive prefix `cfcf6f40ab6d` and twice reproduced
`75bba3598cb8` with file digest prefix `48f7af1539ed`. Each log shows
three passes of `TestBuildWithoutCompatIsByteIdenticalToPreU1`.
These are fixture results. Production signing remains held.

### 27 December 2026 · Helper OOM policy and matched Android builds

At `ad7058392` and `2cf4ae711`, fresh completion and replay check
[the effective helper policy](../../ins-04-oom-capacity.md#oompolicycontinue-on-every-helper-unit-ins-37)
even when the optional memory limit is absent. Previously the verifier
returned early. Helper activation and running observations also require
`continue`. CI requires default and limited checks, including refusal
of stop, kill, missing and repeated properties. The hosted probe reads
the policy on a temporary helper. The installed LW7 drill remains open.

The [Linux rehearsal](https://github.com/Shapehost/shapebox/actions/runs/52080083398/job/161034498016)
on `fcb116b55157e78fc4c7b2703057068705384a6f` verified the guest agent
in an offline ext4 fixture, refused a wrong digest and rejected the
synthetic launcher before login. Its release record digest was
`34a2a3227c91c475193d81eb7b9834366751d228a9aa5622cff67ff2b984d0fb`.
The [two-runner comparison](https://github.com/Shapehost/shapebox/actions/runs/52080083273/job/161038713277)
tested merge `abcbb84edecc4d39bac3fb59971c28b5c2951321`. Its archive
digest was `fb1f6595667ece2a644d514875630317693874da309d0343231b73236195b31f`
and its companion digest was
`0f39603b9e3194bf9671ed6f4baa5760893611da295a07b9a4f793ef0da69b20`.

At `77bdaf497` the [Android driver](../../runbooks/android-managed-acceptance.md#commands)
requires the release compiler and trimmed paths in release mode.
The same-host rebuild comparison and the new helper checks await CI.
The earlier rehearsal cannot establish these results, installed
qualification or production signing custody.

### 27 December 2026 · Node revocation under systemd

The [earlier process observation](../../reports/s12-rotation-process-2026-12-15.md#revocation-timing-on-16-december)
measured exit 77 outside the service manager. At `99fe12d0d` and
`463e46fc3` the [hosted job](../../../.github/workflows/helper-activation.yml)
requires two explicit starts of a compiled agent with one disposable
state directory. Check both exit observations, marker retention and
request counts after each 30-second delay. The unit test separately
checks the rendered policy. Hosted results are pending. Keep R4 open.

A read-only check on 27 December confirmed the [branch rules](../../ci.md#enforcement-through-pr-1292)
on both targets. All four effective rules matched ruleset 29519131,
including the five strict Actions checks. Main remained at `5840dc061`
and the integration branch at `338161069`. Neither branch had advanced
since the last review. No bypass or rejected push was attempted.

### 27 December 2026 · Audit tables and running upgrade observations

At `d452d0049` the [audit reader](../../operator/audit.md#verifying-the-chain)
checks inheritance before accepting evidence. A child could contribute
rows outside the checked tables. `TestDetachedCheckpointsPostgreSQL`
adds a child to each table separately and requires both checkpoint and
retention review to refuse it. Removing the fixture child must restore
verification. Retention enforcement and hold review remain open.

At `671741cdd` a node exit during the final helper query invalidates
the [upgrade observation](../../design/upgrade-interruption-review.md).
At `f7cd2b8ae` the effective stop and restart signals must also match.
The [Linux job](../../../scripts/ci/service-lock-tests.sh) requires both
process exit cases, cancellation, a live pair and signal drift checks.
Hosted PostgreSQL, unit and service manager results are pending.
Installed ownership and restart exclusion remain unverified.

### 27 December 2026 · Recovery environment and Android probe evidence

The [restore drill](../../runbooks/disaster-recovery.md#source-isolation-in-the-disposable-drill)
previously inherited the seed environment and retained the source path.
At `b9eadce55` the restore shell refuses source and bucket variables.
The fake recovery process checks that the original path is absent and
the database password and URL are absent from its environment.
The managed restore and Python fixtures await hosted execution.

At `b3451d733` the [Android reviewer](../../../internal/androidacceptance/cycle_completion.go)
requires six previously unchecked APK observations. The live and archived
cases in `TestCheckpointObservationsMatchVerdict` cover omissions, duplicates,
mismatched package and digest, launch order and activity identity at two
and 100 cycles. Hosted execution remains pending. Neither length has been
verified on a newly qualified installation.

The [Python job](https://github.com/Shapehost/shapebox/actions/runs/52084376809/job/161048342049)
on `53036fb67` passed the six [observer comparison files](../../runbooks/lw-format4-observer-pins.md#recheck-before-any-publication)
with 33 tests, zero skips and no listed failures in those files. The full
job reported 4,014 tests, 93 skips and 11 listed failures. The offline
comparison grants no dispatch authority. [Machine integration](https://github.com/Shapehost/shapebox/actions/runs/52080083776/job/161034526077)
on `151a7b6c8` passed in 1,890.143 seconds.

### 27 December 2026 · Browser identity and checkpoint cadence

At `730fe7082` the [A1 and A2 observers](../../runbooks/m3-installed-fault-matrix.md)
check the document again after reading identity and membership responses.
Previously a service worker taking control during the last read could
go unnoticed. The fixtures cover late takeover and unexpected response
metadata, including a Chromium case with valid JSON sent as plain text.

At `dfc6f5f57` and `fe90f1146` the [soak report](../../runbooks/soak.md)
distinguishes a cycle in one runner's steady phase from a complete sequence
in the shared interval. Review found that sorting could hide backwards
timestamps. At `a619d10e0` the check rejects regressions before combining
worker results. Hosted Node, Chromium and Go checks remain pending.
BRW-16 needs installed isolation and revocation. OPS-01 still needs a
representative uninterrupted 72-hour run.

### 27 December 2026 · Register comparison and verification follow-up

The [eight-area comparison](../../reports/g2-integration-delta-2026-12-27.md#follow-up-through-41f41a2e1)
found three substantive register edits since `947a585cb`. The next
citation correction at `5f46872e9` points TST-140 at the fourth upload
poll and TST-004 at nil-safe display handling. The former references
included blank endpoints. It also corrects the A1 and A2 route references,
Android checks and soak measurements. No severity or status changed.

The [replacement unit job](https://github.com/Shapehost/shapebox/actions/runs/52084377423/job/161048365785)
for `a85062765` passed the audit and machines packages on test merge
`fca8eee`. That job predates the shared checkpoint cadence change.
At `6f1121c48` the hosted soak step requires named passes for
`TestSharedCheckpointCoverage` and `TestCheckpointGapOption`.
The updated checks await execution.

### 27 December 2026 · Journal hold during resume

CKP-10 at `7c35155c3` checks the entire checkpoint history before a
new resume grant or refusal probe and before accepting a late receipt.
The queue skips held resumes. The [operator guide](../../operator/checkpoint-damage.md#fence)
covers outstanding grants and read-only diagnosis. Hosted verification
of `TestCheckpointJournalHoldBlocksDelayedResume` is pending. No cold
launch, release of reservations or automated disposal is authorized.

The [unit failure](https://github.com/Shapehost/shapebox/actions/runs/52087106484/job/161056995856)
at `3ad5f765b` cited a blank fixture line. The correction at `b6285b1e2`
points R21 to the owner route read. Replacement CI is pending.

### 27 December 2026 · Retained checkpoint disk identity

CKP-10 at `8f789c888` and `bc1c585ca` checks the prepared boot, disk
sizes and jail identity during read-only diagnosis. Both matching files
stay open through the final name and metadata checks. Moving the original
disks into a replacement jail must invalidate both matches. A change to
the DATA group alone must invalidate DATA. Hosted Linux CI requires
named passes for all nine cases of `TestCheckpointDamageProbeSourcePair`.
Execution is pending. This observation grants no authority to clone,
launch, dispose of objects or clear a journal hold.

### 27 December 2026 · Damage fence identity and storage charges

The PostgreSQL ownership step passed on
[`d54eab332`](https://github.com/Shapehost/shapebox/actions/runs/52084377304/job/161048343319)
and [`4acf6415e`](https://github.com/Shapehost/shapebox/actions/runs/52084377929/job/161048346550).
It required `TestCheckpointDamageFenceRequiresSourceExitedRevisionOne`
and its claimed, advanced and missing cases. These runs precede the
following checks.

CKP-10 at `d32a324b0`, `c2d5321fa` and `7273caacd` binds each fence to
the locked resume and its assignment before grants, first completion
and changes to quota attribution. The [operator guide](../../operator/checkpoint-damage.md#fence)
explains how to handle mismatches. Hosted PostgreSQL verification of
`TestCheckpointDamageFenceStoredBinding` and
`TestCheckpointDamageFenceOperatorClassToPlatformAccount` is pending.
The first test changes the query projection without altering retained
records. It also checks a valid command for a different assignment, a
stale epoch and exact receipt replay. Cold restart remains open.

### 27 December 2026 · Restore history and disk preservation

The [PostgreSQL machines job](https://github.com/Shapehost/shapebox/actions/runs/52084377929/job/161048346550)
on test merge `ad5c645` passed the journal hold test, then failed
`TestPublicationRestoreFailureAfterUserAbort`. Migration 0112 protects
the restore aggregate referenced by the four recorded attempts. The
test tried to delete that aggregate. At `87ab41b83` the test checks all
four retained IDs and classes after a late report. A separate restore
starts with no prior failures and must retain no reports after abort.
Both named results await [replacement CI](https://github.com/Shapehost/shapebox/actions/runs/52094820891/job/161081836531).

CKP-10 at `b5e3f9730` and `90e547632` checks [disk preservation reports](../../operator/checkpoint-damage.md#checking-a-disk-preservation-report)
against the pinned manifest and validates stored fence summaries. Hosted
execution is pending for seven published-store cases at `dba165ce1` and
the PostgreSQL challenge and legacy fence case at `57ba50882`. A valid
report still requires a separate restart decision, fence verification,
source rehash and clone verification before launch. No launch or disposal
is enabled here.

### 27 December 2026 · Cold recovery disk allocation

CKP-10 at `e7d3ed352` and `3e393e6a0` tightens [disk verification](../../design/checkpoint-damaged-recovery.md#23-authentic-disk-pair)
on the existing abort-based path. The source pair stays open during
cloning. The targets must match the creation receipts and both live
directory paths must still name the verified objects. The late check
at `0b1d7a8c2` repeats the source check after writing the creation intent.

Hosted verification is pending for the normal clone, seven file and
directory replacements, three allocation changes and the DATA change
during intent sync at `3317f44f6`. The test copy fallback cannot prove
production reflink support. The installed partial preparation fixture
at `3ce8e3170` waits for the root allocation, checks the command and
inode, and refuses a late fault. Its offline checks and an installed
rehearsal remain separate. No installed run or damage-fenced launch
occurred. Both labs remain off.

### 27 December 2026 · Read-only damage recovery candidate

CKP-10 [S3 verification](../../design/checkpoint-damaged-recovery.md#9-s3-verification-before-launch)
at `d2bcbaa8f`, `8f5f4128b`, `5ee00140a` and `c25d2a8a7` requires
explicit process-loss acknowledgement, the durable fence, a unique current
capture and matching source exit evidence. Static review checked the exact
journal encoding. Hosted Linux verification remains pending for the
checkpoint pair, missing provenance, retained owner disks during an
incident and refusal after substitution. No launch, disposal, release
or installed acceptance follows from this check. Both labs remain off.

### 27 December 2026 · Current machine and reservation checks

CKP-10 at `1449baa3a` and `f9930c5da` constructs a proposal only for
the current damaged assignment, completed fence, matching suspend
receipt and retained reservation shape on the same host boot. The
transaction checks revocation and locks the accounting rows. It issues
no grant, changes no reservation and exposes no tenant action.

Static review covered the lock order and receipt fixture. Hosted
PostgreSQL verification at `dc5675d52` is pending for D4 owner disks,
D6 checkpoint disks, stale receipts, missing acknowledgement, wrong
pair and a later deletion request. Incident admission, capacity checks
and a launch through verified descriptors remain open.

### 27 December 2026 · Incident maintenance history

CKP-10 Q5 at `85a0cc2d7` and `54cec7e91` records the [incident cordon](../../operator/upgrade.md#checkpoint-incident-cordons-0113)
with the completed fence. The check at `ca9687586` rejects a drain or
later cordon and requires the original owner pair during the incident.
The historical 0096 assertion at `38bc7558c` runs before upgrading.
Hosted upgrade, guard and machine tests remain pending. No schema was
applied to an installation. No launch, general maintenance exception,
release or removal of retained data is authorized.

### 27 December 2026 · Cloning after the allocation receipt

CKP-10 at `1767ac182` checks the pinned source and the named empty
allocation again after the creation receipt sync. The [clone checks](../../design/checkpoint-damaged-recovery.md#23-authentic-disk-pair)
at `82a8ddfff` require interrupted DATA creation to stop after one root
clone. Fixtures at `68ae6f8e6` and `cea01697f` exercise owner and
checkpoint pairs under the lifecycle lock in disposable directories.
Only the tests supply a consumer. Hosted Linux execution is pending.
The test copy fallback cannot establish installed reflink support.
Production damage recovery still requires a separate command, grant,
workspace, durable intent and crash handling before launch.

### 27 December 2026 · Paired teardown publication

S04 at `0d5836cb4` requires the [supervisor record](../../design/teardown-freshness.md#supervisor-record-and-reservation-lifetime)
before reserving a slot and through response publication. Static review
checked the fixture paths and post-flush refusal. Hosted verification
is pending for missing and co-located records, loss during flush and
retention of the spent marker. Recipient confirmation remains a separate
HTTPS fixture assertion. No installed teardown was attempted. Both labs
remain off and all 32 retained markers stay in place.

### 27 December 2026 · Damage recovery command binding

CKP-10 at `d0bf08189` and `2e18da7e9` separates the [successor command](../../design/checkpoint-damaged-recovery.md#successor-command-and-execution-grant)
from the completed fence and generic start. Static review checked the
scope inventories and refusal cases at `80fba5026`. Hosted checks are
pending for cross-scope rejection, the machine envelope and the D4 and
D6 PostgreSQL cases. No execution route, grant issuance, durable
reservation or launch is enabled. Both labs remain off.

The same proposal at `a6ce89631` checks project quota and node capacity
for a fresh owner while retaining the existing disk charges. It refuses
an active file transfer, snapshot capture or existing cold recovery.
The original incident cordon still requires current qualification,
matching artifacts, network and runtime profile. Independent static
review checked the transaction and the isolated changes at `e4643415c`.
Hosted execution remains pending for exact disk fit, one MiB short,
insufficient memory and stale heartbeats on both recovery paths.

### 27 December 2026 · Restart, cleanup and network results

The [PostgreSQL machines job](https://github.com/Shapehost/shapebox/actions/runs/52084377017/job/161048434386)
tested `58344e911` merged with `5840dc061` as `7b37f7f`. The log
shows all four stopped-reservation cases (CPU, memory, disk and
released disk) and all four cleanup expiry cases (machine and operation
locks for stop and delete) passing. The full job succeeded.

The [next machines job](https://github.com/Shapehost/shapebox/actions/runs/52084376809/job/161048341963)
tested `53036fb67` as `dd93253` against the same base. It repeated
those eight cases and passed restricted network qualification, command
binding and the checkpoint rebind retry test. The [Linux job](https://github.com/Shapehost/shapebox/actions/runs/52084376809/job/161048342129)
passed all eight network receipt limit cases, smoke mismatch replay
and pool drop accounting on that merge. These are fixture results.
They do not demonstrate installed enforcement or verify the later
recovery changes. The 11 listed Python failures on this revision
comprise two historical release assumptions and nine macOS-only cases
under the [runner policy](../../../scripts/ci/python-tests.sh).

### 27 December 2026 · Writer and reservation lifetime

CKP-10 at `1283c899f` and `db5f9aa3c` checks the [project writer request](../../design/checkpoint-damaged-recovery.md#project-writer-request)
against the visible fence operation. Both PostgreSQL fixtures use the
machine listing. The separate transaction at `127b7212d` probes writer
membership, both disk charges, the fence and node capacity before and
after rollback. Hosted execution remains pending. These checks cover
a proposal only. The tenant action, durable admission, launch and
recovery after interruption remain open.

### 27 December 2026 · Pending damage recovery

The two command branches at `1ac7b4c87` and `ed919eea7` use the new
Shapebox format identifier without changing historical identifiers.
Schema 114 at `9431bbe85`, accounting at `d86994309` and admission at
`475312cb0` implement the internal [reservation](../../design/checkpoint-damaged-recovery.md#durable-admission).
Fixtures at `433ff2174` and `2d071d66c` cover D4 and D6, rollback,
replay, deletion exclusion, upgrade, reapplication and downgrade refusal.
Independent static review found no blocker. Hosted execution remains
pending. Neither lab was used. No tenant action or launch is enabled.

Hosted job `161081836296` failed TestDocCitations on two installer
references. The correction at `abc5a8bcf` also applies to the later
branches. Await a passing docscheck before counting this as verified.

### 27 December 2026 · Snapshot fixtures and recovery preparation

At `d388a4624`, job `161081834745` ran all five paired marker and
ext4 queue tests successfully. Job `161081834778` passed
`TestSnapshotCaptureReview`. These fixtures leave installed two-host
verification open.

CKP-10 internal [node preparation](../../design/checkpoint-damaged-recovery.md#node-preparation)
at `8f2b89980`, `88537be40`, `ac9bb2c0b` and `d06709c74` separates
fencing from recovery capability and checks an individual operation
after discovery. Independent static review found no blocker. Hosted
checks are pending. The D4 and D6 fixtures exercise a single ID and
an exhausted cursor. Crossing a full page and continuing past a held
request still need evidence. No installed activation or lab use.

### 27 December 2026 · Recovery queue coverage

At `af095e0a9`, the machines job requires two additional PostgreSQL
results. `TestCheckpointDamageRecoveryPage` runs the production query
against temporary relations with 33 eligible IDs and four excluded
rows. It expects pages of 32, one and zero.
`TestCheckpointDamageRecoveryHeldWriter` uses two D1 reservations
on one node, removes the first writer's permission and checks that
the second request remains available only to its node. Independent
static review passed. Both runtime results are pending.

### 27 December 2026 · Internal recovery signer

CKP-10 at `667fc28f8` and `cdb9c549c` binds a short grant to the
locked recovery command. Review identified a possible expiry while
waiting for the operation lock. The correction at `6db1cc44a` and
`258c346ca` checks the current inventory again before signing.
Independent review confirmed the change. Hosted D1, D4 and D6 results
remain pending, including writer demotion, stale heartbeat, changed
capacity, capability loss and unconfirmed commits. No helper or tenant
route is enabled.

A read-only capacity check found no hourly EM-I220E-NVME availability
across the six approved zones in Paris, Amsterdam and Warsaw. No rental started.
Both labs remain off.

### 27 December 2026 · First recovery authorization

Schema 115 at `3e99f6d4d` and the signer at `2c57bc65d` retain the
first committed authorization time against the immutable recovery
operation. The fixtures at `3e446803a` distinguish rollback, loss of a
commit acknowledgement and a confirmed first response. Independent
static review found no migration blocker. The existing checkpoint scope
check in `validPayload` applies the 30 second ceiling before the general
grant lifetime check. The migration and machines jobs still need hosted
results. No execution or release is claimed.

### 27 December 2026 · Pinned source and grant handoff

The internal [host verification path](../../design/checkpoint-damaged-recovery.md#9-s3-verification-before-launch)
at `d477fb810` and `b00361dc9` holds both original disk descriptors
while requesting a short grant. The Linux fixtures cover scope,
stale grants, cancellation, a moved directory and a changed journal.
Review found a missing read-only method classification, corrected
and independently rechecked at `15aff649c`. CI at `3500bd5ca` also
requires the identical-content replacement and no-sweep checks.
Hosted execution remains pending. The fixture clone does not establish
installed reflink, target allocation, a launch or crash recovery.
A damaged journal remains on operator hold with no automated disposal.

### 27 December 2026 · Damage target allocation

CKP-10 [target allocation](../../design/checkpoint-damaged-recovery.md#damage-target-allocation)
at `144f62d85` and `b7a9c545e` records the target workspace, six
directories and two disk identities. Review prompted a second check
of all records after authority waits and propagation of the grant
deadline into journal locks at `2cf98b95d` and `a7d58f22b`. The
fixture at `44ea3fbc2` replaces a receipt with identical bytes before
the first clone and checks that root stays empty and DATA is absent.
The reboot reader and required Q6 refusal check at `629034f5d` and
`d8298ffad` cover the new directory. Static review passed after the
corrections. Hosted evidence remains pending. These are disposable
target fixtures without a production fleet route, launch or disposal.

### 27 December 2026 · Prepared target verification

At `87ab41b83` the restore history step of job `161081836531` passed.
Its named checks require the user-abort cases with and without history
and the journal hold after later diagnoses. The full machines job was
still running at this check.

The [damage target reader](../../design/checkpoint-damaged-recovery.md#damage-target-allocation)
at `4571468f6`, `2f347d665` and `c0e09a5ee` verifies both copies
against the six pinned allocation records. At `79e3661fb` each Linux
case also starts a separate test process to reopen a prepared target
and refuse a missing marker. Static review passed. Hosted tests are
pending. Fixture boot data cannot prove installed restart behavior.
Neither lab was used.

### 27 December 2026 · Effective service start limits

At `7ba675a9b` all five required checks passed. Job `161081836457`
passed eight paired marker and queue tests, including DATA-only restore,
alias refusal, mixed disks, a coherent wrong generation and recovery
using two ext4 images. Installed two-host recovery remains open.
The full machines job `161081836531` was still running.

At `17c39810b` the service reviewer requires five starts per five
minutes for both units. Static review passed. Hosted checks remain
pending. The inactive node exercises the production limits directly.
The temporary helper retains its one-start cap and the test changes
only a parser sample after checking refusal. INS-01 S08 still requires
installed confirmation.

### 27 December 2026 · Recovery fleet assignment

At `6ef0c0ca0` and `704ea0baf` static review passed for the read-only
successor calculation with a live resume alias. Hosted checks must
report the successor subtest for each of the three disk fixtures.
They remain pending. A missing alias, mismatched source, occupied
target or exhausted UID range prevents planning. A plan neither
reserves a route nor authorizes launch. The durable source claim,
retirement checks and installed proof remain open.

At 11:56 UTC all six approved zones still reported no hourly
EM-I220E-NVME capacity. No rental or lab action followed.

### 27 December 2026 · Inventory timer and source reservation

For #1597, unit job `161081836811` passed on `f428856de` after the
administrator path moved to the shared page reader and the generation
guard began checking the locked placement selector. All five required
checks passed. The PostgreSQL suites were still running at review.

On #1604 job `161081844121`, Docker reported the approval container
missing during both final node reviews. The suite took 880.689 seconds.
The original 900 second timer started before database preparation and
compilation, while the tests alone allowed 960 seconds. At `6153c79aa`
and `a2946db2a` the timer includes four additional minutes. The cleanup
trap and individual approval deadlines remain unchanged. Both named
reviews must pass. Job `161116635117` remains pending.

Static review of the [source reservation](../../design/checkpoint-damaged-recovery.md#source-reservation-after-a-damage-fence)
covered the retired route check at `480529972` and `3a58d7f63`,
the pinned claim at `b9515be4d`, the route guard at `c55bcd766`
and the substitution cases at `6224225c3`. Hosted checks remain pending
for interruption with and without a manifest, accounting, duplicate
requests, changed target, changed fence and orphan refusal. No installed
route, launch, disposal or release gate is confirmed.

### 27 December 2026 · Recovery identities after restart

The full PostgreSQL machines job `161081836531` passed on `87ab41b83`.
Its log confirms both publication restore failures after user abort
(with and without history) and the journal hold after later diagnoses.

All five required checks passed on `2608732b3` and `5ff476389`.
Python job `161081842403` ran 104 observer tests with no skips. Only
the listed Bash 3.2 environment assertion failed. The observer age
case passed. Unit job `161081841521` passed all five polling boundary
cases and nine graphics window cases. This provides no installed
Android or live qualification evidence.

At `fc142d4d2` and `4d468a4f9` static review checked all eight route
writers and the busy and reopened fleet tests. At `be4c54e1b` the
source claim also checks root history and the reader checks the named
directories. Hosted verification remains pending. The tests must show
that a fresh fleet refuses adoption of a claimed operation and skips
its UID with both intact and missing manifests. CKP-10 still needs
resource admission, recovery routing, launch and interruption proof.

### 27 December 2026 · Capacity before a recovery claim

All five required checks passed on `b724a3f0b`, `58d3fe414` and
`c542e1eba`. On the first revision Python job `161081839995` passed
10 import abort and 12 publication restore tests. The second revision
also passed the 10 abort tests and corrected the route citation that
failed on `3ad5f765b`. Job `161081843524` passed the docscheck package.
These results do not prove installed recovery.

At `884768fe0` the [claim capacity check](../../design/checkpoint-damaged-recovery.md#capacity-before-a-recovery-claim)
precedes the source write. Previously the claim could reserve an
extra disk without checking the host. Static review passed after the
fixture corrections at `78285b366` and `dead82f72`. With one pending
peer, the exact fixture demand is two vCPUs, 1,536 MiB memory and
3,456 MiB disk. Missing capture metadata keeps a third compute slot
and another disk copy, for three vCPUs, 2,304 MiB memory and 4,032 MiB
disk. Hosted checks are pending for both cases, each limit one unit
short, peer contention, ancestor memory, simulated host refusal and
cancellation. No installed capacity measurement or launch was made.
