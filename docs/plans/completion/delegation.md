# Delegation briefs

See the [current assignments](assignments.csv) and [execution record](execution.md). Use the [coordination plan](README.md) for admission, sequence, evidence and stop conditions. Each heading below is one assignable brief. A large brief can take several changes. Its first deliverable is the smallest independently testable change or a precise blocker.

## Handoff text for the coordinator

Copy this paragraph and one card into a future assignment. Supply the actual base commit, file boundaries and approved environment when dispatching.

> You own the attached assignment on the base commit and paths supplied by the coordinator. Read the corresponding [task rows](milestones.csv), [findings](findings.csv), current repository instructions and relevant runbook first. Reconcile earlier evidence with this commit. State what is already proven and implement or verify the next unmet criterion within your scope. Preserve other work. Coordinate shared files and migrations with the root before editing. Include a regression test for each fix. Use local fixtures unless your card has a separately approved lab allocation. No external publication, remote changes, further delegation or risk acceptance. Return the exact changes, commands and results, failure evidence, limits, cleanup and suggested next owner. Report an unmet prerequisite instead of bypassing it.

A source dependency specifies a handoff required before dependent implementation. Read-only preparation can start earlier. A lab dependency is additional to the phase, window and equipment rules in the plan. Finding numbers link to the [canonical register](../../security/findings-register.md) through the CSV. Lab IDs indicate where to gather evidence, without promising that a single run will close a row.

## Source and preparation

<a id="s01"></a>

### S01 · Deleted snapshot evidence

- **Scope** — internal/hostruntime, paired snapshot reader only
- **Handoff** — Available after baseline confirmation
- **Findings** — INS-46 and related CKP-02
- **Assignment** — Define a read-only verifier for retained capture, ready, deletion and tombstone records. Bind owner, disks, manifest and deletion proof. Return typed evidence to S04.
- **Return** — Missing, reordered, foreign, unfinished, still referenced or substituted objects refuse. Valid deleted history passes without changing a byte.

<a id="s02"></a>

### S02 · Release builder

- **Scope** — scripts/lab/release_n_build* and its tests
- **Handoff** — Available after baseline confirmation
- **Findings** — REL-05
- **Assignment** — Compare the release-N builder with the current format-4 builder and verifier. Update product names, archive layout and digest provenance in current tooling. Preserve frozen historical inputs. Coordinate release freshness checks with S09.
- **Return** — Two isolated builds from the same commit compare equal. Wrong product, toolchain, key, format and modified archive each refuse.

<a id="s03"></a>

### S03 · Upgrade authority

- **Scope** — docs/design/node-service-upgrade.md and plan validation in internal/serviceinstall
- **Handoff** — Available after baseline confirmation
- **Findings** — INS-01 CKP-09
- **Assignment** — Reconcile U0–U5 with merged code and the owner's decisions. Define the signed plan, anti-rollback checks, safe retry points and explicit recovery outcomes. Implement the next missing validation slice.
- **Return** — A state-transition table, tests for invalid authorities, incompatible hosts and interrupted replay, and a reviewed interface for S08.

<a id="s04"></a>

### S04 · Drain and attribution

- **Scope** — internal/serviceinstall drain walk and internal/nodeteardown workspace attribution
- **Handoff** — S01
- **Findings** — INS-46. INS-09 remains a separate cross-boot forwarding task.
- **Assignment** — Use S01 evidence in both checks. Preserve the inventory boundary. If new evidence is required, define its issuer and verification. Never infer cleanup from a filename or an empty active list.
- **Return** — Reproduce both December refusals. Prove ordinary teardown still works, verified terminal history can pass, and ambiguity still refuses without writes. Supply a fixture for L14.

<a id="s05"></a>

### S05 · Installer adapter

- **Scope** — scripts/lab/release_n_lab02_install* and installer fixtures
- **Handoff** — S02 · M1-04
- **Findings** — LAB-09 LAB-17 INS-07
- **Assignment** — Adapt live install tooling to current CLI, account, unit, ticket, artifact and data paths. Require verified candidate pins, matching initramfs for restore and explicit device identity.
- **Return** — Dry-run a valid fixture and refusals for stale pins, wrong devices, missing initramfs, weak permissions and replay with changed inputs. No host apply.

<a id="s06"></a>

### S06 · Lab inputs and transport

- **Scope** — scripts/lab staging helpers and tests outside S02 and S05
- **Handoff** — Available after baseline confirmation
- **Findings** — LAB-12 LAB-13 LAB-18 LAB-20 LAB-57 TST-022
- **Assignment** — Inventory current upload and cleanup paths. Fix unintended modes, partial writes, large transport and stale process identity checks. Leave frozen payloads alone.
- **Return** — Offline fixtures show root-private staging, bounded transfer, digest verification and refusal on owner or process change.

<a id="s07"></a>

### S07 · Compatibility baseline

- **Scope** — docs/supported-versions.md and baseline measurement tools
- **Handoff** — Available after baseline confirmation · M0-01, M0-03, M0-12
- **Findings** — INS-03 INS-06 INS-10 INS-11 INS-15 INS-18 REL-08 REL-09
- **Assignment** — Review guest kernel provenance and reconcile versions of OS, kernel, microcode, Firecracker, jailer, SDK choice, guest image and clients. Prepare a two-host measurement sheet and compatibility rejection cases.
- **Return** — Each claimed version has an artifact hash or a gap. Fixture output distinguishes nested, representative and independent hosts. Produce proposed D-06 metrics for L07 and L18.

<a id="s08"></a>

### S08 · Upgrade and rollback

- **Scope** — internal/serviceinstall upgrade execution and cmd/shapebox upgrade commands
- **Handoff** — S03 S04 · M1-04, M7-02
- **Findings** — Use the linked milestone criteria and release policies.
- **Assignment** — Implement the remaining authorized U2–U5 stages in separate reviewable changes. Require drained state, checkpoint compatibility, database compatibility and rollback boundaries. Keep uninstall distinct.
- **Return** — Interruption at every durable boundary converges or stops safely. Tests prove old and new binaries cannot own the same runtime. Supply installed rehearsal and rollback scripts for L10.

<a id="s09"></a>

### S09 · Release trust

- **Scope** — internal/release and internal/releasebuild, supply-chain packaging
- **Handoff** — S02 · M1-03, M7-05
- **Findings** — REL-02 REL-03 REL-07 REL-11 REL-12
- **Assignment** — Check offline Ed25519 custody requirements, anti-downgrade metadata, version policy, SBOM coverage, notices and reproducible imagery. Use disposable keys only.
- **Return** — Validate expired and substituted inputs, required binary and guest dependencies, unsigned image handling, independent verifier and source publication checklist. Escalate real signing to the owner.

<a id="s10"></a>

### S10 · Control-plane installation

- **Scope** — packaging, internal/devcompose and control-plane installer fixtures
- **Handoff** — S02 · M1-03
- **Findings** — INS-12 INS-14
- **Assignment** — Validate split roles, TLS renewal, clean startup, control-plane replay and PostgreSQL migration compatibility on native amd64 and ARM64 where available.
- **Return** — Install, recreate and restore with the same volumes. A second initialization and invalid migration refuse. Report native architecture coverage separately.
- **Evidence** — [ARM64](../../reports/s10-browser-compose-2026-12-14.md) and [AMD64](../../reports/s10-amd64-compose-2026-12-14.md) passed development Compose browser setup, manual TLS renewal and recreation. Keep installed renewal and the emulated crash investigation separate.

<a id="s11"></a>

### S11 · Identity and access

- **Scope** — internal/oidclogin, internal/auth and related authorization tests
- **Handoff** — Available after baseline confirmation · M1-02, M3-04
- **Findings** — INS-02 INS-05 INS-13 SEC-20 SEC-22
- **Assignment** — Use a test issuer for admin MFA, session refresh, account disablement, role removal, logout and rate-limit behavior. Prepare the claim mapping for the chosen IdP.
- **Return** — A table identifies which role and session combinations succeed or refuse, including existing sessions after revocation. Real issuer coverage remains a separate requirement.

<a id="s12"></a>

### S12 · Node identity and liveness

- **Scope** — internal/enrollment, internal/nodeclient and node service lifecycle
- **Handoff** — S11 · M1-05, M1-06
- **Findings** — INS-17 INS-40 CKP-17 BRW-12
- **Assignment** — Verify enrollment replay, renewal, lost heartbeats, rediscovery, dead VMM observations and clean revocation. Coordinate agent entrypoint edits with S34.
- **Return** — Tests verify generation changes, stale heartbeat rejection and no restart loop on revoke. Prepare R2, R4 and R5 observations for the same candidate.

<a id="s13"></a>

### S13 · Create and deletion recovery

- **Scope** — internal/hostruntime create and deletion journals, internal/createkill
- **Handoff** — Available after baseline confirmation · M2-03
- **Findings** — LNX-01 LNX-02 LNX-18 LNX-19 LNX-24 LNX-25
- **Assignment** — Apply the decided interrupted-create rules. Validate journal ordering against typed cleanup evidence, generation and ownership at each boundary.
- **Return** — Repeat interruption fixtures without duplicate runtimes or unaccounted disks, links and reservations. Uncertain ownership must remain blocked.

<a id="s14"></a>

### S14 · Placement and reservations

- **Scope** — internal/machines scheduler and admission tests
- **Handoff** — S13 · M2-01, M2-05
- **Findings** — LNX-04 LNX-05 LNX-17
- **Assignment** — Check concurrent claims, project quotas, unavailable nodes, retries, cancellation and cross-host assignment. Preserve outbox and SSE replay identity.
- **Return** — PostgreSQL contention tests reconcile every hold, operation, generation and release. Provide a two-host placement matrix to L18.

<a id="s15"></a>

### S15 · Networking and isolation

- **Scope** — internal/networkprofile and managed network policy tests
- **Handoff** — Available after baseline confirmation · M2-04
- **Findings** — SEC-02 SEC-25 SEC-75 LNX-03
- **Assignment** — Review the supported IPv4 policy, IPv6 equivalence, DNS, rate limits, default-deny coverage, lifecycle cleanup and accounting. Prepare isolated policy assertions for L06.
- **Return** — Validate policy invariants on allowed and denied fixtures and report resource accounting. Separate capped beta policy from open beta requirements.

<a id="s16"></a>

### S16 · Resource envelopes

- **Scope** — internal/resourcepolicy, runtime capacity and memory instrumentation
- **Handoff** — Available after baseline confirmation · M0-05
- **Findings** — INS-04 INS-16 SEC-12 OPS-08 SNP-29
- **Assignment** — Verify admission with parent headroom, qualification reserve, storage, inode and cgroup constraints. Prepare bounded resource rehearsals with stop thresholds.
- **Return** — Insufficient or unreadable capacity refuses. Recovered allocations agree with helper and control-plane accounting. L07 receives measured limits to collect.

<a id="s17"></a>

### S17 · Guest image and desktop

- **Scope** — Linux image build tooling, internal/guestdesktop and image tests
- **Handoff** — S02 · M0-04, M2-02
- **Findings** — BRW-02 BRW-06 LAB-01 LAB-21 TST-013
- **Assignment** — Rebuild the desktop with pinned packages and matching guest agent. Include the immutable bootstrap and identify all persistent mounts. Diagnose workflow prerequisites.
- **Return** — Two builds have recorded digests and explained differences. Boot, package, display and file assertions are ready for L02. Record dependency failures explicitly.

<a id="s18"></a>

### S18 · Terminal sessions

- **Scope** — internal/guestpty and internal/terminalrelay
- **Handoff** — Available after baseline confirmation · M3-01
- **Findings** — BRW-03 BRW-07 BRW-08 BRW-19 BRW-24 BRW-25 BRW-26
- **Assignment** — Test reconnect, resize, exit, backpressure, relay restarts, lifetime and unknown state. Define recovery behavior for each ambiguous transition.
- **Return** — Repeated tests show no leaked sessions, incorrect attachments or reused authorizations. Supply deterministic L02 and L03 cases.

<a id="s19"></a>

### S19 · File transfer recovery

- **Scope** — internal/guestfilestream, internal/filestreamrelay and file journal tests
- **Handoff** — Available after baseline confirmation · M3-02
- **Findings** — BRW-04 BRW-18 BRW-20 BRW-21 BRW-80 CKP-36
- **Assignment** — Reconcile parser, bounded streaming, membership changes and interrupted commit or release. Isolate corrupt entries without discarding history.
- **Return** — Content hashes agree through disconnects. Duplicate requests, partial transfers and unreadable entries produce the documented safe outcome and correct cleanup.

<a id="s20"></a>

### S20 · Browser and desktop acceptance

- **Scope** — dashboard fixtures, desktop gateway tests and scripts/lab M3 workflow adapters
- **Handoff** — S17 · M2-05, M3-03, M4-05
- **Findings** — BRW-09 BRW-13 BRW-16 BRW-17 BRW-22 BRW-27 LAB-23
- **Assignment** — Cover terminal, desktop view-only and control, browser file parity, IME, Chromium and Firefox, cross-project denial and live permission changes. Keep application changes separate from test fixes.
- **Return** — Current browser fixtures report every assertion, browser version, project boundary and teardown. Label synthetic data. Supply a real-guest workflow to L02 and L03.

<a id="s21"></a>

### S21 · Preview and TLS

- **Scope** — internal/previewgateway, internal/previeworigin and internal/previewrelay
- **Handoff** — Available after baseline confirmation · M3-04
- **Findings** — SEC-08 SEC-28 BRW-01 BRW-15 BRW-23 SNP-26
- **Assignment** — Validate origin isolation, one-use links, revocation, wake behavior, rate controls and certificate reload with synthetic DNS and TLS. Prepare a deployment checklist for the owner-selected domain.
- **Return** — Tenant isolation and stale-link denials pass locally. Record which browser trust and renewal assertions require L17.

<a id="s22"></a>

### S22 · Snapshot lifecycle

- **Scope** — internal/machines snapshot commands and snapshot UI or CLI status
- **Handoff** — S01 · M3-05, M4-03, M4-05, M6-03
- **Findings** — SNP-04 SNP-08 SNP-10 SNP-11 SNP-20 SNP-25 SNP-59 SNP-60
- **Assignment** — Verify capture, queue progress after another request fails, cold fork identity reset, cancellation and lost replies. Check UI and CLI status parity. Give users a specific restore prerequisite when the initramfs is absent.
- **Return** — One blocked operation cannot silently starve unrelated work. Tests preserve immutable manifest ordering and refusal on unsupported histories. L09 receives readback and identity checks.

<a id="s23"></a>

### S23 · Object-store durability

- **Scope** — internal/snapshotstore, internal/snapshotpublication and internal/snapshotexport
- **Handoff** — Available after baseline confirmation · M4-01, M4-02
- **Findings** — SEC-04 SNP-02 SNP-07 SNP-12 SNP-14 SNP-15 SNP-16 SNP-32
- **Assignment** — Check supported object-store contract, compressed and legacy reads, resumable transfer, missing data and manifest-last publication. Document beta trust and the path to encrypted storage.
- **Return** — Fixture runs cover corruption, store-full, interruption, cancellation and reconstruction. L09 and L18 must supply installed and source-unavailable proof.

<a id="s24"></a>

### S24 · Retention and collection

- **Scope** — internal/machines retention and collector paths, publication credentials
- **Handoff** — S23 · M4-04
- **Findings** — SNP-06 SNP-13 SNP-17 SNP-18 SNP-21 SNP-23 SNP-24 SNP-27 SNP-28 SNP-30 SNP-31
- **Assignment** — Verify all credential holders, rotation, CA staging, references, tombstones, grace periods, collection reassignment and accounting after cancellation.
- **Return** — Concurrent delete, restore and interrupted collection preserve live objects and account for every orphan. Produce a holder inventory without credentials.

<a id="s25"></a>

### S25 · Checkpoint integrity

- **Scope** — internal/checkpoint and checkpoint-specific hostruntime files
- **Handoff** — Available after baseline confirmation · M0-07, M5-01, M5-02
- **Findings** — CKP-03 CKP-10 CKP-21 CKP-23 CKP-24 CKP-25 CKP-32 CKP-33 CKP-35 CKP-101
- **Assignment** — Verify local checkpoint atomicity, interrupted publication, unavailable evidence, damage and stale grants. Cover original exit and memory reference lifetime.
- **Return** — Fault fixtures reject mixed generations and premature collection. Record residual manual recovery and precise state transitions for L05.

<a id="s26"></a>

### S26 · Reboot and retirement

- **Scope** — hostruntime reboot inventory and retirement code only
- **Handoff** — S25
- **Findings** — CKP-05 CKP-06 CKP-07 CKP-28 CKP-102 CKP-103
- **Assignment** — Check newer record families, checkpoint deletion, reboot reconciliation, restored network ownership and terminal recovery. Preserve original evidence.
- **Return** — A boot-by-boot matrix validates safe recovery, loss classification and explicit refusal of unverified ownership. Produce rehearsal prerequisites for L13.

<a id="s27"></a>

### S27 · Durable suspend

- **Scope** — M5-06 design, dedicated durability and fencing modules
- **Handoff** — S25 S23 · M5-02, M5-06
- **Findings** — CKP-08
- **Assignment** — Review current implementation against the durable-suspend design. Keep remote suspend disabled pending key management. Require encryption before uploading any real guest memory. Split remaining work into authenticated publication, compatibility, independent fencing, restore and retirement changes.
- **Return** — Tests reject missing or ambiguous fences and incompatible placement, and prevent dual ownership. L18R requires a qualified independent host pair.

<a id="s28"></a>

### S28 · Runtime continuity

- **Scope** — internal/idleexit, checkpoint lifecycle and reconnect fixtures
- **Handoff** — S25 · M0-08, M5-03, M5-04
- **Findings** — CKP-14 CKP-15 CKP-26 CKP-27
- **Assignment** — Check helper interruption, peer behavior, cold ancestry limits, explicit user suspend and idle or keepalive semantics. Preserve the earlier bounded M5-04 result.
- **Return** — Test old-generation reconnect, retained memory and workload state. Produce a stated matrix of supported versus refused histories.

<a id="s29"></a>

### S29 · Long-run harness

- **Scope** — scripts/lab cycle tools, witness and observer adapters
- **Handoff** — S02 · M0-09, M5-05
- **Findings** — CKP-01 CKP-04 CKP-30 CKP-31 CKP-34 LAB-03 LAB-04 LAB-05 LAB-06
- **Assignment** — Prepare separate disk and network cycle runs. Review historical failures, request budgets, monotonic clocks, sustained I/O and cleanup evidence.
- **Return** — Dry runs detect missing cycles, observer gaps and failed cleanup. Require complete evidence per iteration and preserve all failed attempts.

<a id="s30"></a>

### S30 · Android runtime

- **Scope** — internal/androidruntime, scheduling adapters and resource contract
- **Handoff** — Available after baseline confirmation · M0-06, M6-01, M6-05
- **Findings** — AND-01 AND-02 AND-04
- **Assignment** — Validate supported image, ABI, Binder, storage mounts, readiness reporting, clock and resource checks. Keep hardware admission separate from local fixture results.
- **Return** — Insufficient memory, CPU or real disk space fails before allocation. L15 receives staged cold, two-cycle and 100-cycle entry conditions.

<a id="s31"></a>

### S31 · Android user workflow

- **Scope** — internal/androidacceptance, androidops, display and input tests
- **Handoff** — S30 · M0-10, M6-02, M6-03, M6-04, M6-05
- **Findings** — AND-03 SEC-26 SEC-84
- **Assignment** — Prepare supported sample app, viewer, rotation, input, APK lifecycle, persistence and fork tests. Check permission separation and ADB confinement.
- **Return** — Representative Java or Kotlin and native x86_64 cases have expected results, unsupported cases, cleanup and evidence requirements for L15.

<a id="s32"></a>

### S32 · Backup and disaster recovery

- **Scope** — internal/cprecovery and recovery drill scripts
- **Handoff** — Available after baseline confirmation · M7-01
- **Findings** — OPS-03 OPS-06 OPS-18 OPS-19
- **Assignment** — Expand the tiny local restore to representative metadata, artifacts, encrypted custody, verified backups, role separation and an independent restore target.
- **Return** — Restore plans verify identity, artifacts and key continuity. Include measured RPO and RTO, stale or absent receipt denials and tested cleanup.

<a id="s33"></a>

### S33 · PKI and execution authority

- **Scope** — internal/nodepki and internal/executiongrant
- **Handoff** — Available after baseline confirmation · M1-05, M7-02
- **Findings** — OPS-05 OPS-21 OPS-36 SEC-15 SEC-27
- **Assignment** — Exercise overlapping CA trust, rollback boundaries, preserved original signer, expiry and compromise recovery using disposable authorities.
- **Return** — A trust matrix covers stale and fresh nodes, in-flight operations, revocation, restored installations and signer retirement. Require L10 and L12 evidence.

<a id="s34"></a>

### S34 · Capacity and observability

- **Scope** — internal/metrics, internal/telemetry, helper instrumentation and alert fixtures
- **Handoff** — Available after baseline confirmation · M0-11, M7-04
- **Findings** — OPS-02 OPS-04 OPS-10 OPS-13
- **Assignment** — Define bounded metrics, alert routing, redaction and percentile measurements. Reconcile runtime exits, restart and log retention with actual service state.
- **Return** — Alert fixtures and bounded labels pass. Give L07 and L11 a sample plan, acceptance thresholds to confirm and a capacity report template.

<a id="s35"></a>

### S35 · Resilience and soak

- **Scope** — internal/soak, internal/resiliencedrill and load fixtures
- **Handoff** — S34 · M7-02, M7-04
- **Findings** — OPS-01 OPS-20 TST-009
- **Assignment** — Review all eight resilience scenarios and the 72-hour workload mix. Include browser sessions, publication, leaks and storage pressure.
- **Return** — Short rehearsal validates counters, stop conditions, interruption and cleanup. Only an uninterrupted approved run counts for the long soak.

<a id="s36"></a>

### S36 · Database growth

- **Scope** — internal/operations, outbox maintenance and database migration proposals
- **Handoff** — Available after baseline confirmation · M1-01
- **Findings** — OPS-12 OPS-14 OPS-17
- **Assignment** — Measure operation and transition growth, ordering, retention and index costs. Use the existing migration coordinator for all sequence numbers.
- **Return** — Seeded PostgreSQL tests compare plans and replay under concurrency. Show upgrade and rollback constraints without dropping required evidence.

<a id="s37"></a>

### S37 · Audit and policy

- **Scope** — internal/audit and isolated authorization matrix tests
- **Handoff** — Available after baseline confirmation · M7-03
- **Findings** — SEC-07 SEC-13 SEC-76
- **Assignment** — Verify audit chain integrity, retention and redaction, tenant isolation, permission revocation and release of evidence to reviewers. Separate legal decisions from implementation.
- **Return** — Produce negative tests and an owner-readable review matrix. Flag any deletion or legal-policy uncertainty explicitly.

<a id="s38"></a>

### S38 · Host path assurance

- **Scope** — internal/hostpath and hostruntime inventory test fixtures
- **Handoff** — Available after baseline confirmation · M7-03
- **Findings** — SEC-82 SEC-90
- **Assignment** — Review outstanding descriptor, path and journal coverage with the production teams. Add isolated regression tests for known gaps. File proposed production edits with the owning agent.
- **Return** — Run the host-path inventory, relevant source guards and qualified kernel fixtures. Report missing privileges and skips separately.

<a id="s39"></a>

### S39 · Lab and CI scheduling

- **Scope** — scripts/ci checks, lab admission and scheduling documentation
- **Handoff** — Available after baseline confirmation · M0-02, M7-05, M7-06
- **Findings** — GOV-01 LAB-02 LAB-07 LAB-08 LAB-14 LAB-16 TST-005 TST-014 TST-027
- **Assignment** — Reconcile CI requirements, branch state and test baselines. Define exclusive lab leases, host drift checks, private test resources and memory budgets. Do not change remote branch settings.
- **Return** — Report reproducible clean-export checks, skipped suites and before or after lab inventory fields. Distinguish shared hardware contention from application failures.

<a id="s40"></a>

### S40 · Retained installation analysis

- **Scope** — Retained recovery runbooks, offline fixtures and decision packet only
- **Handoff** — Available after baseline confirmation
- **Findings** — LAB-24 LAB-25
- **Assignment** — Inspect historical reports and certificate or runtime ownership prerequisites. Keep the preserved lab01 installation off. Do not access any host.
- **Return** — Publish a written options assessment for L16. Missing evidence stays open unless the owner explicitly revises the requirement.

<a id="s41"></a>

### S41 · Human review preparation

- **Scope** — Threat model, severity index and decisions brief review only
- **Handoff** — Available after baseline confirmation · M7-06
- **Findings** — SEC-01 CKP-37
- **Assignment** — Prepare a decision packet for the owner covering the threat model, accepted risks, changes in scope, unresolved severity and legal items. Separate external production criteria.
- **Return** — Each decision has an accountable human, exact evidence, residual impact and next action. No agent may sign, accept risk or waive a gate.

<a id="s42"></a>

### S42 · Machine UI and operation status

- **Scope** — Dashboard machine inventory, CLI parity and event replay tests
- **Handoff** — S14 · M2-05
- **Findings** — Use the linked milestone criteria and release policies.
- **Assignment** — Check active and history filters, pagination, SSE replay, idempotent retry, cancellation, stale observations and reservation visibility with S14. Keep edits separate from S20 fixtures.
- **Return** — API, UI and CLI agree after restart and concurrent deletion. Cross-project filters reveal no unrelated records. Export the matrix for L04.

<a id="s43"></a>

### S43 · Beyond capped beta

- **Scope** — Release policy and design review only
- **Handoff** — S41
- **Findings** — Use the linked milestone criteria and release policies.
- **Assignment** — Review every accepted risk for expiration or a change of release scope. Include the open-beta egress condition and the pre-GA encryption requirement. Prepare implementation splits for unmet requirements.
- **Return** — A scope-specific table names each remaining obligation, evidence needed, proposed technical owner and the human decision required. Never promote beta exceptions automatically.

## Installed evidence

All these roles are held. One operator owns each mutable lab environment. The coordinator supplies a named approved target, candidate, start and stop times, resource budget and cleanup obligations. Concurrent observers use redacted data from the operator. They do not operate the host. Window estimates come from the earlier [lab evidence plan](../../lab-evidence-plan.md) and must be refreshed.

<a id="l08d"></a>

### L08D · LW8 disk cycles

- **Requires** — S02 S07 S25 S29 · S0 before install A, 1–2 days
- **Procedure** — [release-n-linux-100-cycle](../../runbooks/release-n-linux-100-cycle.md)
- **Evidence routes** — CKP-01 CKP-04 CKP-30 CKP-31
- **Assignment** — Run the isolated disk half on the approved empty target after the build and before installation. Preserve every attempt and all cycle assertions.
- **Return** — 100 product cycles under sustained writes with verified state, disk identity, cleanup and no unexplained loss.

<a id="l01"></a>

### L01 · LW1 install and enrollment

- **Requires** — S04 S05 S06 S09 S10 S12 S17 S39 L08D · Install A, 5–7 h plus R2, R3 and R5
- **Procedure** — [release-n-lab02-install](../../runbooks/release-n-lab02-install.md) · [M1 follow-on](../../runbooks/m1-follow-on-release-n.md)
- **Evidence routes** — INS-07 INS-12 INS-14 INS-17 CKP-17 LAB-09 LAB-12 LAB-13 LAB-17 LAB-18 LAB-20 REL-08 INS-10
- **Assignment** — Verify a reviewed candidate and fresh supported host. Cover renewal, installer replay, refusal of a changed plan, live rediscovery across both restarts and the host overview. Include the M1 follow-on cases.
- **Return** — Record unit, permission, digest and heartbeat evidence, untouched unrelated resources, and signed-off baseline for later windows.

<a id="l01h"></a>

### L01H · CKP-22 stack check

- **Requires** — L01 S26 · Isolated install or agreed reversible stack window
- **Procedure** — [ckp22-host-stack-drill](../../runbooks/ckp22-host-stack-drill.md)
- **Evidence routes** — CKP-22 regression and the M5-06 compatibility requirement.
- **Assignment** — Check readiness of the sanction and change tooling before any exercise. If it is incomplete, return preparation gaps. Keep stack changes out of other runs.
- **Return** — Show expected refusal after drift and documented return to the accepted stack. Requalify before sharing an installation.

<a id="l02"></a>

### L02 · LW2 workflow

- **Requires** — L01 S18 S19 S20 S22 · Install A, 1–1.5 days
- **Procedure** — [m3-installed-fault-matrix](../../runbooks/m3-installed-fault-matrix.md) · [Offline readback](../../runbooks/m3-05-offline-snapshot-readback.md) · [Snapshot checks](../../runbooks/m3-05-offline-snapshot-readback.md#independent-capture-and-restore-refusal)
- **Evidence routes** — SNP-59 SNP-60 BRW-02 BRW-03 BRW-04 BRW-06 BRW-07 BRW-08 BRW-09 BRW-12 BRW-13 BRW-17 BRW-18 BRW-19 BRW-20 BRW-21 BRW-24 BRW-25 BRW-27 BRW-80 LAB-01 LAB-21 LAB-23 SNP-20 TST-013
- **Assignment** — Run the desktop, package, terminal, file, reconnect and restart workflow, then the documented session failure matrix. Repeat both ordinary and single warm-resume disk readbacks.
- **Return** — Keep per-browser and guest results, eight comparisons for each snapshot run, state after reconnect and exact cleanup.

<a id="l03"></a>

### L03 · LW3 tenant boundaries

- **Requires** — L02 S11 S21 S37 · Two ordinary accounts and projects, 4–6 h
- **Procedure** — [m3-installed-fault-matrix](../../runbooks/m3-installed-fault-matrix.md)
- **Evidence routes** — BRW-16 BRW-22 BRW-23 BRW-26 SEC-20 SEC-22 SEC-28 INS-02 INS-05 INS-13
- **Assignment** — Run the reviewed permission and session matrix. Include membership changes during active sessions and rate limits. Record actual behavior across separate projects.
- **Return** — Show denied access, prompt revocation and no unintended data transfer, with correlation IDs and redacted results.

<a id="l04"></a>

### L04 · LW4 interrupted creation

- **Requires** — L03 S13 S14 S42 · Disposable workloads only, 5–7 h
- **Procedure** — [lw4-create-family-kills](../../runbooks/lw4-create-family-kills.md)
- **Evidence routes** — LNX-01 LNX-04 LNX-18 LNX-19 LNX-24 LNX-25 INS-40 OPS-10
- **Assignment** — Run only approved interruption cases supported by recovery. For LNX-25 compare a successful installed create with cancellation before launch and verify reservation release after deletion. Hold interrupted authorized stops under LNX-24 until a verified path can reconcile the original shutdown evidence without creating an unrelated terminal. Keep LNX-18 and LNX-19 blocked under the existing LW4 exclusions until the supported recovery procedure explicitly changes. Do not start a case whose only outcome is an unrecoverable host.
- **Return** — Reconcile VM count, assignments, disk charges, network objects and retry outcomes per boundary.

<a id="l05"></a>

### L05 · LW5 checkpoint faults

- **Requires** — L04 S25 S28 S38 · Dedicated fault slot, 5–7 h, CF-H1 for K1 and K5
- **Procedure** — [checkpoint-fault-gates](../../runbooks/checkpoint-fault-gates.md)
- **Evidence routes** — CKP-03 CKP-10 CKP-14 CKP-15 CKP-23 CKP-24 CKP-25 CKP-32 CKP-33 CKP-35 CKP-36 CKP-101 CKP-103
- **Assignment** — Exercise approved checkpoint boundaries and verify retained ownership before further operations. Segregate cases requiring extra approval.
- **Return** — Report every boundary, no mixed generation or dual owner, and an explicit disposition for any retained evidence.

<a id="l06"></a>

### L06 · LW6 guest isolation

- **Requires** — L05 S15 S37 · Isolated test network, 5–7 h
- **Procedure** — [lw6-hostile-guest-network](../../runbooks/lw6-hostile-guest-network.md)
- **Evidence routes** — SEC-02 SEC-13 SEC-25 SEC-75 LNX-03
- **Assignment** — Verify reviewed allow and deny assertions for network isolation and resource policy inside the approved lab boundary. Exclude outside targets.
- **Return** — Document policy, tested IP families, observed limits and cleanup. An unexercised path remains open.

<a id="l07"></a>

### L07 · LW7 capacity

- **Requires** — L06 S16 S34 · Exclusive measurement slot, 4–6 h
- **Procedure** — [lw7-oom-drill](../../runbooks/lw7-oom-drill.md)
- **Evidence routes** — OPS-10 INS-04 INS-16 OPS-02 OPS-08 SEC-12 SNP-29 INS-06 INS-18
- **Assignment** — Use the measured admission budget and safe stop limits. Collect capacity, latency, memory and recovery behavior at agreed load.
- **Return** — Publish cold and cached measurements, percentiles, reserves, recovery outcomes and uncertainty. Separate nested estimates from representative results.

<a id="l08n"></a>

### L08N · LW8 network cycles

- **Requires** — L07 S29 · Independent witness and approved long slot, 1–2 days
- **Procedure** — [release-n-linux-100-cycle](../../runbooks/release-n-linux-100-cycle.md)
- **Evidence routes** — CKP-01 CKP-04 CKP-34
- **Assignment** — Run the network half with a pinned external witness, bounded traffic and data checks per cycle. Keep the witness outside the workload failure domain.
- **Return** — 100 cycles with continuous evidence, expected connectivity, clock and state, no unexplained loss and verified cleanup.

<a id="l09"></a>

### L09 · LW9 object storage

- **Requires** — L08N S22 S23 S24 · MinIO plus approved second VM for reassignment, about one day plus setup
- **Procedure** — [object-store-provider-acceptance](../../runbooks/object-store-provider-acceptance.md) · [Snapshot checks](../../runbooks/m3-05-offline-snapshot-readback.md#independent-capture-and-restore-refusal)
- **Evidence routes** — SNP-59 SNP-20 SNP-29 SNP-02 SNP-06 SNP-07 SNP-08 SNP-10 SNP-11 SNP-12 SNP-13 SNP-14 SNP-15 SNP-16 SNP-17 SNP-18 SNP-21 SNP-23 SNP-24 SNP-27 SNP-28 SNP-30 SNP-31 SNP-32 SEC-04
- **Assignment** — Review provider capability and custody before the test. Exercise publication, interrupted upload, old formats, abort, collection, retention and restore.
- **Return** — Prove digest parity, safe missing-object handling, preserved live references and reconciled physical and logical charges.

<a id="l10"></a>

### L10 · LW10 resilience

- **Requires** — L09 S08 S33 S35 · Additional node, isolated services and test authorities, 1–1.5 days
- **Procedure** — [resilience-drills](../../runbooks/resilience-drills.md)
- **Evidence routes** — OPS-20 OPS-21 SEC-27 INS-01 CKP-09
- **Assignment** — Run approved non-reboot cases from the resilience matrix and compatible drain or upgrade rehearsals. Record destructive cases reserved for L13.
- **Return** — Return case-by-case recovery, outstanding risks, preserved authority and rollback results with before and after inventories.

<a id="l11"></a>

### L11 · LW11 soak

- **Requires** — L10 S34 S35 · Explicit continuous Linux reservation, about 3.5 days
- **Procedure** — [soak](../../runbooks/soak.md)
- **Evidence routes** — OPS-02 OPS-01 OPS-03 OPS-04 OPS-12 OPS-13 OPS-14 OPS-17 TST-009
- **Assignment** — Verify prerequisites, thresholds, backup health, operator coverage and cleanup margin. Run a 30-minute smoke, review it, then conduct the full 72-hour soak in one uninterrupted slot.
- **Return** — Publish all failure counts, p99 latency, storage pressure, growth, leak and drain data. A shortened or interrupted run cannot pass.

<a id="l12"></a>

### L12 · LW12 installed recovery

- **Requires** — L11 S32 S33 · Independent recovery target, scratch DB, extra node and test key custody, 1–1.5 days
- **Procedure** — [disaster-recovery](../../runbooks/disaster-recovery.md) · [CA replacement](../../runbooks/node-ca-replacement.md)
- **Evidence routes** — OPS-20 SEC-27 OPS-03 OPS-05 OPS-06 OPS-18 OPS-19 OPS-36
- **Assignment** — Restore actual metadata, artifacts and keys into a separate installation. Run the node CA replacement procedure and demonstrate a usable restored workload.
- **Return** — Measure data age and recovery time separately. Verify identity, privileges, artifact hashes, recovery behavior and original-site fencing.

<a id="l13"></a>

### L13 · LW13 reboot and loss

- **Requires** — L12 S26 · Explicit destructive-test consent on dedicated equipment, 4–6 h
- **Procedure** — [release-n-reboot-replay](../../runbooks/release-n-reboot-replay.md)
- **Evidence routes** — BRW-18 LNX-01 CKP-03 CKP-33 LNX-02 SEC-15 CKP-05 CKP-06 CKP-07 CKP-28 CKP-102
- **Assignment** — Recheck isolation before approved reboot and loss cases. Record boot identity changes and typed outcomes for stranded checkpoints. Never power-cycle a shared parent.
- **Return** — Prove journal reconciliation, conservative ownership, no duplicate execution and cleanup or documented safe hold.

<a id="l14"></a>

### L14 · LW14 revocation and teardown

- **Requires** — L13 S04 S12 · Final install A window, 4–6 h
- **Procedure** — [node-ca-replacement](../../runbooks/node-ca-replacement.md) · [R8 teardown](../../runbooks/r8-fresh-install-drill.md) · [M1 follow-on](../../runbooks/m1-follow-on-release-n.md)
- **Evidence routes** — INS-17 INS-09 CKP-02
- **Assignment** — Use the M1 R4 and R8 procedures for live revocation, then planned teardown. Compare ordinary delete, deleted pair, checkpoint retirement and interrupted cleanup independently.
- **Return** — Capture revoked service exit and restart behavior, verified receipt and reinstall for supported states. Ambiguous histories must refuse with a specific reason.

<a id="l15"></a>

### L15 · LW15 managed Android

- **Requires** — S30 S31 S07 · Dedicated capacity, one to two days plus long cycle run
- **Procedure** — [android-managed-acceptance](../../runbooks/android-managed-acceptance.md)
- **Evidence routes** — AND-01 AND-02 AND-03 AND-04 SEC-26 SEC-84
- **Assignment** — Recompute the resource contract before reservation. Require matching kernel, image and approved samples. Progress from cold boot to two cycles to 100 cycles only after the previous stage passes.
- **Return** — For each warm resume verify Binder, ADB confinement, display, input, probe state and clock. Check previous checkpoint collection from cycle 2 and final cleanup for every run. Review fork and cold restart evidence separately. M6-04 needs a two-cycle run with `m6_04` enabled, either in the authorized pilot or separately. Verify durable app data on the fork, after cold restart and after the final resume. A standard 100-cycle probe run leaves M6-04 open.

<a id="l16"></a>

### L16 · LW16 retained recovery

- **Requires** — S40 S33 · Preserved lab01, explicitly held, 4–6 h if released
- **Procedure** — [retained-node-transient-recovery](../../runbooks/retained-node-transient-recovery.md)
- **Evidence routes** — LAB-24 LAB-25 REL-09
- **Assignment** — Only after the owner changes the keep-off instruction and the prerequisites are independently reviewed, execute the approved retained recovery path. Otherwise leave it parked.
- **Return** — Report certificate recovery, identity, retained workload and cleanup with no undocumented mutation. No automatic release from hold.

<a id="l17"></a>

### L17 · LW17 preview trust

- **Requires** — S21 S11 S33 · The owner selected a separate site for the customer subdomain. Keep the dashboard in the existing product UI. Confirm the public gateway and exposure window before testing. Allow an estimated 4–6 h after setup.
- **Procedure** — [preview-domain](../../runbooks/preview-domain.md) and [customer startup](../../design/customer-preview-domains.md#single-assignment-startup-on-22-december-2026)
- **Evidence routes** — BRW-23 SEC-08 BRW-01 BRW-15 SNP-26
- **Assignment** — Verify wildcard TLS, browser trust, origin boundaries, renewal, revocation and session isolation on the approved endpoint. Confirm public exposure scope first.
- **Return** — Record domain separation, browser matrix and renewal evidence without credentials. Local issuer results alone cannot pass.

<a id="l18"></a>

### L18 · LW18 independent hosts

- **Requires** — S07 S14 S23 S24 · Two independent approved hosts, matching candidate and storage. The owner caps the entire window at 24 hours including cleanup. The [Paris inventory](../../reports/lw18-paris-inventory-2026-12-16.md) used the one-time four-hour approval. Both hosts and keys were removed.
- **Procedure** — [lw18-two-host-lab](../../runbooks/lw18-two-host-lab.md)
- **Evidence routes** — LNX-03 OPS-02 INS-06 INS-18 SNP-10 INS-03 LNX-05 LNX-17 SNP-04
- **Assignment** — Compare host fingerprints, place workloads under contention, verify isolation and restore a verified disk snapshot with the source unavailable. Include failure and cleanup cases.
- **Return** — Require independently identified physical hosts, immutable manifests, workload identity verification, capacity reconciliation and recovery evidence.

<a id="l18r"></a>

### L18R · LW18 fenced resume

- **Requires** — L18 S27 S26 · Compatible independent host pair. The [November estimate](../../lab-evidence-plan.md#lw18-m5-06) predates the 24-hour limit for the entire two-host window including cleanup. L18R remains held.
- **Procedure** — [lw18-two-host-lab](../../runbooks/lw18-two-host-lab.md) · [Durable suspend design](../../design/m5-06-durable-suspend-fenced-recovery.md)
- **Evidence routes** — CKP-08
- **Assignment** — Keep L18R held until key management and encryption before upload are verified. Use the M5-06 design and qualification matrix. Require independent proof the source cannot run before recovery. Test incompatible and ambiguous outcomes in isolation.
- **Return** — Demonstrate one live owner, verified memory and disks, reconnection and retirement. A database epoch by itself never proves fencing.

## Gate reviews

Use a fresh reviewer who did not implement the work under review. Each reviewer reads every assigned milestone row and the register rows in their review column. Follow cross-milestone findings to their primary owner. Start with the prior audit as a list of questions, then use the current code and candidate evidence. Return pass, fail or blocked for each assertion, identify missing proof, and fill the [tracker sign-off template](../../implementation-tracker.md#milestone-sign-off-template) as a recommendation. A reviewer may prepare a report early. The coordinator records formal gates in dependency order. G7 also covers global release policy and the human decision ledger.

<a id="g0"></a>

### G0 · Risk qualification

Review two physical host fingerprints, the pinned component matrix, Linux and Android 100-cycle evidence, measurements and separate proceed or revise decisions. Cover M0-01, M0-02, M0-03, M0-04, M0-05, M0-06, M0-07, M0-08, M0-09, M0-10, M0-11, M0-12. Compare the [prior audit](../../reports/m0-m2-m4-exit-gate-audit-2026-11-30.md) with the exact release under review. Return any unsupported claim to its assigned owner with the smallest proof still needed.

<a id="g1"></a>

### G1 · Install and enrollment

Review the entire installer and enrollment lifecycle on a supported release, damage-free replay, authorization, forced refusal, restarts, live revocation and rollback limits. Cover M1-01, M1-02, M1-03, M1-04, M1-05, M1-06. Compare the [prior audit](../../reports/m1-exit-gate-audit-2026-11-30.md) with the exact release under review. Return any unsupported claim to its assigned owner with the smallest proof still needed.

<a id="g2"></a>

### G2 · Linux management

Review observed lifecycle, project isolation, storage, network cleanup, interrupted retries, UI events and transactional capacity across two hosts. Cover M2-01, M2-02, M2-03, M2-04, M2-05. Compare the [prior audit](../../reports/m0-m2-m4-exit-gate-audit-2026-11-30.md) with the exact release under review. Return any unsupported claim to its assigned owner with the smallest proof still needed.

<a id="g3"></a>

### G3 · Browser and persistence

Review a real desktop and software installation, reconnect and persistence, session termination, tenant denials and recoverable file transfers. Cover M3-01, M3-02, M3-03, M3-04, M3-05. Compare the [prior audit](../../reports/m3-exit-gate-audit-2026-11-30.md) with the exact release under review. Return any unsupported claim to its assigned owner with the smallest proof still needed.

<a id="g4"></a>

### G4 · Durable snapshots

Review source-unavailable second-host restore, failure integrity, immutable identity, retention and garbage collection under contention. Cover M4-01, M4-02, M4-03, M4-04, M4-05. Compare the [prior audit](../../reports/m0-m2-m4-exit-gate-audit-2026-11-30.md) with the exact release under review. Return any unsupported claim to its assigned owner with the smallest proof still needed.

<a id="g5"></a>

### G5 · Suspend and resume

Review the full checkpoint state machine, sustained I/O, mapped memory lifetime, compatible host fencing, old boot and unsupported cases. Cover M5-01, M5-02, M5-03, M5-04, M5-05, M5-06. Compare the [prior audit](../../reports/m5-exit-gate-audit-2026-11-30.md) with the exact release under review. Return any unsupported claim to its assigned owner with the smallest proof still needed.

<a id="g6"></a>

### G6 · Android support

Review managed application and viewer workflow, image and ABI matrix, ADB scope, persistence, forks and repeated resume. Cover M6-01, M6-02, M6-03, M6-04, M6-05. Compare the [prior audit](../../reports/m6-m7-exit-gate-audit-2026-11-30.md) with the exact release under review. Return any unsupported claim to its assigned owner with the smallest proof still needed.

<a id="g7"></a>

### G7 · Beta readiness

Review the installed recovery drill, outage matrix, support policy, capacity limits, 72-hour soak, all findings and the named human security review. Cover M7-01, M7-02, M7-03, M7-04, M7-05, M7-06. Compare the [prior audit](../../reports/m6-m7-exit-gate-audit-2026-11-30.md) with the exact release under review. Reconcile every unresolved blocker and the scope of every exception. Only the owner can issue the human security decision.
