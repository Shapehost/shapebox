# Findings register triage: next work that needs no owner decision (4 December 2026)

Read-only research. No code or register change is made here. Base:
`origin/codex/network-retention-integration` at `9da9d1c6` (PR #874 merged), register
[`docs/security/findings-register.md`](../security/findings-register.md) with 655 rows:
163 `open`, 47 `needs-lab-evidence`, 49 `accepted-risk-proposed` and 396 `fixed`. All 259
non-fixed rows were classified (appendix).

Classes:

- **A**: fixable now without an owner decision (a clear fail-closed fix or a missing test).
- **B**: needs lab evidence that unprivileged containers on the lab host can produce (labci;
  not lab01, not lab02, no real guest).
- **C**: needs an owner or human decision. **C (lab window)** marks rows that need lab02, a
  real Firecracker guest, an Android-capable host or a second host: scheduling that window is
  the owner's call.
- **D**: obsolete or already fixed; the register needs a correction. **D?** is probable and
  needs one confirmation.
- **X**: excluded by the brief: awaiting the owner or in flight (CKP-101, CKP-102, CKP-103,
  CKP-104, BRW-80, OPS-36), in an open PR ([#865](https://github.com/ccycv/agents-cloud/pull/865)
  LNX-18/LNX-19, [#772](https://github.com/ccycv/agents-cloud/pull/772) BRW-31,
  [#697](https://github.com/ccycv/agents-cloud/pull/697) GOV-01), or an M5/REV_S5 lab window
  (CKP-01, CKP-04, CKP-07, CKP-09). CKP-110 is already `fixed` (#923). The superseded-op probe-noise
  finding has no register row yet.

Open PRs checked on 2026-12-04 (`gh pr list`): #927, #902, #865, #792, #772, #697, #608, #559,
#511. None duplicates an item ranked below.

Counts: A 11, B 11, C 138, C (lab window) 76, D 4, D? 5, X 14.

The register is almost entirely blocked on owner decisions and lab windows. The no-decision work
is small: one high row (SEC-07), a few medium rows in publications (SNP-06, SNP-13, SNP-56,
SNP-14) and a hardening and test tail (SEC-86, SEC-82, BRW-11). The (B) items are measurements
and flake checks that labci can run while the gate is open.

## Top 10 (A) and (B) items, ranked

Ranked by proposed severity, then by how much each closes, then by size. Sizes: S (under a day),
M (one to three days), L (about a week), XL (more).

| # | Row | Class | Severity (proposed) | Size | One line |
|---|---|---|---|---|---|
| 1 | [SEC-07](../security/findings-register.md#sec-07) | A | high | M | The remaining audit producers that design §7 does not gate |
| 2 | [SNP-06](../security/findings-register.md#snp-06) + [SNP-13](../security/findings-register.md#snp-13) | A | medium | L | Credential-holder slice S3 (opt-in enforcement), then S4 and S5 |
| 3 | [SNP-56](../security/findings-register.md#snp-56) (b), (c) | A | medium | S–M | Log the restore failure class; one failing restore must not block the node's others |
| 4 | [SEC-86](../security/findings-register.md#sec-86) | A | low | L | Open journal directories by descriptor; empty the SEC-86 known-defect skips |
| 5 | [SNP-14](../security/findings-register.md#snp-14) | B | medium | M | Object-store storage-full behaviour on an S3-compatible container |
| 6 | [BRW-11](../security/findings-register.md#brw-11) | A | low | S | Helper children inherit `NOTIFY_SOCKET` |
| 7 | [SEC-82](../security/findings-register.md#sec-82) | A | low | M | Remaining hostile-path fixtures (tests only) |
| 8 | [SEC-28](../security/findings-register.md#sec-28) | B | medium | M | Shared rate-limit budgets under several CP processes |
| 9 | [OPS-18](../security/findings-register.md#ops-18) | B | low | M | Restore artifact verification cost at scale |
| 10 | [TST-003](../security/findings-register.md#tst-003), [TST-015](../security/findings-register.md#tst-015), [TST-025](../security/findings-register.md#tst-025), [TST-030](../security/findings-register.md#tst-030), [TST-012](../security/findings-register.md#tst-012) | B | medium/low | S | One labci sweep: close or reproduce the old OOM and flake rows |

Next after the ten: [CKP-10](../security/findings-register.md#ckp-10) slice S1 (A, medium, XL; see
below), [TST-017](../security/findings-register.md#tst-017) (A, low, S: seeded-row upgrade test for
migration 0026), [SEC-20](../security/findings-register.md#sec-20) (B, low, S: login timing
measurement), [INS-12](../security/findings-register.md#ins-12) (B, medium, M: Compose CP smoke on
native amd64) and [BRW-36](../security/findings-register.md#brw-36) (A, low, S: operator recovery
for a partial download, docs only).

### 1. SEC-07: remaining audit producers (A, high, M)

Locations: `internal/audit/guard_test.go:35-42` (the two `pending:` sites:
`internal/machines/publication_retention.go *` "publication tombstone and revoke, slice S4" and
`internal/machines/publication_restore.go machine.restore.publication` "publication restore,
slice S4"); `internal/audit/actions.go` (the closed action registry);
[`docs/design/audit-log.md`](../design/audit-log.md) §2.2 and §8. The register row lists what is
still to build. The MAC, anchors, CLI writers, read API, retention, role split and fail-closed
choice need design §7 answers (Q1–Q5, Q7, Q11, Q12), so they stay (C). The row's own next step
says "the remaining S3/S4 producers need none". Plan: add the registry entries and typed
details. Record the publication tombstone, revoke, reassign and restore admissions as the last
step of each action's transaction, the same way #750, #807, #811 and #836 did. Add node
completion events for create, start, restore and the checkpoint families, plus the `failed`
completions, linked by operation ID. Turn both `pending:` guard entries into actions so the
guard fails on any new unaudited insert. Tests: one PG test per producer, replay and refusal
record nothing, held-head rollback (`ErrHeadBusy`, 503), and a mutation pass. Leave out the
rotation acknowledgement: design §2.2 only proposes it for review. Conflicts: it touches
`publication_retention.go` like #2. Merge #1 first, or have one author do both.

### 2. SNP-06 + SNP-13: credential-holder slices S3, S4, S5 (A, medium, L)

Locations: `internal/machines/publication_credential_holders.go`,
`migrations/0081_publication_credential_holders.sql`;
[`docs/design/publication-credential-holders.md`](../design/publication-credential-holders.md)
§5, headed "Slices (no decision needed)". Only the default (Q6) and the effect of rotation (Q3)
are questions. Plan: S3 adds the CP setting (default off), eligibility in hand-out and
reassignment, the stranded reasons `collector_not_holder`, `collector_role_mismatch` and
`no_collector_holder`, the alert and the runbook. Then update
`docs/operator/bucket-protection.md` in the order the design gives. S4 adds the initial
collector pick when the source is not eligible. S5 adds the `credential_rotation_due` report
(report only; whether it blocks anything is Q3). Tests: refusal mutants and PG integration on
labci (vmctl PG tests need `--network container:<PG>`). Three PRs. Conflicts: #1 (the same
retention code gains audit events), and the open SNP-33 decision touches the same admission
counts.

### 3. SNP-56 (b) and (c): restore worker logging and isolation (A, medium, S–M)

Locations: `internal/nodeclient/publication_restore.go:383-409` (the loop returns at the first
failing command in sorted operation-ID order); `:413-429` (`RunPublicationRestoreWorker`: the
`onError` callback takes no error); `cmd/node-agent/main.go:474-478` (prints only
"Publication restore incomplete; …"). The row says: "either way, log the error and stop one
failing restore from blocking the node's others". Only the typed terminal failure is owner
question LW9 Q4. Plan: pass a typed failure class to the callback (for example
`integrity_mismatch`, `store_unreadable`, `transport`; never object keys or credentials) and log
it once per operation and class. In the loop, record a per-command failure and go on to the next
eligible restore instead of returning. Keep one import per pass, so admission stays serial. Add
a short per-command backoff so a permanently corrupt publication is not re-read from chunk 0
every 2 s. Tests: two queued restores where the first sorts lower and has a corrupt chunk. The
second must seal. The first must stay unsealed with its reservation and staging hold. The log
must name the class once. A mutation must restore the early return. Conflicts: none in code. If
the owner later answers Q4 with a typed terminal failure, it builds on this.

### 4. SEC-86: descriptor-based journal readers (A, low, L)

Locations: the 15 losing readers named in the row: `internal/hostruntime/network_pool_linux.go:190`,
`internal/hostruntime/guest_exec.go:62`, `internal/hostruntime/fleet.go`,
`internal/hostruntime/journal.go:157`, `internal/nodeclient/commands.go` and the node-agent
journals, and `internal/serviceinstall/`. The model to follow is the ordinary cleanup's
`openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)` below a pinned root
(`internal/hostruntime/checkpoint_cleanup_files_linux.go:80`). The race suites are
`internal/hostpath/hostpathtest/ancestors_linux.go:150-151`, with skips unless
`AGENTS_CLOUD_KNOWN_DEFECTS=fail`. Plan: pin the state root once, open each journal directory
beneath it by descriptor, then list and open records relative to that descriptor. Refuse
`EXDEV`/`ELOOP` as recovery-required, which is fail-closed and matches the winners. Do it in
three PRs (root helper, node agent, forwarding drain and serviceinstall). Each removes its
readers from the known-defect map, so the 35 race subtests pass with
`AGENTS_CLOUD_KNOWN_DEFECTS=fail`. Run as root in a labci container (not privileged) and in the
full hostruntime chunk groups. Conflicts: `internal/hostruntime/journal.go` and the node-agent
journals are hot files for the excluded CKP-101–104 and BRW-80 work, so expect rebases. Do #7
after this, or with the same author, because it extends the same fixtures.

### 5. SNP-14: object store storage-full (B, medium, M)

Locations: `internal/snapshotstore/contract_integration_test.go` (the `integration`-tagged real-S3
suite: `TestContract…OnRealS3`), `scripts/lab/control_plane_dr_drill.sh` (it already starts an
S3-compatible container). Plan: on labci, start the S3-compatible server on a small tmpfs (for
example 256 MiB) next to the test container. Publish until the store is full. Assert a typed,
retryable failure, no committed manifest or chunk index, a multipart cleanup owned by the
writer, a retained charge, and success after space is freed. Record the provider version.
Evidence only covers that server; the qualified provider (D-05) stays open, so the row becomes
partial, not fixed. Conflicts: none.

### 6. BRW-11: helper children inherit `NOTIFY_SOCKET` (A, low, S)

Locations: `internal/localhelper/notify.go:14-33` (reads `NOTIFY_SOCKET` and never unsets it),
`internal/localhelper/server.go:409`, `internal/serviceinstall/units.go:60-61`
(`Type=notify`, `NotifyAccess=main`); source `docs/reports/m3-lab02-install-2026-11-18.md:58-60`.
Plan: read the variable once at helper start, then `os.Unsetenv("NOTIFY_SOCKET")` before any
child is spawned. This is what `sd_notify(unset_environment=1)` does. Notify with the saved
value. Today the only helper child that inherits the environment is `systemctl show`
(`internal/hostruntime/cgroup_linux.go:68`); the jailer and the network tools run with an
explicit `Env`. A container test runs the helper's notify path with a fake unixgram listener and
checks that a spawned child's environment has no `NOTIFY_SOCKET` and that exactly one `READY=1`
arrives from the main PID. If the sender turns out to be a child that is not the helper, the
test names it. Conflicts: none. `NotifyAccess=main` stays.

### 7. SEC-82: remaining hostile-path fixtures (A, low, M; tests only)

Locations: `internal/hostpath/hostpathtest/records_linux.go`, `ancestors_linux.go`,
`internal/hostruntime/sec82_runtime_hostile_paths_linux_test.go`; next step in the row: "Add
fixtures for the other `readJournalFile` readers; reach `RunWithPolicy` past artifact
verification". Plan: one `hostpathtest.RunRecords` fixture per remaining `readJournalFile` reader,
and an inspection fixture with artifacts so the planted-link pass reaches `RunWithPolicy` past
verification. Any reader that loses becomes a new row, not a silent skip. Conflicts: the same
suites as #4. Sequence it after #4.

### 8. SEC-28: shared budgets under several CP processes (B, medium, M)

Locations: [`docs/operator/request-limits.md`](../operator/request-limits.md) (Shared budgets),
[`docs/reports/cross-process-rate-limits-2026-11-18.md`](cross-process-rate-limits-2026-11-18.md),
migration 0065. Plan: in one labci network, run Postgres 16 and three control-plane processes
behind a simple round-robin proxy container. Drive login, password, node redeem, ticket and
project-mutation floods from a load container. Show that each shared budget holds across
processes and restarts, and that the per-process tiers stay per process. Record p50 and p99 so
the defaults can be tuned. The preview gateway's rate limit and real-proxy topology stay (C).
Conflicts: none.

### 9. OPS-18: artifact verification at scale (B, low, M)

Locations: [#332](https://github.com/ccycv/agents-cloud/pull/332) body (Open), `cmd/control-plane-recovery`
(`verify-restore`), [`docs/runbooks/control-plane-dr-drill.md`](../runbooks/control-plane-dr-drill.md).
The non-superuser half is fixed by [#726](https://github.com/ccycv/agents-cloud/pull/726), but
the row's status cell still says `open` (see the D list). Plan: seed PG and an S3-compatible
container with synthetic publications (for example 1, 10 and 50 GiB of referenced logical bytes).
Time `verify-restore` and record read bytes, wall time and memory. Turn the result into a
documented bound or a design note for incremental verification. Conflicts: none.

### 10. One labci sweep for the old OOM and flake rows (B, S)

Rows: TST-003 (checkpoint `-race` OOM in a 3.8 GB Docker VM; labci now allows 4 GiB per run on
a 32-core amd64 host), TST-015 (`TestOrdinaryCleanupExplicitRepairPreservesPriorIntents`,
`TestOrdinaryResumeRecoveryDeliveryRetainsHistoryAndRequiresIssuedGrant`), TST-025
(`TestOrdinaryResumeCleanup*` fixture deadlines), TST-030 (combined `httpapi` `-race` run) and
TST-012 (drained-output deadlock). Plan: one background labci run per package, at the current
base: `-race` once for `./internal/checkpoint`, and `-count=20` (with `-race` where the row
used it) for the named tests. LABCI_PG=1 is needed for the machines tests. A clean run closes
the row; a failure becomes a fix item with its log. Conflicts: none. Uses queue slots only.

### Not in the top 10: CKP-10 slice S1

Design [`docs/design/checkpoint-damaged-recovery.md`](../design/checkpoint-damaged-recovery.md)
§7.3 marks S1 (read-only diagnosis: helper probe, node delivery, CP record, operator read)
"none" for dependencies. It is still XL: a new grant scope, a helper route, a migration
(`checkpoint_damage_diagnoses`) and the D5 repeat rule, whose numbers §2.1 leaves to a human.
It is also adjacent to the excluded CKP-101 and CKP-102 work and to the M5 freeze. Start it
only after the coordinator confirms that none of those collide.

## (D) Register corrections

| Row | Correction | Evidence |
|---|---|---|
| [TST-023](../security/findings-register.md#tst-023) | `fixed`: the test now passes `provenance={'shape': {}, …}` | `7148b8ce` (2026-11-17, ancestor of the base); `python3 -m unittest test_generation_metrics_capture…test_real_fixture_hook_runs_after_restart_before_node_start` in `scripts/lab`: OK; tracker line 619 "Fixed stale `test_generation_metrics_capture` provenance fixture" |
| [TST-029](../security/findings-register.md#tst-029) | `fixed`/obsolete: the composition it waited on merged | [#286](https://github.com/ccycv/agents-cloud/pull/286) (`310fc111`, 2026-11-17); the Transition* tests now run in the full hostruntime chunk groups (`scripts/ci/hostruntime-chunks.sh`) |
| [GOV-03](../security/findings-register.md#gov-03) | obsolete | No remote `bootstrap/repository` ref (`git branch -r`). Outside historical reports, only tracker history (`docs/implementation-tracker.md:619`) names it, as "formerly" |
| [TST-011](../security/findings-register.md#tst-011) | close as superseded | The row's own next step: "none required for product; superseded by 4b53 acceptance" |
| [TST-020](../security/findings-register.md#tst-020) (D?) | close: a selector slip in one report | The node preview relay has tests in `internal/nodeclient/preview_relay_test.go` since [#101](https://github.com/ccycv/agents-cloud/pull/101) (`3bb4982c`), the same day as the report |
| [LAB-09](../security/findings-register.md#lab-09) (D?) | probably superseded on managed installs | `agents-cloud-network.service` restores forwarding at boot (`internal/serviceinstall/forwarding.go`, `87db3d46`; the helper `Requires=` it, `internal/serviceinstall/units.go:76`). The fence accepts an absent `/run/netns` (`internal/hostruntime/fence.go:114-118`). Confirm at the next lab reboot |
| [TST-016](../security/findings-register.md#tst-016), [TST-026](../security/findings-register.md#tst-026) (D?) | close as recorded | One-off operator or probe slips in single lab sessions. No repository code is named |
| [TST-028](../security/findings-register.md#tst-028) (D?) | close as recorded | No file in the repository outside `docs/reports/` produces `original_containers_preserved`: the check that failed was in an out-of-repo runner on the shared Colima VM. Confirm it is retired |
| [OPS-18](../security/findings-register.md#ops-18) | status cell `open` → `open (partial: #726)` | The description already says the non-superuser half is fixed by #726 |
| [SEC-04](../security/findings-register.md#sec-04) | status cell `open` → `open (partial: #702)` | The description already says "Status: partial, by #702" |
| [SEC-15](../security/findings-register.md#sec-15) | add [#887](https://github.com/ccycv/agents-cloud/pull/887) and [#896](https://github.com/ccycv/agents-cloud/pull/896) (tests only) to the partial list | #896 left the row unedited on purpose (path citation unchanged), but its new test `TestSEC15PreparationRequestAndGrantWindowsRefusedByTheirOwnCheck` is SEC-15 evidence |
| [CKP-107](../security/findings-register.md#ckp-107), [CKP-108](../security/findings-register.md#ckp-108) | name the PR in the status: `fixed (#872)` | [#872](https://github.com/ccycv/agents-cloud/pull/872) "FIX-S5: settle a transition launch refused before its spawn (CKP-108) and its root cause (CKP-107)" |
| [BRW-20](../security/findings-register.md#brw-20) | add partial evidence | The framing parsers that the guest bridge shares are fuzzed: `FuzzReadMetadata`, `FuzzReceivePayload` (`internal/guestfilestream/fuzz_test.go:60`, `:127`; `e748ab48`, SEC-14). The live signed guest-path test remains |
| [BRW-37](../security/findings-register.md#brw-37) | impact cell understates | The BRW-80 row says one uncertain commit refuses every Prepare on the machine, not only its own capacity. Re-rate it together with BRW-80 (excluded) |

All corrections change the register's status counts. After the base merge, recount the
summary and re-map citations: docscheck catches only some drift.

## (C) Questions for the owner, grouped

**Lab windows (owner schedules; C (lab window) in the appendix).**
- lab02 installed runs: BRW-03, BRW-04, BRW-06, BRW-07, BRW-16, BRW-17, BRW-18, BRW-19,
  BRW-21–BRW-27, INS-17, LNX-01, LNX-04, SNP-07, SNP-26–SNP-32, CKP-15, CKP-30–CKP-36, OPS-10,
  OPS-20, OPS-21, SEC-27, LAB-21, LAB-23, LAB-25. lab02 housekeeping: LAB-12, LAB-13, LAB-17,
  LAB-18, LAB-20.
- Real guests on a lab host: SEC-02, SEC-25, SEC-12, SEC-15 (LW13 reboot), LNX-03, BRW-02
  (privileged image builder), BRW-20, SNP-20, CKP-03, CKP-21, OPS-08.
- Second host (D-01): INS-03, LNX-05, LNX-17, SNP-04, SNP-10, CKP-08. INS-03 is the D-01
  decision itself, and SNP-04 (D-05) and CKP-08 (design §10) also wait on other decisions, so
  the appendix marks those three C. Android-capable host:
  AND-01–AND-04, SEC-26, SEC-84. Soak window: OPS-01, TST-009. TST-013's fixture fix is (A), but its proof needs the next
  real-guest run.
- Old lab VMs and installations: LAB-01, LAB-03–LAB-06, LAB-14, INS-06, INS-15.

**Tracker decisions D-03 to D-06.** D-03 licence: REL-04, REL-06. D-04 custody, IdP and preview
domain: REL-02, INS-02, INS-05, INS-13, SEC-08, BRW-01, OPS-05, SNP-18. D-05 object store,
encryption and retention: SEC-03, SEC-04, SNP-02, SNP-15, SNP-17, SNP-21, SNP-23, SNP-24, OPS-03,
OPS-06. D-06 capacity and retention: OPS-02, OPS-12, OPS-14, OPS-17, OPS-19.

**Owner-only policies.** REL-01 (reporting channel), REL-07 and REL-08 (support window,
kernels), REL-03 (CP packaging), REL-12 (SBOM scope), SEC-01 (security review), GOV-02 (SSH
gateway).

**Design questions already written down.**
- Network: SEC-06 (egress model), SEC-75 (charge only a flow's first packet, and digest
  migration).
- Helper and OOM: SEC-76 (does operator stop need a grant), INS-37 and INS-40 (default
  `OOMPolicy`, release before a stop proof, auto-restart; INS-04 map), CKP-14 (restart policy
  vs retained leaves), INS-16 (live grant probe).
- Releases and install: REL-05 (anti-rollback design §6), REL-11 (format-2 default needs helper
  and lab pin updates during the M5 freeze), INS-01 and INS-07 (upgrade design §6), INS-09
  (cross-boot forwarding recovery).
- Checkpoints: CKP-02 (teardown Q4, §8), CKP-05 (fencing), CKP-06 (remaining families: Q1,
  decision B extension), CKP-17 (certificate lifetime), CKP-23 (persistent journald), CKP-24
  to CKP-28 (future designs).
- Publications: SNP-11, SNP-12, SNP-16, SNP-25.
- SNP-56 (b) and (c) are top-10 #3; the typed terminal failure is LW9 Q4.
- Sessions and browser: SEC-13 (runtime re-verification), SEC-22 (shorten or propagate
  revocation to the limiter), BRW-08, BRW-09, BRW-12, BRW-13, BRW-15.
- Ops and lab: OPS-04 (alert channel, tracing backend), OPS-13 (log shipping), LAB-02, LAB-07,
  LAB-08, LAB-16, TST-005, TST-014, TST-019, TST-022, TST-027, LNX-02, INS-10, INS-11, INS-14,
  INS-18, REL-09 (a lab01 parameter; lab01 stays off).
- Close as recorded? Their next step is "none" or "retained as failed": TST-024, LAB-10,
  LAB-19. LAB-24's next step is an installed recovery of the old retained 13345 installation:
  close it with that installation, or schedule the recovery.
- CKP-11: forwarding is the owned steady state (`ip_forward=1`) under managed forwarding since
  `87db3d46`. Close it as superseded, or still define a rollback for failed runs?

**Accept or reject the proposed risks (`accepted-risk-proposed`).** SEC-29–SEC-40, SEC-55,
REL-13, INS-19–INS-22, LNX-06–LNX-08, BRW-28–BRW-30, BRW-32, BRW-33, BRW-35, BRW-38, BRW-39,
BRW-41, SNP-33–SNP-37, CKP-29, CKP-37, CKP-38, AND-05, OPS-22–OPS-24, LAB-26–LAB-29. BRW-31 is
in draft #772. BRW-36 has a docs-only (A) part. BRW-37 goes with BRW-80.

## Appendix: every non-fixed row

| ID | Severity | Status | Class | Reason |
|---|---|---|---|---|
| [SEC-01](../security/findings-register.md#sec-01) | blocker | open | C | human security review |
| [SEC-03](../security/findings-register.md#sec-03) | blocker | open | C | Human decision D-05: encrypt or accept trust statement |
| [SEC-04](../security/findings-register.md#sec-04) | high | open | C | D-05 provider contract: decide versioning/object lock and retention, enable on the chosen provider, set `requi |
| [SEC-06](../security/findings-register.md#sec-06) | high | open | C | Human decides the accepted egress model. DNS options: (a) accept 1.1.1.1:53 as is for beta, tunnel bandwidth b |
| [SEC-07](../security/findings-register.md#sec-07) | high | open | A | top 10 #1: remaining S4 audit producers (publication tombstone/revoke/restore, completion and failed events); MAC/anchors/S5/S6 stay C (design §7 Q1-Q4, Q7, Q11, Q12) |
| [SEC-08](../security/findings-register.md#sec-08) | high | open | C | Decide preview domain (D-04), PSL registration, DNS, CAA and certificate rotation (runbook checklist); qualify |
| [SEC-12](../security/findings-register.md#sec-12) | medium | open | C (lab window) | adversarial storage pressure needs real guests (M7-04) |
| [SEC-13](../security/findings-register.md#sec-13) | medium | open | C | decide runtime re-verification |
| [SEC-15](../security/findings-register.md#sec-15) | medium | open | C (lab window) | LW13 real-reboot replay on a lab host (not a container); tests-only #887/#896 missing from the row |
| [SEC-82](../security/findings-register.md#sec-82) | low | open | A | top 10 #7: test-only fixtures for remaining readJournalFile readers and RunWithPolicy past artifact verification |
| [SEC-86](../security/findings-register.md#sec-86) | low | open | A | top 10 #4: open journal dirs by descriptor (openat2 beneath a pinned root) |
| [SEC-20](../security/findings-register.md#sec-20) | low | open | B | login response-time equality measurement with CP + PG in containers (small) |
| [SEC-22](../security/findings-register.md#sec-22) | low | open | C | shorten vs propagate revocation to limiter: product choice |
| [SEC-02](../security/findings-register.md#sec-02) | blocker | needs-lab-evidence | C (lab window) | Lab run with a real guest exceeding each limit; tune defaults; size `nf_conntrack_max` |
| [SEC-25](../security/findings-register.md#sec-25) | blocker | needs-lab-evidence | C (lab window) | Lab run with real guest image |
| [SEC-26](../security/findings-register.md#sec-26) | high | needs-lab-evidence | C (lab window) | Managed Android node run (M6) |
| [SEC-84](../security/findings-register.md#sec-84) | high | needs-lab-evidence | C (lab window) | Managed Android node run (M6), with SEC-26 and AND-03 |
| [SEC-27](../security/findings-register.md#sec-27) | high | needs-lab-evidence | C (lab window) | Run M7-02 execution-key rotation drill |
| [SEC-28](../security/findings-register.md#sec-28) | medium | needs-lab-evidence | B | top 10 #8: several CP processes sharing one PG in containers; the preview rate-limit choice stays C |
| [SEC-29](../security/findings-register.md#sec-29) | medium | accepted-risk-proposed | C | accept or reject the proposed risk |
| [SEC-30](../security/findings-register.md#sec-30) | medium | accepted-risk-proposed | C | accept or reject the proposed risk |
| [SEC-31](../security/findings-register.md#sec-31) | medium | accepted-risk-proposed | C | accept or reject the proposed risk |
| [SEC-32](../security/findings-register.md#sec-32) | medium | accepted-risk-proposed | C | accept or reject the proposed risk |
| [SEC-33](../security/findings-register.md#sec-33) | medium | accepted-risk-proposed | C | accept or reject the proposed risk |
| [SEC-34](../security/findings-register.md#sec-34) | medium | accepted-risk-proposed | C | accept or reject the proposed risk |
| [SEC-35](../security/findings-register.md#sec-35) | low | accepted-risk-proposed | C | accept or reject the proposed risk |
| [SEC-36](../security/findings-register.md#sec-36) | low | accepted-risk-proposed | C | accept or reject the proposed risk |
| [SEC-37](../security/findings-register.md#sec-37) | low | accepted-risk-proposed | C | accept or reject the proposed risk |
| [SEC-38](../security/findings-register.md#sec-38) | low | accepted-risk-proposed | C | accept or reject the proposed risk |
| [SEC-39](../security/findings-register.md#sec-39) | low | accepted-risk-proposed | C | accept or reject the proposed risk |
| [SEC-40](../security/findings-register.md#sec-40) | low | accepted-risk-proposed | C | accept or reject the proposed risk |
| [SEC-55](../security/findings-register.md#sec-55) | low | accepted-risk-proposed | C | accept or reject the proposed risk |
| [SEC-75](../security/findings-register.md#sec-75) | medium | open | C | Decide whether the flow limiters should charge only a flow's first packet (for example by also requiring an un |
| [SEC-76](../security/findings-register.md#sec-76) | low | open | C | Decide whether the operator stop path needs a grant (route it through `authorized-stop`) or is accepted as a l |
| [REL-01](../security/findings-register.md#rel-01) | blocker | open | C | owner decision: publish channel |
| [REL-02](../security/findings-register.md#rel-02) | blocker | open | C | owner decision: signing-key custody (D-03/D-04) |
| [REL-03](../security/findings-register.md#rel-03) | medium | open | C | Decide CP packaging |
| [REL-04](../security/findings-register.md#rel-04) | medium | open | C | human decision D-03 |
| [REL-05](../security/findings-register.md#rel-05) | medium | open | C | Human decisions in design §6; then slices A4–A7 (enforcing starts and override, upgrade tools, fresh install p |
| [REL-06](../security/findings-register.md#rel-06) | medium | open | C | owner decision on source hosting; add source archive |
| [REL-07](../security/findings-register.md#rel-07) | medium | open | C | owner decision |
| [REL-08](../security/findings-register.md#rel-08) | low | open | C | owner decision |
| [REL-09](../security/findings-register.md#rel-09) | low | open | C | lab01 parameter; lab01 stays off: justify or drop at matrix sign-off |
| [REL-11](../security/findings-register.md#rel-11) | low | open | C | format-2 producer default needs helper + lab pin updates (M5 freeze); signing needs REL-02 |
| [REL-12](../security/findings-register.md#rel-12) | low | open | C | SBOM scope for images/kernels: owner scope |
| [REL-13](../security/findings-register.md#rel-13) | low | accepted-risk-proposed | C | accept or reject the proposed risk |
| [INS-01](../security/findings-register.md#ins-01) | blocker | open | C | Human decisions in design §6; then implement slices U0–U3 (drained class ii) and the lab02 drill |
| [INS-02](../security/findings-register.md#ins-02) | high | open | C | Choose the IdP and its acr/amr values (D-04, INS-05) and qualify MFA and `max_age` on it; scope decision for r |
| [INS-03](../security/findings-register.md#ins-03) | high | open | C | human decision D-01: provide/authorize independent second host |
| [INS-04](../security/findings-register.md#ins-04) | high | open | C | Remainder: installed-host OOM drill (guest past its leaf limit, ancestor-limit kill, helper OOM; journal class |
| [INS-05](../security/findings-register.md#ins-05) | high | open | C | human decision D-04; org-provider deployment acceptance |
| [INS-06](../security/findings-register.md#ins-06) | medium | open | C (lab window) | dedicated-host measurements |
| [INS-07](../security/findings-register.md#ins-07) | medium | open | C | installer scope for CP unit (INS-01 upgrade design) |
| [INS-09](../security/findings-register.md#ins-09) | medium | open | C | cross-boot forwarding recovery: design choice (managed unit vs network-recover) |
| [INS-10](../security/findings-register.md#ins-10) | medium | open | C | kernel/VMM pairing provenance choice |
| [INS-11](../security/findings-register.md#ins-11) | medium | open | C | human review |
| [INS-12](../security/findings-register.md#ins-12) | medium | open | B | native amd64 is now the labci platform for every Go suite; a Compose CP smoke on the lab host would close the rest |
| [INS-13](../security/findings-register.md#ins-13) | medium | open | C | Decide session revocation policy; qualify with real provider |
| [INS-14](../security/findings-register.md#ins-14) | low | open | C | dev-only; owner to accept "document only" |
| [INS-15](../security/findings-register.md#ins-15) | low | open | C (lab window) | record pins in the next lab report |
| [INS-16](../security/findings-register.md#ins-16) | low | open | C | Decide whether live grant probe/CP invalidation is needed |
| [INS-17](../security/findings-register.md#ins-17) | high | needs-lab-evidence | C (lab window) | M1 live-machine rediscovery and revocation on lab02 (both ran once at `85718976`, rerun 9); the clean revoked- |
| [INS-18](../security/findings-register.md#ins-18) | low | needs-lab-evidence | C | Measure on dedicated host (D-02) |
| [INS-19](../security/findings-register.md#ins-19) | medium | accepted-risk-proposed | C | accept or reject the proposed risk |
| [INS-20](../security/findings-register.md#ins-20) | medium | accepted-risk-proposed | C | accept or reject the proposed risk |
| [INS-21](../security/findings-register.md#ins-21) | low | accepted-risk-proposed | C | accept or reject the proposed risk |
| [INS-22](../security/findings-register.md#ins-22) | low | accepted-risk-proposed | C | accept or reject the proposed risk |
| [INS-37](../security/findings-register.md#ins-37) | high | open | C | Decide default rendering for the next upgrade slice (map option 4); installed-host OOM drill confirms the unit |
| [INS-40](../security/findings-register.md#ins-40) | medium | open | C | Remainder: whether a recorded exit may release compute (or set a `runtime_lost` observed state) before a stop  |
| [LNX-01](../security/findings-register.md#lnx-01) | high | needs-lab-evidence | C (lab window) | installed-host run of the create family on real XFS, cgroups, netns and Firecracker; [LNX-17](../security/findings-register.md#lnx-17) to [LNX |
| [LNX-02](../security/findings-register.md#lnx-02) | medium | open | C | separate qualification scope |
| [LNX-03](../security/findings-register.md#lnx-03) | high | needs-lab-evidence | C (lab window) | full two-host M2 exit; lab hostile-guest runs (see M7-03) |
| [LNX-04](../security/findings-register.md#lnx-04) | medium | needs-lab-evidence | C (lab window) | exercise host-side validation on real node |
| [LNX-05](../security/findings-register.md#lnx-05) | medium | needs-lab-evidence | C (lab window) | Run placement/race evidence on two installed hosts |
| [LNX-06](../security/findings-register.md#lnx-06) | medium | accepted-risk-proposed | C | accept or reject the proposed risk |
| [LNX-07](../security/findings-register.md#lnx-07) | low | accepted-risk-proposed | C | accept or reject the proposed risk |
| [LNX-08](../security/findings-register.md#lnx-08) | low | accepted-risk-proposed | C | accept or reject the proposed risk |
| [LNX-17](../security/findings-register.md#lnx-17) | high | open | C (lab window) | D-01 (second compute host), then a two-host interrupted-create run |
| [LNX-18](../security/findings-register.md#lnx-18) | high | open | X | excluded: draft #865 awaiting owner N3 |
| [LNX-19](../security/findings-register.md#lnx-19) | medium | open | X | excluded: draft #865 awaiting owner N3 |
| [BRW-01](../security/findings-register.md#brw-01) | medium | open | C | Decide production ingress/preview-domain deployment |
| [BRW-02](../security/findings-register.md#brw-02) | medium | open | C (lab window) | two-build desktop image reproducibility needs the privileged image builder |
| [BRW-03](../security/findings-register.md#brw-03) | medium | open | C (lab window) | reproduce on an installed terminal path |
| [BRW-04](../security/findings-register.md#brw-04) | medium | open | C (lab window) | membership-removal / retention on installed host |
| [BRW-06](../security/findings-register.md#brw-06) | medium | open | C (lab window) | desktop candidate through M3 workflow (lab02) |
| [BRW-07](../security/findings-register.md#brw-07) | medium | open | C (lab window) | terminal failure/lifetime on installed host |
| [BRW-08](../security/findings-register.md#brw-08) | medium | open | C | multi-gateway relay is an HA scope decision |
| [BRW-80](../security/findings-register.md#brw-80) | medium | open | X | excluded: scoped hold / repair tool in flight |
| [BRW-09](../security/findings-register.md#brw-09) | low | open | C | decide whether certification needed |
| [BRW-11](../security/findings-register.md#brw-11) | low | open | A | top 10 #6: helper children inherit NOTIFY_SOCKET; unset it in the helper |
| [BRW-12](../security/findings-register.md#brw-12) | low | open | C | decide if expected |
| [BRW-13](../security/findings-register.md#brw-13) | low | open | C | define latency SLO |
| [BRW-15](../security/findings-register.md#brw-15) | low | open | C | preview suspend/wake scope |
| [BRW-16](../security/findings-register.md#brw-16) | blocker | needs-lab-evidence | C (lab window) | Installed run with two ordinary accounts in distinct projects plus live membership revocation (M3 step 3 / M1  |
| [BRW-17](../security/findings-register.md#brw-17) | high | needs-lab-evidence | C (lab window) | rerun step 3 on a quiet Docker VM (done once at `85718976`, rerun 9); W1 at release N in LW2 if the sign-off m |
| [BRW-18](../security/findings-register.md#brw-18) | medium | needs-lab-evidence | C (lab window) | crash/reboot windows need installed host |
| [BRW-19](../security/findings-register.md#brw-19) | medium | needs-lab-evidence | C (lab window) | run helper-crash qualifier |
| [BRW-20](../security/findings-register.md#brw-20) | medium | needs-lab-evidence | C (lab window) | partial correction: framing parsers shared with the guest bridge are fuzzed (e748ab48, SEC-14); the live signed guest-path test needs a real guest |
| [BRW-21](../security/findings-register.md#brw-21) | medium | needs-lab-evidence | C (lab window) | live transport-loss/crash injection on installed node |
| [BRW-22](../security/findings-register.md#brw-22) | medium | needs-lab-evidence | C (lab window) | live membership-removal revocation case |
| [BRW-23](../security/findings-register.md#brw-23) | medium | needs-lab-evidence | C (lab window) | broader hostile-guest/revocation runs |
| [BRW-24](../security/findings-register.md#brw-24) | medium | needs-lab-evidence | C (lab window) | live stress/failure matrix: run the stream driver on an installed host to the relay bound (LW2 case S1, [load  |
| [BRW-25](../security/findings-register.md#brw-25) | medium | needs-lab-evidence | C (lab window) | inject deterministic in-flight crash to exercise UNKNOWN branch |
| [BRW-26](../security/findings-register.md#brw-26) | low | needs-lab-evidence | C (lab window) | browser absolute-lifetime lab check |
| [BRW-27](../security/findings-register.md#brw-27) | low | needs-lab-evidence | C (lab window) | rerun cold navigation check |
| [BRW-28](../security/findings-register.md#brw-28) | medium | accepted-risk-proposed | C | accept or reject the proposed risk |
| [BRW-29](../security/findings-register.md#brw-29) | medium | accepted-risk-proposed | C | accept or reject the proposed risk |
| [BRW-30](../security/findings-register.md#brw-30) | medium | accepted-risk-proposed | C | accept or reject the proposed risk |
| [BRW-31](../security/findings-register.md#brw-31) | medium | accepted-risk-proposed | X | excluded: draft #772 (cgroup PTY cleanup) |
| [BRW-32](../security/findings-register.md#brw-32) | low | accepted-risk-proposed | C | accept or reject the proposed risk |
| [BRW-33](../security/findings-register.md#brw-33) | low | accepted-risk-proposed | C | accept or reject the proposed risk |
| [BRW-35](../security/findings-register.md#brw-35) | low | accepted-risk-proposed | C | accept or reject the proposed risk |
| [BRW-36](../security/findings-register.md#brw-36) | low | accepted-risk-proposed | A | doc only: operator recovery for a partial download file (row next: "document operator recovery"); acceptance itself C |
| [BRW-37](../security/findings-register.md#brw-37) | low | accepted-risk-proposed | C | goes with the excluded BRW-80; impact cell understates (see D list) |
| [BRW-38](../security/findings-register.md#brw-38) | low | accepted-risk-proposed | C | accept or reject the proposed risk |
| [BRW-39](../security/findings-register.md#brw-39) | low | accepted-risk-proposed | C | accept or reject the proposed risk |
| [BRW-41](../security/findings-register.md#brw-41) | low | accepted-risk-proposed | C | accept or reject the proposed risk |
| [SNP-02](../security/findings-register.md#snp-02) | high | open | C | human decision D-05; qualify chosen provider; live lab acceptance |
| [SNP-04](../security/findings-register.md#snp-04) | high | open | C | second host (D-01) and independent object store (D-05) |
| [SNP-06](../security/findings-register.md#snp-06) | medium | open | A | top 10 #2: slice S3 enforcement, opt-in (design §5 "no decision needed"); S4, S5 follow; default is Q6 (C) |
| [SNP-07](../security/findings-register.md#snp-07) | medium | open | C (lab window) | managed compressed publication qualification |
| [SNP-08](../security/findings-register.md#snp-08) | medium | open | B | fairness across pending publication jobs: CP + PG + fake node in containers; partly design (global slot) |
| [SNP-10](../security/findings-register.md#snp-10) | medium | open | C (lab window) | needs an independent host (D-01) |
| [SNP-11](../security/findings-register.md#snp-11) | medium | open | C | interrupted capture/restore repair needs a repair design |
| [SNP-12](../security/findings-register.md#snp-12) | medium | open | C | memory policy before enabling v2 (feature off) |
| [SNP-13](../security/findings-register.md#snp-13) | medium | open | A | with SNP-06 S3 (no_collector_holder) and S5 report; Q3 blocking stays C |
| [SNP-14](../security/findings-register.md#snp-14) | medium | open | B | top 10 #5: storage-full on an S3-compatible container with a small tmpfs, via the snapshotstore contract suite |
| [SNP-15](../security/findings-register.md#snp-15) | medium | open | C | provider (D-05) |
| [SNP-16](../security/findings-register.md#snp-16) | medium | open | C | validation-cost design (fs-verity unavailable) |
| [SNP-17](../security/findings-register.md#snp-17) | medium | open | C | retention policy (D-05/D-06) |
| [SNP-18](../security/findings-register.md#snp-18) | medium | open | C | rotation design (Q3 of holders, D-04) |
| [SNP-20](../security/findings-register.md#snp-20) | medium | open | C (lab window) | live consistency tests need guests |
| [SNP-56](../security/findings-register.md#snp-56) | medium | open | A | top 10 #3: halves (b) log typed error and (c) one failing restore must not block others; typed terminal failure is owner Q4 (C) |
| [SNP-21](../security/findings-register.md#snp-21) | low | open | C | retention policy |
| [SNP-23](../security/findings-register.md#snp-23) | low | open | C | installer ca_file staging: scope with D-05 provider |
| [SNP-24](../security/findings-register.md#snp-24) | low | open | C | Product decision |
| [SNP-25](../security/findings-register.md#snp-25) | low | open | C | product decision for beta scope |
| [SNP-26](../security/findings-register.md#snp-26) | medium | needs-lab-evidence | C (lab window) | browser cert + public preview qualification on installed CP |
| [SNP-27](../security/findings-register.md#snp-27) | medium | needs-lab-evidence | C (lab window) | lab acceptance of collection-reassign |
| [SNP-28](../security/findings-register.md#snp-28) | medium | needs-lab-evidence | C (lab window) | lab/provider acceptance of sweep collection |
| [SNP-29](../security/findings-register.md#snp-29) | medium | needs-lab-evidence | C (lab window) | helper resource evidence + CP capacity/admission ceilings |
| [SNP-30](../security/findings-register.md#snp-30) | medium | needs-lab-evidence | C (lab window) | lab acceptance of tombstone/collection on installed nodes |
| [SNP-31](../security/findings-register.md#snp-31) | medium | needs-lab-evidence | C (lab window) | live lab acceptance on installed nodes |
| [SNP-32](../security/findings-register.md#snp-32) | low | needs-lab-evidence | C (lab window) | lab apply + managed v2 acceptance incl. interrupted cleanup/abort |
| [SNP-33](../security/findings-register.md#snp-33) | medium | accepted-risk-proposed | C | accept or reject the proposed risk |
| [SNP-34](../security/findings-register.md#snp-34) | medium | accepted-risk-proposed | C | accept or reject the proposed risk |
| [SNP-35](../security/findings-register.md#snp-35) | medium | accepted-risk-proposed | C | accept or reject the proposed risk |
| [SNP-36](../security/findings-register.md#snp-36) | low | accepted-risk-proposed | C | accept or reject the proposed risk |
| [SNP-37](../security/findings-register.md#snp-37) | low | accepted-risk-proposed | C | accept or reject the proposed risk |
| [CKP-01](../security/findings-register.md#ckp-01) | high | open | X | M5 lab window (100-cycle) |
| [CKP-02](../security/findings-register.md#ckp-02) | high | open | C | T3 lab drill on a deliberately failed lab02 install; Q4 decides production use; human decisions in design §8 f |
| [CKP-03](../security/findings-register.md#ckp-03) | high | open | C (lab window) | fault injection under load on a lab host with real guests |
| [CKP-04](../security/findings-register.md#ckp-04) | high | open | X | M5 lab window (100-cycle) |
| [CKP-05](../security/findings-register.md#ckp-05) | high | open | C | Reboot retirement work (M5); decide fencing |
| [CKP-06](../security/findings-register.md#ckp-06) | high | open | C | Remainder: slices of the remaining-families design; snapshot restore after a reboot (slice S2, design Q1); del |
| [CKP-07](../security/findings-register.md#ckp-07) | high | open | X | M5 lab window (installed reboot acceptance) |
| [CKP-08](../security/findings-register.md#ckp-08) | high | open | C | second host (D-01) or the lab03 decision (design Q1); design §10 questions; slices S0–S9 |
| [CKP-09](../security/findings-register.md#ckp-09) | high | open | X | M5 lab window (transition proof) |
| [CKP-10](../security/findings-register.md#ckp-10) | medium | open | A | S1 read-only diagnosis needs no decision (design §7.3) but is XL and touches the helper wire + a migration next to the excluded CKP-101..104 work; listed as #11, not top 10 |
| [CKP-11](../security/findings-register.md#ckp-11) | medium | open | C | superseded by managed forwarding? ip_forward=1 is the owned steady state since 87db3d46; owner to close or define failed-run rollback |
| [CKP-14](../security/findings-register.md#ckp-14) | medium | open | C | helper restart policy vs retained leaves (INS-04/INS-37 family) |
| [CKP-15](../security/findings-register.md#ckp-15) | medium | open | C (lab window) | running-peer preservation across helper loss |
| [CKP-17](../security/findings-register.md#ckp-17) | medium | open | C | human decision on cert lifetime vs recovery cost |
| [CKP-21](../security/findings-register.md#ckp-21) | medium | open | C (lab window) | power-loss qualification (M7) |
| [CKP-23](../security/findings-register.md#ckp-23) | low | open | C | persistent journald decision |
| [CKP-24](../security/findings-register.md#ckp-24) | low | open | C | confirm executor obligations |
| [CKP-25](../security/findings-register.md#ckp-25) | low | open | C | future recovery design |
| [CKP-26](../security/findings-register.md#ckp-26) | low | open | C | future lifecycle work |
| [CKP-27](../security/findings-register.md#ckp-27) | low | open | C | machine-idle accounting scope |
| [CKP-28](../security/findings-register.md#ckp-28) | low | open | C | follow-up design |
| [CKP-29](../security/findings-register.md#ckp-29) | low | accepted-risk-proposed | C | accept or reject the proposed risk |
| [CKP-30](../security/findings-register.md#ckp-30) | high | needs-lab-evidence | C (lab window) | qualify retention in fresh 100-cycle run |
| [CKP-31](../security/findings-register.md#ckp-31) | medium | needs-lab-evidence | C (lab window) | fresh installed acceptance of PR #161 cleanup priority |
| [CKP-32](../security/findings-register.md#ckp-32) | medium | needs-lab-evidence | C (lab window) | qualify crash recovery under default service policy |
| [CKP-33](../security/findings-register.md#ckp-33) | medium | needs-lab-evidence | C (lab window) | further fault-boundary qualification |
| [CKP-34](../security/findings-register.md#ckp-34) | medium | needs-lab-evidence | C (lab window) | Installed 100-cycle network run with deny probes |
| [CKP-35](../security/findings-register.md#ckp-35) | medium | needs-lab-evidence | C (lab window) | live stale-grant fault gate |
| [CKP-36](../security/findings-register.md#ckp-36) | low | needs-lab-evidence | C (lab window) | live lost-reply/busy injection |
| [CKP-37](../security/findings-register.md#ckp-37) | medium | accepted-risk-proposed | C | accept or reject the proposed risk |
| [CKP-38](../security/findings-register.md#ckp-38) | low | accepted-risk-proposed | C | accept or reject the proposed risk |
| [CKP-101](../security/findings-register.md#ckp-101) | medium | open | X | excluded: awaiting owner (Q1/Q4a/Q4e) |
| [CKP-102](../security/findings-register.md#ckp-102) | medium | open | X | excluded: awaiting owner (CKP-10 Q6; #913 Proposed) |
| [CKP-103](../security/findings-register.md#ckp-103) | medium | open | X | excluded: awaiting owner (S6; #899 Proposed) |
| [CKP-104](../security/findings-register.md#ckp-104) | low | open | X | excluded: awaiting owner (A/B, revoke gate, Q4) |
| [AND-01](../security/findings-register.md#and-01) | high | open | C (lab window) | Android-capable host |
| [AND-02](../security/findings-register.md#and-02) | medium | open | C (lab window) | Android-capable host |
| [AND-03](../security/findings-register.md#and-03) | high | needs-lab-evidence | C (lab window) | lab run on authorized Android-capable node |
| [AND-04](../security/findings-register.md#and-04) | medium | needs-lab-evidence | C (lab window) | fresh built candidate cold-reopen run |
| [AND-05](../security/findings-register.md#and-05) | low | accepted-risk-proposed | C | accept or reject the proposed risk |
| [OPS-01](../security/findings-register.md#ops-01) | blocker | open | C (lab window) | owner to schedule soak window; run on lab hosts with `state_canary`, node inventories and, for several tenants |
| [OPS-02](../security/findings-register.md#ops-02) | blocker | open | C | real-host report; D-06 decision |
| [OPS-03](../security/findings-register.md#ops-03) | high | open | C | Remainder: off-site copy destination (D-05; only an operator hook exists); backup retention policy decision (D |
| [OPS-04](../security/findings-register.md#ops-04) | high | open | C | alert channel/on-call and tracing backend; Grafana/Prometheus render could be done in containers (B) once routing is chosen |
| [OPS-05](../security/findings-register.md#ops-05) | high | open | C | same rotation family as the excluded OPS-36; D-04 custody, design Q5/Q7 |
| [OPS-06](../security/findings-register.md#ops-06) | high | open | C | Human decisions D-05/D-06 |
| [OPS-08](../security/findings-register.md#ops-08) | medium | open | C (lab window) | desktop sizing measurement on a real host |
| [OPS-10](../security/findings-register.md#ops-10) | medium | open | C (lab window) | real-node checks; VMM-exit hook is INS-40 (C) |
| [OPS-12](../security/findings-register.md#ops-12) | medium | open | C | Human decisions in design §7 (consumer, runtime-event window or stop writing them under D-06, operation-histor |
| [OPS-13](../security/findings-register.md#ops-13) | medium | open | C | log shipping scope |
| [OPS-14](../security/findings-register.md#ops-14) | medium | open | C | Decide operation-history retention (D-06) |
| [OPS-17](../security/findings-register.md#ops-17) | low | open | C | Decide retention (D-06) |
| [OPS-18](../security/findings-register.md#ops-18) | low | open | B | top 10 #9: artifact verification cost at scale with PG + S3 container; status cell should also say partial (#726) |
| [OPS-19](../security/findings-register.md#ops-19) | blocker | needs-lab-evidence | C | installed lab drill; D-05/D-06 objectives; managed-PG restore on an actual service (non-superuser restore sinc |
| [OPS-20](../security/findings-register.md#ops-20) | high | needs-lab-evidence | C (lab window) | run drills on installed lab node |
| [OPS-21](../security/findings-register.md#ops-21) | medium | needs-lab-evidence | C (lab window) | Run M7 key-rotation drill on installed stack |
| [OPS-22](../security/findings-register.md#ops-22) | medium | accepted-risk-proposed | C | accept or reject the proposed risk |
| [OPS-23](../security/findings-register.md#ops-23) | low | accepted-risk-proposed | C | accept or reject the proposed risk |
| [OPS-24](../security/findings-register.md#ops-24) | low | accepted-risk-proposed | C | accept or reject the proposed risk |
| [OPS-36](../security/findings-register.md#ops-36) | high | open | X | excluded: rotation design in flight |
| [LAB-01](../security/findings-register.md#lab-01) | medium | open | C (lab window) | root cause on lab host VM |
| [LAB-02](../security/findings-register.md#lab-02) | medium | open | C | renewal procedure for the historical recovery server |
| [LAB-03](../security/findings-register.md#lab-03) | medium | open | C (lab window) | e604 scoped cleanup (old lab installation) |
| [LAB-04](../security/findings-register.md#lab-04) | medium | open | C (lab window) | failed-run cleanup cause |
| [LAB-05](../security/findings-register.md#lab-05) | medium | open | C (lab window) | lab VM hang |
| [LAB-06](../security/findings-register.md#lab-06) | medium | open | C (lab window) | kvm_async_pf stall |
| [LAB-07](../security/findings-register.md#lab-07) | medium | open | C | lab parent capacity process |
| [LAB-08](../security/findings-register.md#lab-08) | medium | open | C | attribute parent drift (shared host) |
| [LAB-09](../security/findings-register.md#lab-09) | medium | open | D? | managed installs restore ip_forward at boot (agents-cloud-network.service, 87db3d46) and the fence accepts an absent /run/netns; confirm at the next lab reboot |
| [LAB-10](../security/findings-register.md#lab-10) | low | open | C | next step "none": owner to close as recorded |
| [LAB-12](../security/findings-register.md#lab-12) | low | open | C (lab window) | needs lab02 |
| [LAB-13](../security/findings-register.md#lab-13) | low | open | C (lab window) | needs lab02 (step-4 teardown) |
| [LAB-14](../security/findings-register.md#lab-14) | low | open | C (lab window) | lab reboot checklist |
| [LAB-16](../security/findings-register.md#lab-16) | low | open | C | isolate lab parent |
| [LAB-17](../security/findings-register.md#lab-17) | low | open | C (lab window) | installer preflight on lab02 |
| [LAB-18](../security/findings-register.md#lab-18) | low | open | C (lab window) | upload.py is not in the repo (lab02 tool dir); fix lands with that tool |
| [LAB-19](../security/findings-register.md#lab-19) | low | open | C | retained as failed; owner to close as recorded |
| [LAB-20](../security/findings-register.md#lab-20) | low | open | C (lab window) | needs lab02 (step-4 teardown) |
| [LAB-21](../security/findings-register.md#lab-21) | medium | needs-lab-evidence | C (lab window) | qualify exact agent+release combination in workflow (done for `85718976`; repeat for release N in LW1 and LW2) |
| [LAB-23](../security/findings-register.md#lab-23) | medium | needs-lab-evidence | C (lab window) | exercise terminal/desktop/file across restart |
| [LAB-24](../security/findings-register.md#lab-24) | medium | needs-lab-evidence | C | Complete V3 ownership lifecycle and recovery-only helper; installed recovery |
| [LAB-25](../security/findings-register.md#lab-25) | medium | needs-lab-evidence | C (lab window) | Installed certificate-recovery run |
| [LAB-26](../security/findings-register.md#lab-26) | low | accepted-risk-proposed | C | accept or reject the proposed risk |
| [LAB-27](../security/findings-register.md#lab-27) | low | accepted-risk-proposed | C | accept or reject the proposed risk |
| [LAB-28](../security/findings-register.md#lab-28) | low | accepted-risk-proposed | C | accept or reject the proposed risk |
| [LAB-29](../security/findings-register.md#lab-29) | low | accepted-risk-proposed | C | accept or reject the proposed risk |
| [TST-003](../security/findings-register.md#tst-003) | medium | open | B | top 10 #10: run ./internal/checkpoint -race on labci (4 GiB cap) and close if it fits |
| [TST-005](../security/findings-register.md#tst-005) | medium | open | C | pinned CI environment: tied to GOV-01 |
| [TST-009](../security/findings-register.md#tst-009) | medium | open | C (lab window) | soak harness remainder runs with OPS-01 |
| [TST-011](../security/findings-register.md#tst-011) | low | open | D | row itself: superseded by the 4b53 acceptance; nothing to do |
| [TST-012](../security/findings-register.md#tst-012) | low | open | B | flake sweep: drained-output test under -count; deadlock log is historical |
| [TST-013](../security/findings-register.md#tst-013) | low | open | A | the in-guest package update is still in `scripts/lab/linux_product_fixture.py:542`; making it robust (cache or bounded per-index fetch) needs no decision, but it runs in a real guest, so the proof waits for the next real-guest lab run (labci cannot run it) |
| [TST-014](../security/findings-register.md#tst-014) | low | open | C | investigate or accept (lab parent) |
| [TST-015](../security/findings-register.md#tst-015) | low | open | B | top 10 #10 (flake sweep): -count loops on labci; close or fix |
| [TST-016](../security/findings-register.md#tst-016) | low | open | D? | one-off Mac-side shell slip in a lab session; no repo code named. Propose close as recorded |
| [TST-017](../security/findings-register.md#tst-017) | low | open | A | seeded-row 0026 upgrade test (small, PG) |
| [TST-019](../security/findings-register.md#tst-019) | low | open | C | v2 disabled; before enablement (SNP-12) |
| [TST-020](../security/findings-register.md#tst-020) | low | open | D? | report-only selector slip; node preview relay tested in internal/nodeclient/preview_relay_test.go since #101 (3bb4982c) |
| [TST-022](../security/findings-register.md#tst-022) | low | open | C | lab delivery tooling choice |
| [TST-023](../security/findings-register.md#tst-023) | low | open | D | fixed by 7148b8ce (2026-11-17); test passes |
| [TST-024](../security/findings-register.md#tst-024) | low | open | C | "none unless it recurs": owner to close as recorded |
| [TST-025](../security/findings-register.md#tst-025) | low | open | B | top 10 #10 (flake sweep): rerun TestOrdinaryResumeCleanup* on labci |
| [TST-026](../security/findings-register.md#tst-026) | low | open | D? | one-off probe expectation in a 2026-11-14 executor run; propose close as recorded |
| [TST-027](../security/findings-register.md#tst-027) | low | open | C | operator decision on Colima profile |
| [TST-028](../security/findings-register.md#tst-028) | low | open | D? | the all-container `original_containers_preserved` check was in an out-of-repo Mac-side runner (only its evidence JSON is in the repo); propose close as recorded |
| [TST-029](../security/findings-register.md#tst-029) | low | open | D | composition merged by #286 (310fc111); Transition* tests run in the full hostruntime chunk groups |
| [TST-030](../security/findings-register.md#tst-030) | low | open | B | top 10 #10 (flake sweep): -race -count on ./internal/httpapi |
| [GOV-01](../security/findings-register.md#gov-01) | high | open | X | excluded: #697 awaiting owner (required checks) |
| [GOV-02](../security/findings-register.md#gov-02) | low | open | C | SSH gateway decision (M7-06) |
| [GOV-03](../security/findings-register.md#gov-03) | low | open | D | no remote ref left; only historical reports and tracker history name bootstrap/repository |
