# G2 plan: freeze, review and merge `codex/network-retention-integration` into `main` (6 December 2026)

This is a plan. It is not the review, and it changes no code, register row, ref, tag or branch
setting. It implements owner decision **G2** ([decisions brief](../decisions-brief.md), batch row
"G2 integration-branch review", 2026-12-05, "Yes, after W6"): freeze an M5 candidate SHA of
`codex/network-retention-integration`, review it by area against the
[findings register](../security/findings-register.md), then merge it into `main` with a merge
commit. The owner approves the final merge. G2 also prunes the stale bootstrap ref (GOV-03). It is
the second half of [GOV-01](../security/findings-register.md#gov-01). M5 is complete (W6 PASS, step 15
PASS), so G2's "after W6" condition is met.

Measured on 6 December 2026 against `origin/main` = `b3ae8be2` and
`origin/codex/network-retention-integration` = `4b79667b` (PR #972 merged).

## 1. Divergence

| Measure | Value |
|---|---|
| `git log --oneline main..origin/codex/network-retention-integration \| wc -l` | **4712** commits (1616 merges; 812 on the first-parent line), 2026-11-15 to 2026-12-06 |
| Commits on `main` not on the integration branch | **0** |
| Merge base | `b3ae8be2fa4f5954323408b731a929a97212aef8` = the tip of `main` (PR #162, 2026-11-15) |
| Conflicts | **None.** `main` is an ancestor of the integration branch. `git merge-tree --write-tree origin/main <tip>` exits 0 and writes tree `e38cdf78…`, the integration tip's own tree. A merge commit therefore changes `main`'s tree to exactly the candidate's tree |
| Diff | 3611 files, +744,517 / −3,909 lines; 13 binary files (APK test fixtures under `internal/androidops/testdata/apk/`) |
| `go.mod` / `go.sum` | `go.mod` unchanged: no new direct Go module dependency since `main` |
| Migrations | `main` ends at `0042`; the candidate adds `0043`–`0091` (49 files). 0001–0091 are contiguous with no duplicate number, no `0001`–`0042` file is modified, and `migrations.Version` is 91. Forward-only (INS-01) |
| Branch protection | `main` and the integration branch both report `protected: false`; no rulesets; the repository is private. No `.github/workflows` on the integration branch (it lives in #697) |
| Tags | The repository has no tags |

Changed lines by top-level area (added lines; deletions are negligible):

| Area | Files | Added | of which `_test.go` |
|---|---:|---:|---:|
| `internal/hostruntime` | 588 | 115,204 | 70,568 |
| `scripts/lab` | 444 | 106,313 | (Python, lab only) |
| `docs/reports` | 374 | 69,268 | — |
| `internal/m3teardown` | 128 | 62,112 | 19,084 |
| `internal/machines` | 312 | 57,061 | 35,878 |
| `docs/runbooks` | 64 | 38,499 | — |
| `internal/nodeclient` | 185 | 35,163 | 23,555 |
| `internal/httpapi` | 159 | 22,020 | 15,157 |
| `internal/localhelper` | 148 | 17,875 | 12,495 |
| `docs/design` | 17 | 11,260 | — |
| `internal/cprecovery` | 33 | 10,230 | 5,636 |
| `internal/checkpoint` | 60 | 9,527 | 6,148 |
| `internal/soak` | 17 | 8,412 | 4,096 |
| `migrations` | 94 | 8,059 | 4,957 |
| `internal/m5purge` | 16 | 7,690 | 4,441 |
| `packaging` | 13 | 7,211 | — |
| about 200 other paths | ~1,000 | ~157,000 | — |

The per-review-area totals in §3 add up to the whole diff (744,517 lines; the one-line `README.md` change is the only path outside the eight areas).

## 2. Candidate SHA and freeze

**Provisional candidate: `4b79667bfe3013cbbb261979b041d11337855096`** (integration tip, PR #972
merged; tree `e38cdf7861cb64b1b90a9400662e6b3594d01b44`).

Open pull requests that target the integration branch on 6 December:

| PR | What | In the candidate? |
|---|---|---|
| [#697](https://github.com/ccycv/agents-cloud/pull/697) | GOV-01 hosted CI (`.github/workflows/ci.yml`, `docs/ci.md`, register edit). 11 hosted checks green, but at a head **2292 commits behind** the integration branch | **Yes, recommended**: land it first (§4.1) |
| this plan's docs PR | `docs/reports/g2-main-merge-plan-2026-12-06.md` only | Yes, if merged before the freeze |
| [#772](https://github.com/ccycv/agents-cloud/pull/772) | BRW-31 PTY cgroup kill, **draft**, product code | **No.** Retarget it to `main` after G2 |
| #511, #559, #608 | M5 G9 `REV_T*` helper-pair build markers, "DO NOT MERGE" | **Never.** The coordinator closed all three unmerged on 6 December (17:40Z); their branches are kept as records |
| #974–#982 (and later) | Product fixes and docs opened on 6 December (two drafts: #976, #979) | Only if merged before the freeze; anything later reaches `main` through the post-freeze sync (§4.5) |

Rule: **the candidate is the integration tip once #697 and this plan PR have merged** and no other
PR is being merged at that moment. The coordinator decides which of the other open PRs land
before the freeze. The coordinator records it at that moment:

```sh
git fetch origin
SHA=$(git rev-parse origin/codex/network-retention-integration)
git rev-parse "$SHA^{tree}"                       # record both in the review report
git merge-tree --write-tree origin/main "$SHA"     # must exit 0 and print the same tree
```

If nothing else merges first, `4b79667b` plus those two merges is the candidate.

**Freeze (proposed; the coordinator pushes, not a sub-agent):**

```sh
git tag -a m5-candidate-20261206 -m "G2 M5 candidate (GOV-01): $SHA" "$SHA"   # use the actual freeze date
git push origin m5-candidate-20261206
git push origin "$SHA:refs/heads/release/g2-candidate"
```

- The annotated tag is the immutable name. It would be the repository's first tag. Use the date
  the freeze actually happens in the name.
- `release/g2-candidate` exists only so that a pull request has a frozen head. Open the G2 PR as
  **`release/g2-candidate` → `main`**, not `codex/network-retention-integration` → `main`.
  Otherwise every later integration merge would silently change what is being reviewed. #138 is
  closed (M5-H1, 21 November) and targets another base, so do not reopen it. The GOV-01 row's
  "before retargeting #138 to main" wording should be updated when the freeze is recorded.
- Lock the frozen branch: no pushes, no force pushes, deletion only by the owner (branch
  protection or a ruleset once #697's protection work is done).
- Work keeps landing on the integration branch during the review. A fix that the review requires
  lands there as a normal PR. The candidate is then re-frozen (`m5-candidate-<date>-2`) and only the
  delta gets a review, in the same form as the M5 G12 delta reviews
  ([REV_S5 delta](m5-rev-s5-g12-delta-2026-12-03.md)).

## 3. Review areas

Eight areas, each sized for one reviewer. LOC are added lines in `main..candidate`, split into
non-test source, tests (`_test.go`, `scripts/lab/test_*.py`), docs (`.md`) and data (testdata,
JSON, PNG, APK). `internal/hostruntime` is split by file prefix: `checkpoint_*` and `ordinary_*`
go to A2, every other file to A1. Register counts come from mapping each of the 675 rows to one
area: by group, with the explicit moves named in each area (counts at the candidate:
140 open, 50 needs-lab-evidence, 56 accepted, 429 fixed). A row named explicitly in an area
belongs there; every other row goes to its group's default area. A scripted re-check of the
register at `4b79667b` puts each of the 675 rows in exactly one area and reproduces every area
count below. "Unresolved blocker/high" lists the `blocker` and `high` rows that are `open` or
`needs-lab-evidence` (*nle*). "Accepted" counts `accepted-risk` (54) and `accepted-risk-proposed`
(2).

### How every area is reviewed

The review is **register-driven and boundary-focused, not a line-by-line read** of 744k lines.
Record that as a limitation in the review report, next to the G3 self-review limitation. For each
area the reviewer:

1. Reads the area's **non-test source** at the candidate, trust boundaries first (authorization,
   privileged helper calls, path handling, secret handling, persistent state transitions).
2. For every `fixed` row of the area that is `blocker` or `high`, and a sample of at least one in
   five of the others: confirms the named fix is present at the candidate (code and a regression
   test that would fail without it). A fix missing from the candidate is a **merge blocker**.
3. For every `open`, `needs-lab-evidence` and `accepted-risk` row: confirms the row still describes
   the candidate. A row the code has silently fixed, or made worse, is register drift; fix the
   register in a follow-up PR.
4. Runs the area's tests on labci (or reads the hosted CI result once #697 is in, §4.1) at the
   frozen SHA, and matches every failure against the known environmental list
   ([labci clean-base failures](../testing/hostruntime-test-environment.md); #880, #881, #882;
   flaky `guestfilestream` deadline tests; TST-137 timeouts). An unexplained failure is a blocker
   until explained.
5. Writes new findings as proposed register rows: **merge-blocking** or **register-only**.

**Merge-blocking** means: a secret in history; a build, vet or gofmt failure; an unexplained test
failure; a `fixed` row whose fix is absent; or a new unregistered `blocker`/`high` defect that a
merge into `main` would make worse. **Not merge-blocking**: the register's open beta blockers
(SEC-01, SEC-02, SEC-25, OPS-01, REL-02, …). Merging into `main` is not a release and not the
M7-06 beta gate; those rows stay open and tracked.

**Owner decision, 6 December 2026, recorded verbatim:**

> "Don't block main": open beta-blocker rows do NOT block the main merge; the area review must
> still find no unreviewed defects.

In practice: every defect the review finds is either fixed and delta-reviewed before the merge,
or written up as a register row with a severity and a merge-blocking or register-only
classification. A finding that is not yet in the register, or not yet classified, blocks the
merge.

Each reviewer works from a detached worktree pinned to the frozen SHA and reports one section of
`docs/reports/g2-candidate-review-<date>.md`.

### A1. Host runtime and helper boundary (excluding checkpoints)

- **Packages:** `internal/hostruntime` (all but `checkpoint_*`, `ordinary_*`: reboot retirement
  ~12k source lines, persistent install, network, qualification history, tenant, fleet, journal),
  `internal/localhelper`, `internal/hostpath`, `internal/hoststack`, `internal/vmm`,
  `internal/sharedlimit`, `internal/idleexit`, `internal/createkill`, `internal/faultnet`,
  `internal/runtimeprofile`, `internal/networkprofile`, `internal/execidentity`,
  `internal/guestprobe`, `internal/labnetwork`, `cmd/reboot-inventory-inspect`, `cmd/lab-create-kill`,
  `cmd/lab-guest-probe`, `cmd/lab-network-*`.
- **LOC:** 35,206 source, 70,452 test, 2,003 data (530 files).
- **Register (42 rows: 20 open, 8 needs-lab-evidence, 4 accepted, 10 fixed):** LNX (all);
  guest-isolation SEC rows (SEC-02 **B**, SEC-25 **B**, SEC-06, SEC-12, SEC-13, SEC-15, SEC-75,
  SEC-76, SEC-82, SEC-90); INS-04, INS-37, INS-40; reboot and helper-loss CKP rows (CKP-05, CKP-06,
  CKP-07, CKP-09, CKP-14, CKP-15, CKP-28, CKP-102). Unresolved blocker/high (open, or
  needs-lab-evidence marked *nle*): SEC-02 **B** *nle*, SEC-25 **B** *nle*, INS-04, INS-37,
  LNX-01 *nle*, LNX-03 *nle*, LNX-17, LNX-18 *nle*, CKP-05, CKP-06, CKP-07, CKP-09.
- **Checklist:**
  - Every privileged helper route requires a valid execution grant. SEC-76 (plain stop route) is
    the only known exception; `FuzzHelperRoutes` covers the route table.
  - Descriptor-relative opens on every reader and writer named in SEC-65/SEC-82/SEC-86/SEC-90; the
    `hostpath` inventory analyzer and its guard tests pass and their limits match the rows.
  - Per-guest egress limits and anti-spoofing rules match SEC-02/SEC-25/SEC-75 and the
    [threat model](../security/threat-model.md) (rule level only; no real-guest evidence is
    claimed).
  - Interrupted-create cleanup matches the N3 decision for LNX-18/LNX-19 (pinned identity before the
    first kernel object; by-name removal only under the owner lock with the dead-helper proof).
  - Reboot inventory families and the reboot contract match CKP-06/CKP-07. The reviewer lists, but
    does not answer, the contract's Q1–Q11 (G3 is the owner's).
  - Helper unit `OOMPolicy` and memory limits match INS-37/INS-04 and the U4 decision.
  - Helper-created trees stay `0:61002` (console tail, `/run/netns`), never root-only.
  - For helper code that ran on lab02, read the
    [REV_S5 G12 delta review](m5-rev-s5-g12-delta-2026-12-03.md) and the earlier `REV_S*` reviews
    in [`m5-rev-s-review.md`](../runbooks/m5-rev-s-review.md) first. They cover the helper/node
    builds that ran on lab02 (the `release/m5-rev-s*-base` branches), not the integration tip; review
    only what differs.
- **Tests (labci, `TMPDIR=/root/tmp` and machine-id preamble):** hostruntime groups `reboot`, `qhist`,
  `qhist-renewals`, `qhist-pool`, `rest` of `scripts/ci/hostruntime-chunks.sh`, each its own run
  (`qhist-renewals` and `qhist-pool` need `-timeout 110m`); `./internal/localhelper/...`,
  `./internal/hostpath/...`, `./internal/hoststack/...`, `./internal/vmm/...`,
  `./internal/sharedlimit/...`, `./internal/idleexit/...`, `./internal/createkill/...`,
  `./internal/faultnet/...`, `./internal/guestprobe/...`. Privileged real-boot tests: none required
  (no Colima; the Mac's Colima disk is full); cite W6 evidence instead.
- **Estimate:** 4 reviewer-days; about 6 lab lane-hours.

### A2. Checkpoints, recovery, snapshots, publications and S3

- **Packages:** `internal/hostruntime/checkpoint_*`, `ordinary_*` (~19k source lines),
  `internal/checkpoint`, `internal/snapshotstore`, `internal/snapshotpublication`,
  `internal/snapshotexport`, `internal/publicationconfig`, `internal/transitiontest`,
  `internal/revs3frozen`, `internal/qualificationtest`, `internal/allowretryfixture`.
- **LOC:** 25,519 source, 30,736 test, 2,795 data (376 files).
- **Register (163 rows: 32 open, 14 needs-lab-evidence, 10 accepted, 107 fixed):** CKP (other than
  the A1 and A4 rows), SNP (other than SNP-23), SEC-03, SEC-04. Unresolved high: SEC-04, SNP-02,
  SNP-04, CKP-01, CKP-03, CKP-04, CKP-08, CKP-30 *nle*.
- **Checklist:**
  - Checkpoint store integrity and same-inode damage (CKP-101 open), integrity recovery,
    quarantine and disposal; resume retirement and the missing cancel (CKP-103); ordinary-resume
    cleanup; transition preparation and launch. Each `fixed` CKP high has its regression test.
  - Checkpoint holds and the revoke gate (CKP-104 accepted, #957) are released only by the paths
    the row names.
  - Publication collection bounds and starvation (SNP-01/03/05/09 fixed by #412/#637), journal
    retention, cancel debt (SNP-28), remote GC (SNP-30/31).
  - Object-store contract matches D-05: bucket versioning required (SEC-04), the trust statement
    instead of encryption (SEC-03), storage-full behaviour (SNP-14), credential holders
    (SNP-06/13, design only).
  - S3 client behaviour: `Expect: 100-continue` is set with the request `Proto`, and MinIO and
    SeaweedFS differences are handled.
- **Tests:** hostruntime groups `death-a`, `death-b`, `death-c`, `io-a` … `io-h`, `io-rest`,
  `transfer`, `checkpoint` (14 runs; on the loaded host split `death-a` and the `io-*` groups by
  sequence from the start, up to `-timeout 110m` each); `./internal/checkpoint` (about 37 min);
  `./internal/snapshotstore/...` with a MinIO **and** a SeaweedFS sidecar in the Go container's
  network namespace; `./internal/snapshotpublication/...`, `./internal/snapshotexport/...`.
- **Estimate:** 3.5 reviewer-days; about 25 lab lane-hours (the I/O matrix dominates).

### A3. Control plane: machines, HTTP API, auth, audit, migrations, recovery, metrics

- **Packages:** `internal/machines`, `internal/httpapi` (including the embedded browser pages;
  vendored JS is in A6), `migrations`, `internal/auth`, `internal/authpolicy`, `internal/audit`,
  `internal/executiongrant`, `internal/securityepoch`, `internal/ratelimit`, `internal/operations`,
  `internal/config`, `internal/oidclogin`, `internal/cprecovery`, `internal/metrics`,
  `internal/telemetry`, `internal/diagnostics`, `cmd/control-plane`, `cmd/control-plane-recovery`,
  `packaging/prometheus`.
- **LOC:** 45,979 source, 72,515 test, 11 data (711 files). The largest source area. Split it
  between two reviewers (machines + migrations; httpapi + auth + audit + recovery) if the schedule needs it.
- **Register (108 rows: 16 open, 2 needs-lab-evidence, 19 accepted, 71 fixed):** SEC rows not in
  A1/A2/A4/A6 (authorization, sessions, limits, SEC-07 audit, SEC-01 **B** threat model), OPS rows
  not in A4/A8, INS-02, INS-05, INS-13. Unresolved blocker/high: SEC-01 **B**, OPS-19 **B** *nle*,
  SEC-07, INS-02, INS-05, OPS-03, OPS-04, OPS-06.
- **Checklist:**
  - Every `httpapi` route: authentication, then membership and role, then input (SEC-35's
    accepted ordering is the only exception); cross-project denial at source (the source half of
    BRW-16); admin-only recovery and transition routes (SEC-37).
  - Migrations `0043`–`0091`: append-only, each with an integration test, no `0001`–`0042` edit,
    digest pins in `migrate.go` match the files, `Version` = 91. Upgrading a `main`-era database
    (schema 42) to 91 is tested by `migrate_integration_test.go`.
  - Audit log slices S1–S4 fail closed (K8), and the database role split is as designed.
  - `cprecovery`: a fenced restore gets fresh CA and execution keys, a takeover keeps them
    (OPS-05/OPS-19); restore without superuser (OPS-18 half).
  - Outbox growth (OPS-12) and unindexed scans (OPS-14/17) are still as the rows say.
  - Alert rules pass `promtool check rules` and `promtool test rules` (OPS-04 partial).
- **Tests:** `LABCI_PG=1`: `./internal/machines/...`, `./internal/httpapi/...`, `./migrations/...`,
  `./internal/enrollment/...` (shared with A4), each with `-tags integration` and the PG fixture rules;
  plain: `./internal/auth/...`, `./internal/audit/...`, `./internal/cprecovery/...`,
  `./cmd/control-plane/...`, `./internal/metrics/...`, `./internal/telemetry/...`. The hosted
  `PostgreSQL 16 integration (machines|httpapi|migrations|other)` and promtool jobs cover the same
  packages once #697 is in.
- **Estimate:** 4 reviewer-days (or 2 + 2); about 3 lab lane-hours.

### A4. Node agent, node client, enrollment and node PKI

- **Packages:** `internal/nodeclient`, `cmd/node-agent`, `internal/enrollment`, `internal/nodepki`,
  `internal/noderelay`, `internal/noderelaytest`, `internal/nodeteardown` (used by `vmctl`).
- **LOC:** 19,359 source, 32,891 test (286 files).
- **Register (29 rows: 3 open, 3 needs-lab-evidence, 5 accepted, 18 fixed):** INS rows not named
  in A1, A3 or A5 (INS-17 and enrollment rows), OPS-05, OPS-21, OPS-36, SEC-27, CKP-17, CKP-104.
  Unresolved high: SEC-27 *nle*, INS-17 *nle*, OPS-05, OPS-36.
- **Checklist:**
  - Enrollment, rotation and revocation: a revoked node is refused on every route, and the revoke
    gate holds (#957, CKP-104).
  - Node CA expiry detection and the CP verify-only CA (OPS-36 partial: #696, #700); the interim
    rotation procedure matches the code.
  - Execution-signer replacement keeps the original signer where the design says (OPS-21,
    SEC-27).
  - Command receipts are idempotent across node-agent restart; certificate recovery (CKP-17,
    LAB-25).
  - `nodeteardown` plans are read-only until apply, and apply is allowlisted.
- **Tests:** `./internal/nodeclient` with `-timeout 60m` (about 28.5 min alone, TST-137);
  `./cmd/node-agent/...`, `./internal/nodepki/...`, `./internal/noderelay/...`,
  `./internal/nodeteardown/...`; enrollment PG in A3.
  - *Addendum (6 December 2026, after this plan, #976):* run `./internal/nodeclient` with a tmpfs
    `TMPDIR` (`/tmp/w` on labci: about 9 min with `-race`; a disk `TMPDIR` takes about 35 min with
    `-race`), keeping `-timeout 60m`; see
    [nodeclient test environment](../testing/nodeclient-test-environment.md).
- **Estimate:** 2 reviewer-days; about 2 lab lane-hours.

### A5. Install, upgrade, release, packaging and licence

- **Packages:** `internal/serviceinstall`, `internal/installer`, `internal/release`,
  `internal/releasebuild`, `cmd/release-build`, `packaging/` (systemd, sysusers.d, control-plane,
  grafana), `fixtures/`, `tools/`, `scripts/ci/`, `examples/`, `LICENSE`, `NOTICE`, `SECURITY.md`,
  `go.mod`/`go.sum`, ignore files.
- **LOC:** 6,158 source, 7,074 test, 5,194 data/config (136 files).
- **Register (30 rows: 22 open, 1 needs-lab-evidence, 1 accepted, 6 fixed):** REL (all), INS-01,
  INS-03, INS-06, INS-07, INS-09–INS-12, INS-14–INS-16, INS-18, SNP-23. Unresolved blocker/high:
  REL-01 **B**, REL-02 **B**, INS-01 **B**, INS-03 (all open).
- **Checklist:**
  - Release archives ship only `control-plane`, `control-plane-recovery`, `node-agent`, `vmctl` and
    `guest-agent`; no `lab-*`, `soak-harness` or `android-acceptance` binary.
  - Only the disposable test signing key is referenced; no private key material is in the tree
    or history (§4.3); verification refuses unsigned and mismatched archives; anti-rollback is
    still design only (REL-05).
  - `LICENSE`, `NOTICE` and `THIRD_PARTY_NOTICES` (#956, #959) are complete: every vendored
    component under `internal/httpapi/vendor/` has its licence beside it and in the archive, and
    the SBOMs declare them (REL-11/12 gaps as recorded).
  - `service-apply` refuses existing paths (INS-01) and the #684 upgrade slice behaves as recorded;
    systemd units' hardening and `OOMPolicy` match INS-37/U4.
  - `go.mod` is unchanged since `main`, so there is no new dependency licence to clear; confirm
    with `go mod verify`.
- **Tests:** `./internal/serviceinstall/...`, `./internal/installer/...`, `./internal/release/...`,
  `./internal/releasebuild/...`, `./cmd/release-build/...`; the release-N Python suites
  (`test_release_n_*`, `test_m5_lab02_install.py`; Python 3.11 or later); one
  `release-build` run twice from the frozen SHA to compare archive digests (reproducibility).
- **Estimate:** 1.5 reviewer-days; about 1 lab lane-hour.

### A6. Browser surfaces (terminal, exec, files, desktop, preview), guest protocol and Android

- **Packages:** `internal/previewgateway`, `internal/previewrelay`, `internal/previeworigin`,
  `internal/terminalrelay`, `internal/filestreamrelay`, `internal/desktoprelay`,
  `internal/desktoprfb`, `internal/guestfilestream*`, `internal/guestprotocol`,
  `internal/guestexec*`, `internal/guestpty`, `internal/guestfile`, `internal/guestdesktop*`,
  `internal/guestpreviewbridge`, `internal/streamdriver`, `internal/streamlimit`,
  `internal/android*` (except `androidacceptance`), `cmd/guest-agent`, plus
  `internal/httpapi/vendor/` (xterm.js, noVNC with the patched `core/rfb.js`).
- **LOC:** 10,484 source, 20,755 test, 235 docs and data (211 files; the 2 changed
  `internal/httpapi/vendor/novnc` files count here, not in A3).
- **Register (97 rows: 15 open, 16 needs-lab-evidence, 13 accepted, 53 fixed):** BRW, AND, SEC-08,
  SEC-10, SEC-26, SEC-60, SEC-84. Unresolved blocker/high: BRW-16 **B** *nle*, BRW-17 *nle*,
  SEC-08, SEC-26 *nle*, SEC-84 *nle*, AND-01, AND-03 *nle*.
- **Checklist:**
  - Preview origin, SNI, cookie scope and certificate rules (#703, SEC-08); gateway rate limits
    (SEC-28); single security headers (BRW-82); attachment quota and pending pairings
    (SEC-10/SEC-60).
  - Terminal relay lifetime and reconnect (BRW-03/07/08/24/25); BRW-31 is **not** fixed in the
    candidate (#772 is a draft); the register must say so.
  - File-stream journal: one unreadable entry still blocks the machine (BRW-80), and the
    recoveries from #876/#897/#958 are present.
  - Guest parser framing bounds (BRW-20); membership removal during I/O (BRW-22).
  - Vendored JS matches `internal/httpapi/vendor/manifest.json` digests; the noVNC patch is the
    only modification (MPL-2.0 file-level obligation, REL-06).
  - Android ADB stays on loopback and the raw-access gate holds at source (SEC-26/SEC-84 rows
    need managed-node evidence; the source checks only).
- **Tests:** `./internal/preview...`, `./internal/terminalrelay/...`, `./internal/filestreamrelay/...`,
  `./internal/desktoprelay/...`, `./internal/desktoprfb/...`, `./internal/guestfilestream...`
  (the deadline tests are known flaky under load: rerun before calling a failure),
  `./internal/guestprotocol/...`, `./internal/guestexec...`, `./internal/android...`,
  `./internal/streamdriver/...`, `./cmd/guest-agent/...`.
- **Estimate:** 2 reviewer-days; about 1.5 lab lane-hours.

### A7. CLI (`vmctl`, user client) and documentation, register and tracker

- **Packages and files:** `cmd/vmctl`, `internal/userclient`, `internal/docscheck`;
  `docs/security/` (register, threat model), `docs/operator/`, `docs/design/`,
  `docs/implementation-tracker.md`, `docs/decisions-brief.md`, every topical `docs/*.md`
  (dated reports and runbooks are in A8).
- **LOC:** 5,009 source, 6,676 test, 35,221 docs (254 files).
- **Register (3 GOV rows; plus the integrity of all 675 rows):** GOV-01 (open high, closes with
  this merge), GOV-02 and GOV-03 (fixed); the
  [documentation drift](../security/findings-register.md#documentation-drift-found-while-building-the-register)
  section.
- **Checklist:**
  - `vmctl` admin commands that mutate state need explicit confirmation or a plan/apply split, and
    their output and logs never print key material (execution key handling).
  - The register's summary table recounts to 675 rows, every citation resolves (`docscheck`), and
    the header's "Snapshot: … `6bc60f68` … 18 November" line is updated to the candidate.
  - Known gaps, operator docs and tracker statuses agree with the A1–A6 results (collect the
    drift from the other reviewers and fix it in one docs PR on the integration branch, not on the
    frozen branch).
  - GOV-01 row: replace "retargeting #138" with the frozen-branch PR; move to `fixed` only after
    the owner's merge.
- **Tests:** `./cmd/vmctl/...` (`LABCI_PG=1`, with the Go container in the PG container's network
  namespace for the loopback tests), `./internal/userclient/...`, `./internal/docscheck`; repository-wide
  `gofmt -l .`, `go vet ./...`, `go vet -tags integration ./...` in a labci container.
- **Estimate:** 1.5 reviewer-days; about 1 lab lane-hour.

### A8. Lab tooling, teardown and purge, soak, dated reports and runbooks

- **Packages and files:** `scripts/lab/`, `internal/m3teardown`, `internal/m3purge`,
  `internal/m5purge`, `internal/d03teardown`, `internal/soak`, `internal/resiliencedrill`,
  `internal/androidacceptance`, `cmd/lab-m3-*`, `cmd/lab-m5-*`, `cmd/lab-d03-teardown`,
  `cmd/lab-resilience-drill`, `cmd/soak-harness`, `cmd/android-acceptance`, `output/`,
  `docs/reports/`, `docs/runbooks/`.
- **LOC:** 90,948 source (mostly Python lab drivers), 94,053 test, 93,998 docs, 30,958 data
  (1,106 files). Large but historical and lab-only.
- **Register (203 rows: 31 open, 6 needs-lab-evidence, 4 accepted, 162 fixed):** LAB, TST, OPS-01,
  OPS-02, OPS-08, OPS-20, CKP-02. Unresolved blocker/high: OPS-01 **B**, OPS-02 **B**,
  OPS-20 *nle*, CKP-02.
- **Checklist:**
  - No product package imports a lab package. Checked on 6 December: `m3teardown` is imported
    only by `cmd/lab-m3-teardown`, `cmd/lab-m5-teardown`, `m3purge` and `m5purge`; `d03teardown`,
    `m5purge`, `soak` and `androidacceptance` only by their own `cmd/`; `nodeteardown` is product
    (A4). Re-check at the candidate.
  - The M5 runbook and pinned scripts are historical: confirm they are byte-identical to their
    pinned digests. G2 changes none of them.
  - Reports and runbooks carry no secret and no digest of a secret file in plain columns; no
    `private/` path was ever tracked (§4.3).
  - The lab LAN address and lab host names appear in 81 tracked files. That is acceptable in a
    private repository. It goes on the pre-publication list for G4 (public GitHub), not on this
    merge.
  - World-writable residue rows (LAB-13/18/20) describe lab-host state, not code: no change.
- **Tests:** Python suites under `scripts/lab/` (`python3 -I -B test_*.py`, Python 3.11 or later;
  TST-140 is known flaky under load); `./internal/m3teardown/...`, `./internal/m3purge/...`,
  `./internal/m5purge/...`, `./internal/d03teardown/...`, `./internal/soak/...`,
  `./internal/resiliencedrill/...`, `./internal/androidacceptance/...`, `./cmd/lab-...`.
- **Estimate:** 1 reviewer-day; about 2 lab lane-hours.

### Totals

| Area | Source | Test | Docs + data | Rows (open / NLE / accepted / fixed) | Reviewer-days | Lab lane-hours |
|---|---:|---:|---:|---|---:|---:|
| A1 host runtime + helper | 35,206 | 70,452 | 2,004 | 20 / 8 / 4 / 10 | 4 | 6 |
| A2 checkpoints + snapshots + S3 | 25,519 | 30,736 | 2,795 | 32 / 14 / 10 / 107 | 3.5 | 25 |
| A3 control plane | 45,979 | 72,515 | 11 | 16 / 2 / 19 / 71 | 4 | 3 |
| A4 node agent + enrollment | 19,359 | 32,891 | 216 | 3 / 3 / 5 / 18 | 2 | 2 |
| A5 install + release + licence | 6,158 | 7,074 | 5,264 | 22 / 1 / 1 / 6 | 1.5 | 1 |
| A6 browser surfaces + Android | 10,484 | 20,755 | 235 | 15 / 16 / 13 / 53 | 2 | 1.5 |
| A7 CLI + docs + register | 5,009 | 6,676 | 35,221 | 1 / 0 / 0 / 2 | 1.5 | 1 |
| A8 lab tooling + reports | 90,948 | 94,053 | 124,956 | 31 / 6 / 4 / 162 | 1 | 2 |
| **Total** | 238,662 | 335,152 | 170,702 | 140 / 50 / 56 / 429 | **19.5** | **~41** |

With eight reviewers in parallel, expect **about 4 working days** of review, then a delta review if
anything had to be fixed. The labci queue sets the floor: about 41 lane-hours on a 4-CPU lane is
roughly a day of wall time at 6 concurrent lanes, while the lab host is booted into Linux. Tell the
owner in advance how long Linux must stay up (the host is dual-boot).

## 4. Prerequisites and risks

### 4.1 GOV-01 hosted CI and branch protection: do it first

Recommended order:

1. **Refresh #697 onto the integration tip** (it is 2292 commits behind). Merge the base into it
   and re-map its register edit (citations and summary counts; `docscheck` catches only some
   drift). Rerun the 11 hosted checks on the merge and merge #697 into the integration branch.
2. **The owner turns on protection** (G1): require the fast jobs (`gofmt, vet, docscheck`,
   `unit tests`, `hostruntime source guards`, `promtool check/test rules`, PostgreSQL
   `migrations`); keep `unit tests (internal/checkpoint)` (~37 min) and `machines` (~15 min)
   optional; protect `main`, the integration branch and `release/g2-candidate`; require PRs; and
   record the owner bypass, because one maintainer cannot approve their own PR.
3. **Then freeze.** With the workflow inside the candidate, the G2 PR to `main` runs the hosted
   suite against the frozen tree, and `main` has CI from its first protected merge.

If #697 slips, freeze without it and retarget #697 to `main` after G2. That is not recommended: the
G2 PR would then have no hosted checks, and labci would have to run every package by hand. Hosted
CI never replaces the labci hostruntime groups: the workflow runs only hostruntime's source guards.

### 4.2 Migrations

No numbering conflict is possible: `main` has no migration the candidate lacks, `0001`–`0042` are
byte-identical, and `0043`–`0091` are contiguous. Risk is low because no installed deployment runs
`main`. Upgrades are forward-only (INS-01), so a database migrated to 91 cannot go back to a
`main`-era binary; nothing does that today. A3 re-checks this at the frozen SHA.

### 4.3 Secrets scan of the whole diff, including history

Merging publishes all 4712 commits to `main`, and G4 plans a public repository. A secret that was
added and later removed still ships, so the scan covers **history**, not only the tree.

- **Tool:** gitleaks v8 (8.19 or later, for the `git` and `dir` subcommands), installed by
  `go install github.com/zricethezav/gitleaks/v8@v8.<pinned>` inside the labci golang container
  (the Mac has no Go, and Colima is full). Alternatively use a digest-pinned gitleaks image on the
  lab host.
- **Input:** a full `git bundle` of the frozen candidate, named by a ref (for example
  `git bundle create g2.bundle m5-candidate-<date>`). A range bundle has prerequisites and cannot
  be cloned, and a bare SHA gives an empty bundle. `labci-run.sh` tars only `git ls-files -co`, so
  `.git` never reaches the container: put the bundle as an untracked file in the pinned worktree
  and clone it inside the container.
- **Runs:** `gitleaks git --redact --log-opts="b3ae8be2..$SHA"` (every commit in the range) and
  `gitleaks dir --redact` on the frozen tree. Use JSON reports and keep only rule ID, file, line
  and commit. Never print a match value. The allowlist lives outside the tree (`--config`), so the
  candidate SHA does not change.
- **Merge commits:** `git log -p` prints no patch for a merge commit, so content that entered only
  in a conflict resolution would be missed by the history pass. The tree pass covers whatever
  survives at the candidate. For the rest, add a third pass over the merge resolutions only,
  `--log-opts="--merges --remerge-diff b3ae8be2..$SHA"` (git 2.36 or later). First check on a
  planted test merge that gitleaks parses that output.
- **Expected noise:** planted canaries. A pattern pre-scan on 6 December (file names only) found
  key-header or `AKIA` strings in 9 tracked files. All of them are tests with planted or truncated
  markers or the AWS documentation example key, and none holds a long base64 key body:
  `cmd/vmctl/execution_key_test.go`, `internal/resiliencedrill/record_test.go`,
  `internal/snapshotstore/contract_env_unit_test.go`, `scripts/lab/test_lw9_lab02.py`,
  `scripts/lab/test_lw12_dr_payloads.py`, `scripts/lab/test_m5_lab02_node_journal.py`,
  `scripts/lab/test_m5_lab02_node_unit_restart.py`, `scripts/lab/test_m5_lab02_observe.py`,
  `scripts/lab/test_release_n_build.py`. No path under a `private/` directory and no
  `.pem`/`.key`/`.p12`/`id_*` file was ever added in the range.
- **Outcome:** a true positive is a merge blocker. Rotate the secret first, then decide with the
  owner between a history rewrite of the integration branch (it would invalidate every recorded
  commit ID in the reports) and accepting the exposure in a private repository until the key is
  dead.
- **Estimate:** half a day including triage.

### 4.4 Licence

Done for the merge: Apache-2.0 `LICENSE` and `NOTICE` (#956); licences shipped in archives and
declared in the SBOMs (#959); no new Go dependency since `main`. Still open, not blocking the merge:
REL-06 (the MPL-2.0 noVNC obligation is met only once the repository is public), REL-11/REL-12 (SBOM
gaps), and the `bothy` rename (a later, separate change).

### 4.5 Other risks

- **Drift during review.** The integration branch keeps moving. The frozen branch, the tag and
  delta reviews keep the reviewed tree and the merged tree identical. After the merge, check
  `main^2` = candidate, `main^1` = `b3ae8be2`, and `main^{tree}` = the candidate tree.
- **Branch model after G2 (owner decision).** Recommended: `main` becomes the base for new work,
  open PRs (#772, and later ones) are retargeted to `main`, the integration branch becomes
  read-only, and it is deleted after a grace period (the tag keeps the candidate). Anything merged
  to the integration branch after the freeze and before the switch needs a second, delta-reviewed
  sync PR with a merge commit.
- **Review depth.** 744k added lines cannot be read line by line in four days. Register-driven
  sampling plus the boundary reads is the method; record it as a limitation.
- **Self-review.** The owner is the only maintainer; reviewers are agents. The owner's approval of
  the G2 PR, through the recorded bypass, is the sign-off.
- **Lab capacity.** Lab lanes are 4 CPUs each, and I/O matrices take about 3× the README times;
  the 2-hour wrapper limit includes queue time; the lab host is dual-boot. Each group is its own
  background run with a 2-hour timeout.
- **Repository merge setting.** Merge commits, squash and rebase are all allowed today
  (`allow_merge_commit`, `allow_squash_merge` and `allow_rebase_merge` are all `true`). The G2 PR
  must use "Create a merge commit": a squash or rebase would drop the 4712-commit history that
  the reports cite. Recommended: before step 9 the owner disables squash and rebase for the whole
  repository (every PR here already merges with a merge commit):

  ```sh
  gh api -X PATCH repos/ccycv/agents-cloud -F allow_squash_merge=false -F allow_rebase_merge=false
  ```

  Whether or not that is done, step 9 merges with exactly this command (add `--admin` only for the
  recorded owner bypass of required approvals):

  ```sh
  gh pr merge <G2-PR> --merge --match-head-commit "$SHA"
  ```

  `--match-head-commit` refuses the merge if the frozen branch moved.

## 5. GOV-03: prune the stale bootstrap ref

The remote has no `bootstrap/repository` ref (`git ls-remote origin` lists none, as GOV-03
records). The **local** shared repository still has a branch `bootstrap/repository` at
`4fbd7fe84869f3bbab2b894415340d3a19c681fd` ("chore: initialize repository history",
2026-11-06). That commit is an ancestor of both `main` and the integration branch, and no worktree
has it checked out. Pruning is a local, safe delete in the main checkout:

```sh
git merge-base --is-ancestor bootstrap/repository origin/main && git branch -d bootstrap/repository
```

`-d` refuses an unmerged branch; the SHA above restores it if ever needed. Do it once G2 is
approved. It needs no PR.

## 6. Sequence

| Step | Who | Gate |
|---|---|---|
| 1. Merge this plan (docs) into the integration branch | coordinator | — |
| 2. Refresh and merge #697 (#511/#559/#608 already closed unmerged, 6 December) | coordinator | hosted checks green |
| 3. Enable required checks and protection (G1) | **owner** | — |
| 4. Freeze: record SHA and tree, tag `m5-candidate-<date>`, push `release/g2-candidate`, open the draft G2 PR to `main` | coordinator | merge-tree = tip tree |
| 5. Secrets scan (§4.3) and repository-wide gofmt/vet | one agent | no true positive |
| 6. Area reviews A1–A8 in parallel, labci runs per area | eight reviewers | §3 bar |
| 7. Fix merge blockers on the integration branch; re-freeze and delta review | coordinator + reviewers | delta review clean |
| 8. Register and tracker sync (GOV-01 text, drift found by A1–A8) | A7 reviewer | `docscheck` |
| 9. Mark the G2 PR ready; owner approves; merge with a merge commit (`gh pr merge --merge --match-head-commit`, §4.5) | **owner** | hosted checks green, review report merged, no unreviewed defect |
| 10. Post-merge checks (§4.5); GOV-01 → `fixed`; prune `bootstrap/repository` (§5); branch-model switch | coordinator | — |
