# Stale draft PR triage — 2026-11-17

Scope: the open draft PRs from 15 November: #123, #128, #129, #130, #131, #138 and #166.
This was local and GitHub work only. No lab host or Docker was used. Every comparison
is against `origin/codex/network-retention-integration` at `399c5800` (Merge PR #363),
fetched on 2026-11-17. Each PR's head was checked equal to its remote branch tip.

## Method

- Containment: `git merge-base --is-ancestor <head> 399c5800` and
  `git rev-list 399c5800..<head>`. For the PRs that are not contained, I also ran
  `git cherry` (patch-id comparison), compared per-file blob IDs between the branch
  tip and integration over `git diff --name-only <merge-base> <head>`, and ran a
  trial `git merge-tree` against integration.
- Merge points: the first commit on integration's first-parent history that contains
  each head.

## Results

| PR | Branch → base | Status | Action | Evidence |
|---|---|---|---|---|
| #123 checkpoint I/O reliability | `codex/checkpoint-io-reliability` → `main` | **Contained** | Closed with comment | Head `4288d6d4` is an ancestor of `399c5800`, with no commits outside it. An earlier tip was merged at `767a7943`. The final tip, including stacked #132/#134/#135/#137/#139/#141/#161, entered first-parent history at `364f48e1` (Merge PR #258). |
| #128 networked checkpoint admission | `codex/networked-checkpoint-admission` → `main` | **Contained** | Closed with comment | Head `9e9891a8` is the fork point of the integration branch (first-parent ancestor). The next integration commit is `92466ece`. The branch is kept because it is still the recorded base of #138/#129/#131. |
| #131 network cycle-count acceptance | `codex/network-cycle-count-acceptance` → `codex/networked-checkpoint-admission` | **Contained** | Closed with comment | Head `22988d85` was merged at `f13735b0` ("Merge commit '22988d8' into codex/network-retention-integration"). |
| #129 reboot retirement design | `codex/reboot-retirement-design` → `codex/networked-checkpoint-admission` | **Unique**, not superseded | Left open | 2 commits, both `+` in `git cherry`. `docs/checkpoint-reboot-retirement.md` (61 lines) is absent on integration. The content is contained in #130 and #166 (ancestor of both heads). **Update 2026-11-18:** closed after #166 was composed onto integration by [PR #381](https://github.com/ccycv/agents-cloud/pull/381) (merge `07182a4e`). |
| #130 reboot retirement contract | `codex/reboot-retirement-contract` → `codex/reboot-retirement-design` | **Unique**, not superseded | Left open | 56 commits ahead of integration; 43/43 non-merge commits are `+` in `git cherry`. 156 files changed vs merge-base `05854e19` (Merge PR #141): 64 identical on integration, 92 differ or are absent. The absent files include `internal/hostruntime/reboot_inventory*.go`, `reboot_retirement.go`, `internal/checkpoint/collection_snapshot.go`, `publication_snapshot.go`, `cmd/reboot-inventory-inspect/` and 7 `docs/reboot-*.md`. It carries merged child PRs #133, #136, #140, #143, #144, #146, #148, #149, #152, #154, #155 and #158. The content is contained in #166. **Update 2026-11-18:** closed after #166 was composed onto integration by [PR #381](https://github.com/ccycv/agents-cloud/pull/381) (merge `07182a4e`). |
| #166 authenticated reboot retirement | `codex/recovery-vertical-resume` → `codex/reboot-retirement-contract` | **Unique**, partly composed | Left open | 126 commits ahead (102 non-merge, all `+`): 251 files, +20,034/−191 vs merge-base. **Only `migrations/0047_reboot_retirement.sql` is on integration**, with a blob identical to #166's (`9cd4a61f`). It came in through `9750b3e4` "Compose canonical reboot retirement migration before claimed retry recovery", entered by Merge PR #211. No integration Go code uses its tables. It carries merged child PRs #167, #172, #177, #180, #186, #190, #194, #198, #199 and #201 (original-node 442922 recovery evidence). A trial merge into integration **conflicts in 14 files**, for example `cmd/node-agent/main.go`, `cmd/vmctl/user.go`, `internal/executiongrant/{grant,checkpoint}.go`, `internal/hostruntime/{fleet_checkpoint,types,persistent_delete}.go`, `internal/httpapi/server.go`, `internal/localhelper/{config,runtime}.go`, `migrations/migrate.go` and the tracker. **Update 2026-11-18:** closed after #166 was composed onto integration by [PR #381](https://github.com/ccycv/agents-cloud/pull/381) (merge `07182a4e`). |
| #138 integration | `codex/network-retention-integration` → `codex/networked-checkpoint-admission` | Active integration branch | Not closed (as instructed) | See the recommendation below. |

PRs closed: **#123, #128, #131**. Their branches were not deleted. (#129, #130 and #166 were closed on 2026-11-18; see the update at the end.)

### Relevance of the unique reboot-retirement chain (#129 → #130 → #166) — superseded 2026-11-18, see the update at the end

The chain is still relevant and nothing superseded it. Integration has same-boot
recovery, exec/helper retirement, failed-d03/network witness retirement and
13345 same-boot quarantine. It has nothing for retained roots after a **node reboot**:
no registration, recovery epochs, `reboot_fenced`/`reboot_retired` handling, or
reboot inventory reader. Integration does carry the schema, though. Migration 0047
adds `node_recovery_registrations`, `node_recovery_epochs`,
`machine_reboot_retirements` and the `reboot_fenced`/`reboot_retired` machine states,
but nothing in integration consumes it. #166 also says in its own description:
"Do not merge as completed recovery acceptance".

Treat the three PRs as one stack. #166's head contains #129 and #130, so a single
composition of #166 onto integration (resolving the 14 conflicts) would replace all
three. The stack PRs should be closed only after that composition merges.

## M5 step 5 needs (`docs/runbooks/milestone-execution-order.md`)

Step 5 says to "select and review the actual M5 candidate revision, including
dependency-branch integration, then build and pin it". From these branches:

1. **The network and checkpoint dependency branches are already in.** #123, #128 and
   #131 are fully contained, and the transition dependency branch was composed by
   PR #286 (runbook). No other source from them is needed.
2. **A decision on reboot retirement.** The M5 scope row covers the full failure
   matrix with fencing, and the tracker's checkpoint row lists "reboot, fencing".
   If same-node reboot recovery is in the M5 candidate's scope, #166 has to be
   composed onto integration first: conflict resolution, then a fresh review of
   the composed revision, then focused PostgreSQL migration (44→47 preservation is
   now partly redundant because 0047 is already applied on integration) and
   Linux-root tests. If it is out of scope, record that explicitly. Integration
   already ships migration 0047, so later edits to 0047 on the #166 branch would
   diverge from deployed schemas. Any change has to go into a new migration.
3. **In-flight PRs into integration** (#346 ordinary resume deadline fix and #362
   d03 witness phase 3) must merge or be excluded before the candidate SHA is
   pinned. The integration tip keeps moving (last merge #363 at 21:28 +02:00 today).
4. **Validation of the pinned revision.** This triage had no Go toolchain, so Go
   build, vet and test were **not run**. Python lab tests on `399c5800` under macOS
   Python 3.9 gave 689 tests: 24 errors and 34 skips. 23 errors are
   `FileNotFoundError: /sys/class/dmi/id/product_uuid` and need a Linux host. One
   does not depend on the platform:
   `test_generation_metrics_capture.GenerationCaptureBoundaryTests.test_real_fixture_hook_runs_after_restart_before_node_start`
   fails with `KeyError: 'shape'`. Since `cf7bf46c` (2026-11-15),
   `linux_product_fixture.run` reads `provenance['shape']` before the hook, but the
   test passes `provenance={}`. The candidate review should either fix or classify it.

## Recommendation on #138 (integration → mainline)

**Do not merge yet.**

Facts:
- `bootstrap/repository` **no longer exists on GitHub**. It was renamed to `main`:
  the API redirects it to `main` and `git ls-remote` has no ref for it. The local
  `origin/bootstrap/repository` is a stale ref at the initial commit `4fbd7fe8`, so
  coordinators should treat `main` (`b3ae8be2`, Merge PR #162, 2026-11-15) as the
  mainline. `git remote prune origin` cleans up the stale ref.
- #138's base is `codex/networked-checkpoint-admission`, not `main`, so merging it
  as configured would only fast-forward an already-contained branch. Landing on
  mainline needs the base retargeted to `main`, or a new PR.
- `main` is an ancestor of integration (0 behind, 965 ahead), so the merge would be
  a clean fast-forward: 1,417 files, +158,321/−957.
- No branch protection, rulesets or hosted CI workflows exist (the README forbids
  adding hosted CI without a decision). #138 has **0 reviews and 0 checks** and is
  still a draft.

Blockers under the README rule ("Review the latest revision and satisfy relevant
tests, required checks and required approvals before merging"):
1. No review of the latest revision (`399c5800`) has been recorded. Its own
   description and the transition composition report (`docs/reports/transition-source-composition-2026-11-17.md`)
   both say a final combined or root review is pending.
2. The "relevant tests" for that revision have not been recorded: Go
   race/vet/test, PostgreSQL migration and integration suites, and Linux-root
   suites. Neither has the platform-independent Python failure above been fixed.
3. Open inbound PRs #346 and #362, and lab step 1 (witness retirement) is still in
   progress, so the revision is not frozen.
4. The reboot-retirement scope decision above, since integration already carries
   its migration 0047.

Risk if merged now: `main` would get about 1k unreviewed commits, including schema
migrations up through 0047 that are not wired for reboot recovery, plus
lab-in-progress records. That would blur the evidence boundaries the runbook
requires ("None of these source changes is an installed acceptance claim"). Reverting
a 158k-line fast-forward is costly.

Suggested path: do the review and pinning as part of M5 step 5 itself. Once the
candidate SHA is frozen, reviewed and validated, retarget #138 to `main` (or open a
new integration → `main` PR at that SHA) and merge exactly that revision.

## Follow-ups for the coordinator

- `docs/implementation-tracker.md` (around line 232) and `docs/build-execution.md`
  (around line 29) still call "draft PR #123" the in-progress increment. Update this
  in a tracker sync. This triage did not touch the tracker.
- Close #129, #130 and #166 only after a composition of #166 merges into integration,
  or after an explicit decision to drop reboot retirement from scope.

## Update (2026-11-18)

- #166, with #129 and #130, was composed onto `codex/network-retention-integration` by
  [PR #381](https://github.com/ccycv/agents-cloud/pull/381) (merge commit `07182a4e`),
  resolving the conflicts described above. Fence completeness and storage collection
  followed in [PR #395](https://github.com/ccycv/agents-cloud/pull/395) (`c88a6b8a`,
  migration 0062) and [PR #397](https://github.com/ccycv/agents-cloud/pull/397) (`741e3238`,
  migration 0063).
- #129, #130 and #166 were closed on 2026-11-18, each with a comment naming #381 and
  `07182a4e`. The condition in the last bullet above is met.
- Installed reboot-retirement acceptance on the composed revision is still open
  ([findings register](../security/findings-register.md#ckp-07), CKP-07).
- #138 is still open and the recommendation above is unchanged.
