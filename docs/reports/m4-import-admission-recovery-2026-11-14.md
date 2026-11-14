# Publication import admission and prepared receipt recovery

Date: 14 November 2026. Status: process validation and all 38 reset cases passed;
installed-helper acceptance passed. This is bounded M4 work, not full milestone
completion or off-host durability qualification.

## Implementation and review

Reviewed product `cc5360c02d438d002abf5a5e97035e86117d9889` atomically publishes
fleet routing, import/restore intents and both prepared receipts through unnamed
files, file sync, exclusive link and directory sync. JSON identities and exact replay
remain unchanged. Seal hashes both disks before publishing prepared state; subsequent
writes remain fenced. Malformed legacy evidence stays held under existing rules.
The documented valid-import/empty-allocation abort exception does not grant execution
authority to malformed restore metadata. Source review found no blocking findings.
The parent executor reports all 612 delivered source hashes matched; final acceptance
must retain its own revision and hash observation.

## Completed process validation

The corrected four actual Begin abort cases passed on XFS in 45.391 seconds.
The same log records hostruntime/localhelper/nodeclient regressions passing in
7.225/1.152/9.568 seconds. Evidence: [corrected admission tests](m4-import-admission-recovery-2026-11-14/admission-corrected-tests.log).

At `cc5360c`, all twelve actual Seal SIGKILL cases passed, covering two prepared
records, three writer boundaries and resume/abort. Negative tests rejected corrupt
pair publication and retained malformed legacy prepared receipts and their disks.
The focused hostruntime suite passed in 2.827 seconds; subsequent
hostruntime/localhelper/nodeclient regressions passed in 9.235/1.152/9.604 seconds.
Evidence: [prepared process tests](m4-import-admission-recovery-2026-11-14/prepared-process-tests.log). Subprocess-only and opt-in VM-reset tests
explicitly skipped in that ordinary invocation; those skips receive no reset credit.

## Reset evidence snapshot

The first eight actual Begin checkpoint cases passed at
`e08b22c209fdc2c574f2f5c4d8986659f65044fc`. Their receipts in
[admission receipts](m4-import-admission-recovery-2026-11-14/admission-reset-results.json) each show a changed boot ID and fixture removal.

All 18 corrected admission writer-window cases have completed, bringing the
admission total to 26 successful cases. The [writer receipts](m4-import-admission-recovery-2026-11-14/admission-writer-reset-results.json)
each show a changed boot ID and fixture removal; the [matrix log](m4-import-admission-recovery-2026-11-14/admission-writer-reset-matrix.log)
ends with `COMPLETE 18`.
These use `cc5360c` and reconstruct the writer precondition from a validated actual
Begin record before interrupting the shared atomic writer. They are not represented
as direct interruption inside Begin.

All twelve actual Seal reset cases at `cc5360c` completed successfully. The
[prepared matrix log](m4-import-admission-recovery-2026-11-14/prepared-reset-matrix.log)
ends with `COMPLETE 12`; all [receipts](m4-import-admission-recovery-2026-11-14/prepared-reset-results.json)
record a changed boot ID, fixture removal and no physical-power-loss claim. They
exercise two receipt writers at three boundaries with both resume and abort. Resume
independently hashes the full 4 KiB-per-disk fixture through the actual manager after
public Seal replay. Across admission and prepared publication, 38 cases passed.

All reset tests use protected real profiles, normal fleet locks, private XFS fixtures,
stable UID/GID accounting and scoped cleanup. Admission/process logs, completed reset
logs/receipts and [source-before hashes](m4-import-admission-recovery-2026-11-14/source-before.json)
are archived beside this report. The executor restored PostgreSQL and local object
storage active, IPv4 forwarding to 1 and the protected `/run/netns` directory. The
[post-reset networking observation](m4-import-admission-recovery-2026-11-14/network-after-resets.json)
records equality with the [pre-reset baseline](m4-import-admission-recovery-2026-11-14/network-before.json).
Installed-helper acceptance subsequently passed as recorded below; reset completion
and product lifecycle acceptance are separate evidence layers.

## Retained failures and corrections

The first fleet profile attempt rejected release binaries owned by UID 1000 under
normal protected-artifact validation. The executor copied only the two binaries into
its owned test-profile directory, preserving the originals; no validation bypass
was introduced.

The first four abort assertions constructed a second request with a different
`RequestedAt` for receipt comparison. The helper returned a successful receipt, but
the test correctly rejected the different identity. The test now reuses one immutable
abort request; the corrected four cases passed. Earlier results are not rewritten.

After eight successful high-level reset cases, the first reconstructed route case
failed during recovery because its reconstructed fixture was invalid: returning from Begin's precondition created an empty
owner directory through idle-release handling. The `cc5360c` fixture correction
validates and removes only that exact protected empty directory with `rmdir`, syncs
the parent, then recreates the atomic writer window. Unexpected materialization fails
closed. The failed attempt receives no recovery pass credit. The [original matrix log](m4-import-admission-recovery-2026-11-14/admission-reset-matrix-with-invalid-fixture.log)
retains both the eight successful cases and the subsequent failed attempt.

The [profile failure](m4-import-admission-recovery-2026-11-14/failed-profile-tests.log),
[profile repair](m4-import-admission-recovery-2026-11-14/profile-repair.log), and
[abort assertion failure](m4-import-admission-recovery-2026-11-14/failed-abort-assertions-tests.log)
are archived separately from corrected passes. Those failed suites also contain
individual passing writer/resume/legacy cases; their overall failed outcome is preserved.

## Remaining acceptance and limits

Reset matrices are complete and archived, and isolated lab prerequisites/services
were restored. Installed-helper acceptance at the exact tested revision subsequently passed.
Its full lifecycle evidence is recorded below separately from process/reset tests.

Process SIGKILL leaves kernel/page cache alive; guest resets still depend on the host
storage stack. Neither proves physical-host power-loss persistence. Independent host
and storage recovery, remote retention/garbage collection, RAM/session restore and
full M0–M7 exit gates remain open. Existing applications must remain untouched.

## Build and installed-helper progress

The executor completed affected-package `go vet`, Linux builds of control-plane,
node-agent, vmctl, guest-agent and the three publication fixture utilities, plus the
Darwin ARM64 vmctl build, with exit status zero. The [build log](m4-import-admission-recovery-2026-11-14/build.log)
records unchanged guest-agent hash `d6f4b1735d1d56fcf7bcbf7f27933ad42cf3ce0e2384e23e4cee65e72a5a974e`.
The [pre-live source observation](m4-import-admission-recovery-2026-11-14/source-before-live.json)
records all 612 source hashes matching `cc5360c`.

Current parent containers, running services and normalized firewall hash are equal
between [before](m4-import-admission-recovery-2026-11-14/parent-before.json) and
[after resets](m4-import-admission-recovery-2026-11-14/parent-after-resets.json).
Historical baseline discrepancies are separate; no remediation is claimed.

Installed-helper run `service-split-b8c5d5b670c0` subsequently passed; see the final
acceptance section below for its outcome and post-run checks.

## Installed-helper journal observations captured during the run

Run `service-split-b8c5d5b670c0` produced real admission and prepared records for
import operation `e1bb96eef36b049a4e33676e865b5843` through helper PID 1840,
start ticks 8581, executable SHA-256
`9ce53250779b8f4b3d3d6b933004c382f02485380681b96b62dff08a1e553b51`.
The [admission observation](m4-import-admission-recovery-2026-11-14/live-admission-observed.json)
and [prepared observation](m4-import-admission-recovery-2026-11-14/live-prepared-observed.json)
bind the same helper and mount namespace. Both original intent hashes remained
unchanged; the later capture contains both prepared receipts, with
`publication-import-prepared.json` in state `prepared`. All four records were
root-owned, group 61002, mode 0600. These are metadata and record-hash observations,
not independent full-content recovery measurements.

The [allocation observation](m4-import-admission-recovery-2026-11-14/live-allocation.json)
binds the same operation/helper to the 2 GiB root and 1 GiB data allocation,
command hash `35a50b92e3a5370bfa2d3f14e322418e2191f9976ae10937240acf0a686e1de0`,
and immutable ownership/attempt records. The executor reports generation 1 boot,
generation 2 restart running and 59 completed guest commands. At that capture, final lifecycle
cleanup and post-run checks were still pending. These intermediate observations
are distinct from the subsequently completed acceptance below.

## Final installed-helper acceptance

[Run `service-split-b8c5d5b670c0`](m4-import-admission-recovery-2026-11-14/actual-result.json)
passed at `cc5360c02d438d002abf5a5e97035e86117d9889` in **2555.331091 seconds**,
with **65 completed guest commands**, overall cleanup verified and executor exit zero.
The [run log](m4-import-admission-recovery-2026-11-14/actual.log) is retained separately.

Publication `2e971417adb2434cb9413db55825e76d` completed its local export. After the
source machine, local snapshot and earlier local restore were deleted, normal API
restore created machine `098463f134e33f8f3d7841afc9b2836c`. Admission replay, initial
40 MiB staging/reference holds, fresh OS/SSH identity before guest-agent startup,
restoration of the captured pair, stable cold restart without reimport, machine
deletion and import-reference release all passed. The publication's 3072 MiB remote
charge remained held through managed restore.

Separate disposable-fixture reconstruction verified full disk hashes, removed its
scratch files and deleted exactly **41 known objects**, then explicitly released
that fixture's remote charge. This is fixture disposal, not product retention or
automatic garbage collection. The reconstruction-only check did not boot a guest;
the managed restore path independently supplied boot and restart evidence.

All **612 source hashes** remained matching and unchanged in the
[post-live observation](m4-import-admission-recovery-2026-11-14/source-after-live.json).
Current parent containers, services and normalized firewall hash exactly match
[before](m4-import-admission-recovery-2026-11-14/parent-before.json) and
[after live](m4-import-admission-recovery-2026-11-14/parent-after-live.json).
Historical baseline discrepancies remain separate. Existing applications were not
remediated or changed as part of this increment.

Next bounded increment: snapshot recovery projection/dashboard/CLI, prepared in
isolated worktree `/tmp/agents-cloud-snapshot-view` at `3d50908`. It is source-only;
PostgreSQL and actual browser acceptance remain pending. No deployment, runtime
qualification or completed milestone claim transfers from this run to that work.

The [final VM networking observation](m4-import-admission-recovery-2026-11-14/network-after-live.json) also exactly matches the pre-reset baseline across interfaces, routes, firewall and forwarding.
