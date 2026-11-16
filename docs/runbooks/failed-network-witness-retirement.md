# Retire a consumed failed witness run without resetting it

Status: **local procedure prepared; not executed**. Root owns endpoint/lab actions.
This procedure is specific to failed run `5ad656aafa6c8b5a0960ae1d41f24a7a`, consumed
by `service-split-e604b665fb5a`, with at least141 exchanges reported. The original
report SHA256 is `a8f0a4adb5462b062096cc59b7f13b3ae1c254287370d931dbbe1fcfddc19bc0`.
It remains a failed run regardless of later forwarding recovery or archival.

The completed-run rotation driver deliberately requires successful2/100 cycles
and typed completed cleanup. Do **not** invoke it with fabricated `passed`,
`completed`, terminal-client or cleanup fields. Do not use the zero-sequence
transition on a consumed journal. This failure-retirement procedure is a separate
operator sequence; it does not relax either existing driver's evidence checks.

## 1. Bind terminal-client proof before touching the endpoint

Root assembles a new sanitized failure-retirement receipt bound to the original
report hash/run ID, actual lab VM UUID/boot, source/binary pins, machine/start
operation IDs, owned process identities and observation timestamps. Retain the
original unmodified report alongside this separate receipt.

Require controller/QGA terminal exit evidence and fresh read-only absence of the
exact old VMM/client owner: process PID plus start identity, associated runtime
cgroup membership, helper/node service PIDs and owned namespace/runtime state.
A quiet witness counter, elapsed timeout, PID absence without owner binding, or
`passed=false` alone is insufficient. A guest client is terminal only when its
exact containing VMM/process lineage is proven terminated, not merely disconnected.
Any retained checkpoint that could revive that lineage must remain quarantined
and unavailable for restart; mark the old witness identity permanently retired.
Do not resume the old client or snapshot against either old or fresh endpoint.

The successful b25 forwarding rollback and read-only drained-workspace proof are
supporting evidence, not a substitute for this terminal-client proof or a claim
that full fixture cleanup/CP hold release succeeded. Wait for root's separately
owned lab archive/cleanup to release fixed installation paths and resources before
admitting the next workload. Endpoint archival can be prepared while lab cleanup
is pending, but new client launch cannot.

## 2. Verify the exact endpoint and preserve a private intent

Resolve the existing `agents-cloud-network-test` alias/config and verify host
identity without changing SSH trust. Check the exact provider server/project and
`/etc/machine-id` against the existing protected deployment receipt. Preserve
unrelated provider resources and firewall rules; no provider changes are required.

Acquire the existing exclusive root transition lock
`/run/lock/ac-net-fixture-transition.lock`; refuse a concurrent transition or
unfinished previous intent. Verify the exact unit
`agents-cloud-network-endpoint.service`, service UID/GID `ac-net-fixture`, unit
file/drop-ins, current PID/executable identity/hash and full expected bounded
configuration. Read the unit privately with a16KiB bound; do not print arbitrary
unit environment or process environment. Retain a private copy and its hash.

Bind current run `5ad656aafa6c8b5a0960ae1d41f24a7a`, payload32768 and cap200000.
Resolve the deployed pinned binary path from the protected prior package; do not
substitute a new executable during retirement. The current transition code uses
`/var/lib/ac-net-fixture/state` and run-scoped credentials below
`/etc/agents-cloud-network-witness/runs/`; verify the actual unit matches before
using those paths. Historical `/etc/ac-net-fixture/credential` is not sufficient
proof of the currently selected credential.

Require canonical no-symlink state/credential paths, expected owners/modes,
single-link regular files and no unexpected state-directory entries. The fixed
state directory must contain only `owner.lock` and `state.json`; a `state.next`,
unknown entry or partial transaction blocks this procedure for explicit review.
Use bounded journal reads (at most4096bytes for the existing rotation reader),
strict unique JSON fields and the existing authenticated_journal contract with
the original private credential. Verify deterministic payload/response hashes
for the recorded sequence independently, plus run/config/lock device/inode binding.
Reject a malformed or oversized journal; do not silently raise limits or repair it.

Record a fresh exact committed sequence, which must be at least141 and at most
200000. Sample privately at most three times over at most10seconds and64KiB total
output. Stability supports quiescence but never replaces step1. No HTTP exchange,
health request that consumes sequence, test client, or nonce request is allowed.

Create an exclusive root-owned0700 intent directory on the same filesystem as
state, for example:
`/var/lib/agents-cloud-endpoint-transitions/failed-5ad656aafa6c8b5a0960ae1d41f24a7a`.
Refuse an existing path; it represents an interrupted or prior operation that must
be reconciled, never overwritten. Write/fsync private0600 intent metadata binding
terminal evidence, endpoint identity, old unit/binary/state hashes and exact file
identities. Keep credential bytes and any credential digest exclusively private.
No new run ID or credential is created yet.

## 3. Stop once, archive atomically, verify preservation

Stop only the verified owned endpoint service once. Require inactive status,
MainPID0, no remaining process in its service cgroup and no expected listener.
Re-read the original credential and bounded state after stop, revalidate HMAC,
lock identity, sequence and unit/binary pins. If state changed since the final
terminal baseline, retain it and investigate; do not archive a guessed snapshot.
Record/fsync the stopped phase before any rename.

Rename the **entire** verified state directory to `intent/old-state` on the same
filesystem, preserving `owner.lock` inode/device and authenticated journal bytes.
A copy-and-delete would break the journal's lock identity and is not equivalent.
Fsync both parent directories. Do not truncate, rewrite, unlink or reseed the old
journal. Keep its original internal service ownership/modes inside the root-private
archive, preventing normal service traversal.

Copy the exact original credential into an exclusive private archive file with
root-only access, using protected descriptors and bounded65byte read. Compare its
bytes privately, fsync file/directory, and retain the original run-scoped credential
at its protected path as well. Do not print it, send it in a command argument or
environment variable, commit it, or put its digest in the sanitized receipt.
Retain old unit/config, source/binary pins and transition records privately.

Verify archived directory/lock identities and journal hash/sequence/HMAC against
the stopped baseline, using the retained original credential without starting the
old server. Publish/fsync the private `archived` phase only after every check.
Any mismatch/interruption leaves the endpoint stopped and all artifacts retained;
there is no automatic rollback, restart, deletion or retry with another identity.

## 4. Create a fresh identity only after archive confirmation

Only after the durable archived phase is verified, generate a new random128-bit
run ID and independent256-bit HMAC credential through the protected local secret
mechanism. Both must differ from the old identity; refuse preexisting destination
paths. Deliver the credential via protected files, never logs/arguments/chat.
Retain a private operator copy and preserve the old one separately.

Prepare a new service-owned0700 empty state directory at the verified active
state path and a new exclusive0600 run-scoped credential. Fsync inputs. Produce a
new unit from the pinned old unit changing only the run ID/credential path; keep
the same executable, listener, payload32768, cap200000, resource bounds and service
identity. Pin/review the exact unit diff before applying it. Persist configured
phase, atomically replace only the owned unit, daemon-reload and start once.

Observe startup for at most20seconds without issuing a client exchange. Verify
current service executable/hash/UID, exact new unit identity, new run ID and
sequence0 with the new credential, plus expected empty initial payload hashes and
zero commit timestamp. Reverify the old private archive is unchanged. Failures
remain private and retained, with no automatic old-run restart or new identity.

## 5. Safe receipts and next acceptance

The sanitized receipt contains only old/new run IDs, source/binary/unit/journal
hashes, bounded sequence/counts, terminal-evidence hashes, service-state booleans,
archive identity-preserved booleans and timestamps. Exclude original/new keys,
credential hashes/contents, DSNs, environment, raw unit bodies, request headers,
MAC-bearing raw journals and access-bearing URLs. `archived=true` means preserved
failure evidence, not accepted workload or completed cleanup.

The fresh two-cycle launch uses a newly reviewed source bundle including the
receipt wire fix and required Python dependencies, exact binary/candidate pins,
freshly released lab resources, and this new run/credential. Preserve2cycle
success evidence independently. Only after actual2cycle acceptance and terminal
proof may the separately reviewed completed-run rotation prepare a **different**
fresh run/credential for100cycles. Never reuse a consumed witness identity for a
new client, including after failed or successful tests.

Source review for this procedure covered network_endpoint_rotation.py,
network_endpoint_transition.py, checkpoint_network_terminal.py and the actual Go
journal schema/MAC/ownership guards. No endpoint action, credential generation,
new run allocation, SSH command or provider request occurred in preparing it.


## Local plan-only helper

`scripts/lab/plan_failed_network_witness_retirement.py` validates protected,
operator-supplied observations for this exact failed run. It has no endpoint
connection or apply mode. It does not establish that the supplied observations
were actually taken, replace live root preflight, or authorize execution. No
actual terminal receipt or retirement plan is claimed by its synthetic tests.

Run locally after the runtime owner has collected fresh observations:

```sh
python3 scripts/lab/plan_failed_network_witness_retirement.py \
  --report /absolute/private/result-e604b665fb5a.json \
  --terminal-evidence /absolute/private/terminal.json \
  --endpoint-observation /absolute/private/endpoint.json \
  --output /absolute/private/retirement-plan.json
```

These are input path examples, not an executed command. Inputs must be absolute,
owner-only single-link regular files, bounded to 32 MiB for the original report
and 64 KiB per observation. The existing output directory must be owner-only,
with protected ancestors; output is an exclusive mode0400 file. Reads validate
permissions and stable identity through the opened descriptor, rejecting links
and concurrent metadata/content changes. No credential file is read.

The terminal observation schema is the exact field set in `plan()`: version1,
`scope=failed_network_clients_terminal`, original report SHA/run/VM UUID/boot ID,
observation time, terminal QGA65615, original report installation-plan hash and exact e604 runtime
root, both named node/helper services explicitly unbound from that retired
installation with its processes absent, quarantined-or-absent
checkpoints, and both original owners' operation/PID/start-tick identities with
explicit exact-VMM absence, empty owned cgroup and client containment. A quiet
endpoint sequence alone is rejected as insufficient evidence. The endpoint
schema is `scope=failed_endpoint_readonly_observation`, version1, observation
time, run/machine/binary/unit/journal identities, sequence141..200000,
payload32768/max200000, journal authentication and lock-binding assertions,
exact state entries, active service PID/start ticks and original credential
**path only**. Unknown fields are rejected. Both observations expire after
300 seconds, allowing at most30 seconds of future clock skew. Do not include
keys, raw authenticated journals, environment or unit contents.

The output keeps the original failure, input hashes and planned ordered steps;
`execution_allowed=false`, `new_run_id=null`, and
`credential_generated=false` are unconditional. A separate reviewed executor
must perform the live identity, locking, archival, fsync and fresh-state steps
above. This helper does not implement that executor or credit full cleanup.

Validation: six focused local unit tests pass, covering valid plan shape,
missing/uncertain or substituted terminal ownership, stale/foreign endpoint
observations, exact failed-report binding, duplicate JSON, secret-bearing extra
fields, bounded reads, links and unsafe file modes. The report fixture is
synthetic with its expected SHA patched only inside tests; production remains
pinned to the original failed report.


Revision correction: the deployed endpoint binary pin is
`a1a5ae8eee3c0b1e9ea2d351286f1f1751ecd7b8587a35033a6c6c8ad3140ade`,
from the protected original `agents-cloud-endpoint-transition-0e14601-d6ee5ac2`
package selecting run5ad. The first planner revision accidentally used the newly
built bundle binary1961c022; that is not deployment evidence. Root subsequently verified the same binary and unit
`5affb636218d082b0ebf08bbe680af6053028e44599a5ea16dcfdfab399c9c44`
through strict SSH; the planner now pins both. Fresh live endpoint
verification remains required at execution. Service terminal assertions apply only to the
e604 installation bound by the failed report plan hash and runtime root. An
unrelated retained installation's helper can remain active; global service
inactivity is neither assumed nor required. The runtime owner must independently
prove it is not executing or able to resume the retired e604 lineage.

## Archive-only executor

`scripts/lab/archive_failed_network_witness.py` implements steps2–3 after fresh
step1 evidence. It must be staged as a reviewed immutable source package with
`plan_failed_network_witness_retirement.py`, `network_endpoint_rotation.py`,
`network_endpoint_transition.py` and `checkpoint_network_terminal.py`. The runtime
owner verifies every source hash before invoking the Linux root process. It does
not connect to a host itself. No invocation has been performed on the endpoint.

The CLI requires protected absolute `--report`, `--terminal-evidence` and
`--endpoint-observation` inputs plus independently verified
`--expected-machine-id` and `--expected-unit-sha256`. It revalidates the planner's
fresh terminal evidence immediately before the service operation, acquires the
existing exclusive transition lock and refuses an existing failed-run intent or
any prior transition without an `active`/`rolled_back` phase. At most64 prior
intent directories are inspected. The lab terminal observations remain trusted
operator assertions; the endpoint executor cannot independently inspect lab KVM.

Live checks bind machine, exact unit hash and ExecStart, service account,
no drop-ins, exact process/start/executable, canonical protected paths and the
owned cgroup. Authentication checks the journal HMAC, lock device/inode and exact
deterministic request/response hashes. The executor stops the single owned unit
once, checks MainPID0, an empty or absent cgroup subtree and no TCP80 listener,
then acquires the actual journal ownership flock without waiting. It rechecks
unit, binary, credential and journal before renaming the whole state directory.
No other service is stopped, and no endpoint HTTP request is made.

The private archive preserves old unit, inputs, journal and original credential;
its durable `archived` receipt is written only after inode/hash/HMAC/key equality
and stopped-state checks. Any failure preserves the intent and whatever phase
was reached. In particular, failure after rename leaves the archived journal and
original credential intact without falsely claiming `archived`. There is no
retry, rollback, deletion or restart. The old run remains failed.

This command deliberately ends with the endpoint stopped. Step4 fresh identity
preparation and reviewed-unit activation require a separate implementation and
review; the archived receipt is not permission to reuse the old run or to bypass
that boundary. No key or credential digest appears in stdout.

Local validation: eight archive unit tests pass using real temporary files,
rename/inode checks and ownership flock, with controlled host observations and
protected-root checks replaced for the local fixture. They cover successful
preservation, identity/journal/unfinished-intent rejection before stop, populated
cgroup/listener checks, a held journal lock, post-stop corruption and post-rename
write failure. These are source contract tests, not actual systemd, isolated
Linux root or endpoint acceptance. The six planner tests also pass.


Live-layout correction for the archive executor: root observed the fixed
`/var/lib/ac-net-fixture` parent as service UID999/GID988 mode0700. That direct
parent alone may match the resolved service account mode0700 during preflight;
all ancestors above it still require canonical root ownership without other-user
write access. The executor records its original device/inode/UID/GID/mode in the
private baseline. Only after the owned service is stopped, the cgroup/listener
checks pass and the exact journal ownership lock is acquired, it opens that fixed
parent with O_DIRECTORY/O_NOFOLLOW, rechecks identity, changes only that descriptor
to root:service-GID mode0750 and fsyncs it. It preserves directory inode, child
state ownership/inodes and credential bytes. The `parent_hardened` phase is
persisted before archival. No recursive ownership change occurs. A failure after
hardening retains the recorded original metadata and stopped intent for review;
it does not automatically restore service-writable parent permissions. Fresh
activation must retain this protected parent and create only its service-owned
0700 child. Local tests cover wrong mode, symlink and replaced directory refusal,
plus preserved inode/original metadata and post-hardening failure retention.

Actual archive acceptance: reviewed source `716216a` archived consumed failed run `5ad656aafa6c8b5a0960ae1d41f24a7a` at sequence141, followed by independent endpoint verification. Service stopped, whole state and ownership-lock identity preserved, protected credential copy matches, fixed parent hardened without replacing its inode, and no new identity/key generated. [Receipt, paths and terminal-client scope](../hetzner-network-endpoint.md#failed-witness-archive-verified) preserve the original failed report and distinguish archival from e604 CP storage cleanup or fresh activation.
## Fresh identity preparation and reviewed activation

`scripts/lab/activate_fresh_failed_witness.py` supplies two distinct commands,
`prepare` and `activate`, after archive-only execution has succeeded. Both use
the same exclusive root transition lock and require Linux root, the exact old
run archive and an independently checked `--expected-machine-id`. Stage this
file alongside the archive executor and its five documented Python dependencies;
verify every file against the reviewed immutable source manifest before running.
Source tests do not authorize execution or establish that an archive exists.

Preparation rechecks the durable `archived` phase, original report/evidence
hashes, original unit, unchanged authenticated old journal/inodes, original
credential and machine identity. The endpoint must remain stopped, active state
must be absent, and its parent must have the previously verified root:service-GID
0750 protection. Only then does it exclusively create/fsync `intent/fresh` and
generate a random128-bit new run and independent256-bit credential. Existing
fresh directories or credential destinations block another attempt. Private
mode0400 credential, new unit and plan files are fsynced before `prepared` is
recorded. The original archive phase stays unchanged. Private plan metadata
contains the new credential digest for integrity; stdout never contains it.

The sanitized preparation output contains the new run ID, new unit hash and
old archive receipt hash. Root must review the proposed unit against the archived
unit: only run ID and credential path may differ, with executable, listener,
limits and service identity preserved. Then use the reviewed values as
`--expected-new-run-id` and `--expected-new-unit-sha256` for `activate`, along
with the independent machine identity. Do not generate these expectations by
blindly trusting an unreviewed live plan. No command examples here represent an
executed transition or an allocated real identity.

Activation revalidates all archived and prepared inputs, old live unit,
stopped endpoint and protected empty active-state location. It persists
`activating` before creating the new service credential and service-owned0700
state child. After the exact reviewed unit is installed it persists `configured`,
daemon-reloads and starts once. Observation lasts at most20 seconds with no HTTP
exchange. Success requires the exact executable/service/cgroup, authenticated
sequence0 with empty payload hashes and zero commit timestamp, unchanged new
unit/key and the original archive still matching all proofs. Only then is
`active` recorded; the original run remains failed.

Every attempted activation is non-repeatable: any `activating`, `configured` or
`active` phase blocks another invocation. Failure retains new and old artifacts
for explicit reconciliation, with no reset, new identity, retry, automatic
rollback or restart. A failed startup observation may leave the fresh service
running; it is not accepted or available for workload launch until reviewed.
The original consumed run is never restarted. The runtime owner must still
confirm lab cleanup/resource availability before launching the fresh client.

Local validation: five focused tests pass. They use real temporary private
files, signed journal fixtures and directory operations with controlled host and
root-ownership checks. Tests prove no randomness before valid durable archival,
private file modes, preserved old journal, reviewed unit/run enforcement,
corrupted input refusal, nonzero startup rejection and non-repeatable failed
startup. They do not prove actual systemd/endpoint startup or network acceptance.

Dependency validation: root reviewed archive executor `716216a` with no blockers
and independently passed its eight tests. A separate actual Linux-root scoped
parent-hardening check in an isolated local container verified UID999/GID988
0700 → root/GID9880750 with the same parent inode and unchanged child UID/GID/inode.
The container used no network, a read-only root and a temporary proof filesystem.
An earlier diagnostic image lacked Python and executed no check. This validates
the hardening dependency only, not archival or fresh activation on the endpoint.

Actual fresh activation followed the verified archive under reviewed source `f6c5556`: new run `741cc689bc222f651edf76e8d7c9d2c7` active at sequence0, exact reviewed unit/executable independently checked and old failed-run archive preserved. [Installed receipt and remaining workload gates](../hetzner-network-endpoint.md#fresh-witness-active-and-unused) distinguish this fresh unused endpoint from network reliability acceptance.

## Consumed741 profile and fresh same-stack acceptance

The sections above describe the historical e604/5ad retirement and activation of
741. Witness741 was subsequently consumed by failed `service-split-13345ca8d8d1`;
it is not unused. Its original failed report stays failed. The explicit `741`
profile adds source support for another preserved archive/activation sequence;
no live741 archive, containment, new identity or successful cycles are claimed.

`plan_network741_witness_retirement.py` pins report SHA256
`a68531c97b1b5d26fc3c6d01afc2bd1edb16cb56e89838d0e6096da6b0cc7fcb`, QGA68666,
original VM UUID, reviewed741 unit SHA256 and unchanged endpoint executable. It
uses the original report's two exact VMM owners and installation identity. The
consumed sequence must be at least310 (the retained observed floor) and at most200000; sequence141 belongs to the
historical5ad profile and is not assumed for741.

In addition to the existing exact terminal schema,741 requires:

- `retained_source_containment`: exact checkpoint `c27d13fa378facb5ab4788df4e27bc27`
  and pinned manifest, mechanism `offline_isolated_vm` or
  `quarantined_installation`, literal `restart_unavailable`,
  `source_files_preserved`, `holds_preserved`, and private observation SHA256.
- `partial_resume`: exact failed operation `5d170a95714ccae24b6d384354903f36`,
  pinned command SHA256, exact process lineage absent, owned cgroup empty,
  namespace absent and retired-receipt SHA256.
- `recovery_services_stopped` and `recovery_observation_sha256` for the scoped
  temporary recovery services, in addition to ordinary installation unbinding.

These are fresh operator observations, not remote attestation. Their exact field
names/types are enforced in the profile. Retirement and target-copy disposal
leave13345 `resume_retryable`; they do not establish restart unavailability.
Do not manufacture containment from stopped services or a quiet witness counter.
Creating another VM does not itself contain the old checkpoint. No command here
authorizes resuming, deleting, moving or releasing holds on retained13345.

Use a newly reviewed immutable package containing the six existing failed-witness
modules plus `plan_network741_witness_retirement.py`; verify every source hash.
All placeholders below denote protected absolute paths or independently reviewed
identities. Planning is local-only:

```sh
python3 plan_network741_witness_retirement.py \
  --report PRIVATE_ORIGINAL_REPORT --terminal-evidence FRESH_TERMINAL \
  --endpoint-observation FRESH_ENDPOINT --output NEW_PRIVATE_PLAN
```

Only after real containment and endpoint identity review, the scoped endpoint
root invocation is:

```sh
python3 archive_failed_network_witness.py --profile 741 \
  --report PRIVATE_ORIGINAL_REPORT --terminal-evidence FRESH_TERMINAL \
  --endpoint-observation FRESH_ENDPOINT \
  --expected-machine-id VERIFIED_MACHINE_ID \
  --expected-unit-sha256 VERIFIED_741_UNIT_SHA
```

The executor still rechecks freshness immediately before mutation and stops only
the owned endpoint. It requires the exact historical5ad archive and active741
fresh child, independently revalidating old journal HMAC/inodes, archived report,
unit and original credential plus the active-child unit/key bindings. Other
unfinished intents refuse. It never rewrites the historical archive or relaxes
an arbitrary `archived` phase into permission. The new whole-state archive is
`/var/lib/agents-cloud-endpoint-transitions/failed-741cc689bc222f651edf76e8d7c9d2c7`.

Preparation and activation both require another current terminal observation,
matching the archived identities and preserving containment. Each expires after
300seconds and is retained privately as `prepare-containment.json` or
`activate-containment.json`. Generate no identity until preparation passes:

```sh
python3 activate_fresh_failed_witness.py prepare --profile 741 \
  --terminal-evidence FRESH_TERMINAL --expected-machine-id VERIFIED_MACHINE_ID
# Independently review the exact new unit/run; only run/credential may differ.
python3 activate_fresh_failed_witness.py activate --profile 741 \
  --terminal-evidence FRESH_TERMINAL --expected-machine-id VERIFIED_MACHINE_ID \
  --expected-new-run-id REVIEWED_NEW_RUN \
  --expected-new-unit-sha256 REVIEWED_NEW_UNIT_SHA
```

Failure retains private evidence and does not retry, reset, delete, automatically
restart or release reservations. Activation is not a workload acceptance result.
The e604 default profile and original historical source-manifest pins remain
supported unchanged.

After genuine two-cycle acceptance of the new run, the existing completed-run
preparer accepts this provenance with `--failed-witness-profile 741` and
`--reviewed-source-commit EXACT_REVIEWED_40_HEX_COMMIT`, alongside its existing
failed-archive, deployment-verification, deployment-source-manifest, original
baseline and controller arguments. The exported manifest must match that
independently supplied commit and all seven source hashes of the reviewed local
package. Export actual deployed hashes; do not fabricate provenance by copying
expected values. Failed/incomplete cycles, incorrect profile, source mismatch or
missing review refuse before randomness. The resulting ordinary completed-v2
package uses the existing independently reviewed `inspect`/`apply` driver.
See [completed rotation](network-endpoint-completed-rotation.md) and the
[matching controller/launcher commands](network-checkpoint-witness-controller.md).
Use a separate fresh identity/config/directories for100 cycles; never reuse the
two-cycle witness. Keep both runs on an unchanged validated stack. The original
plan's initial same-host policy does not require an upgrade transition first.

### Separate fresh lab recommendation

The [original provisioned VM report](../reports/m0-lab-provisioned-2026-11-06.md)
records the reproducible ingredients and preserved seed/domain/checksum inputs,
but is not a reusable provisioner. The service-split harness refuses existing
fixed installation paths and accounts. A separately named isolated VM avoids
adopting or overwriting13345; it does not satisfy old-source containment.

Root's current read-only capacity observation reported52.5GiB available memory
and268GiB backing-filesystem free; recheck at allocation. Recommended fresh domain
`agents-cloud-m0-02` uses its own
`/var/lib/libvirt/images/agents-cloud-m0-02`, unique domain UUID/MAC, OS/data/seed
files and data serial, host-passthrough4vCPU/16GiB,24GiB OS and96GiB data. Account
for the full sparse growth budget of both old/new VMs and preserve the reviewed
parent reserve. Never clone the running old VM or its disks, reuse its UUID/MAC,
format an existing disk, or alter its service/network configuration.

Use the separately verified official Ubuntu24.04 image/checksum/signature, new
cloud-init identity, qemu-guest-agent management and disabled autostart. Reuse the
existing libvirt default NAT only after fresh inspection confirms it unchanged;
do not add parent bridges/firewall policy or restart unrelated services. Inside
only the new VM, verify the exact new virtual-data serial and absence of a
filesystem before XFS initialization, mount by UUID, prove reflink independence,
KVM API/create-VM, cgroups and nested CPU support, then pin Firecracker/jailer,
guest images and toolchain. Record before/after parent preservation and a fresh
compatibility fingerprint. No new VM boot or qualification is established by
these source instructions.

Local validation:29 tests passed, comprising21 existing planner/archive/activation/
completed-adapter cases and eight741 profile cases. Controlled filesystem tests
use real journal HMAC and inode-preserving archive operations; systemd/root
observations are fixtures. Tests cover exact lineage/containment refusal, stale
proofs, historical-chain corruption/partial activation, no randomness without
containment, and completed-rotation profile/source refusal. They are not live
endpoint or full Linux acceptance.

The QGA68666 identity is retained with the original controller/launcher terminal evidence in `/Users/cristian/.local/share/agents-cloud-network-run-741cc689/launcher/live-handle.json` (PID68666, exact VM UUID) and sibling `terminal.json` (`exited:true`, exitcode1); see [terminal report and ownership observations](../reports/network-741-terminal-failure-2026-11-16.md). The profile does not substitute a controller wrapper PID for that guest execution identity.

For `offline_isolated_vm`, containment additionally requires `offline_domain`
with exact name `agents-cloud-m0-01` and original UUID, state `shut off`,
`autostart:false`, `managed_save_absent:true`, positive original parent QEMU PID
and start ticks, `exact_parent_qemu_lineage_absent:true`, and observation SHA256.
Root must bind that process identity to the exact domain before shutdown and
verify its absence afterward; a missing process without lineage is insufficient.
Only this complete offline branch permits `retired_installation_unbound:false`:
powered-off service configuration can truthfully remain bound. The ordinary
process-absence fields remain required. The quarantined-installation branch
still requires both services unbound. Missing fields, another domain, running
state, autostart, managed-save residue or uncertain QEMU lineage refuse. This
schema does not itself shut down a domain or authorize retained-data mutation.

Root reviewed final source `a0209f215ed1ad3f50639d90b2de5d9a2ea75c7a` with no remaining blocking findings and independently reran all29 profile/historical tests successfully. These are controlled fixtures, not live741 archival, containment, activation or workload acceptance. Integration `3560def` was subsequently merged with only additive tracker conflict resolution; executable741 source stayed unchanged.


## Same-boot retained13345 execution quarantine

`scripts/lab/quarantine_retained13345.py` is an exact-run source executor, not a
live containment receipt. It preserves original boot
`b0a6125a-cb90-4700-a5a9-fcc03f5e1243` and the01 SMBIOS UUID. It never stops,
starts or reboots the VM/services, executes SQL, resumes a checkpoint or releases
storage. Root owns fresh inspection, reviewed manifest selection and any apply.

The immutable anchors are the independently observed node/helper unit hashes,
original `/etc/agents-cloud-services` device64769/inode87215/mode0700 and
`/opt/agents-cloud-services` device64769/inode42327/mode0755. Fresh inspection
captures every protected tree entry's identity, mode and file hash. It requires
both ordinary units inactivePID0, disabled, exact fragments, no drop-ins/triggers/
control groups or enablement aliases; both scoped temporary recovery units must
be not-found/inactivePID0. Matching execution processes, owned namespaces or
populated operation cgroups refuse. Refusal never kills a process.

Before and after apply, it rehashes all15 source disks and checkpoint files and
compares device/inode/length/content against the pinned original inventory
`pre-disposal-source-inventory.json` SHA256
`29da318930d41eebc8917f45da69294cc1fac910b46d79bc505eb98d5f561b44`.
The pinned post-disposal database dump is also preserved and rehashed. Preserving
that dump is not fresh SQL hold verification or restore testing: root must retain
independent before/after CP hold observations. The tool issues no CP mutation.

Stage this module with `network_endpoint_rotation.py`,
`network_endpoint_transition.py`, `checkpoint_network_terminal.py` and
`plan_failed_network_witness_retirement.py` from the reviewed source manifest.
Do not supply a guessed manifest or replace a failing pin. Inside only original01:

```sh
python3 quarantine_retained13345.py inspect --manifest NEW_PRIVATE_MANIFEST
# Review exact manifest digest, all source/config/unit pins and live containment.
python3 quarantine_retained13345.py apply --manifest NEW_PRIVATE_MANIFEST \
  --expected-manifest-sha256 INDEPENDENTLY_REVIEWED_SHA256
```

Inspection writes an exclusive private manifest and performs no service mutation.
Apply holds an exclusive root lock, repeats all checks and requires exact manifest
equality. It creates a durable journal under the existing recovery backup:
`/var/lib/agents-cloud/recovery-backup-13345-88cv3v8k/execution-quarantine`.
Only these four paths move, by same-filesystem rename preserving inode/content:

- `/etc/agents-cloud-services` → `/etc/.ac13345-execution-quarantine/agents-cloud-services`
- `/opt/agents-cloud-services` → `/opt/.ac13345-execution-quarantine/agents-cloud-services`
- Both `/etc/systemd/system/agents-cloud-{node,helper}.service` files → the
  corresponding files under `/etc/systemd/system/.ac13345-execution-quarantine/`.

Archive parents are root0700. Service configuration, credentials and executables
remain preserved behind those private parents. The original two unit paths become
persistent `/dev/null` masks. Only `systemctl daemon-reload` is called; final checks
require masked/inactive units, unchanged boot, absent owned execution and unchanged
source inventory/dump/archive contents. No runtime, account, service-agent,
service-install, checkpoint, backing file or ownership metadata is removed or
rewritten. The fresh workload belongs in02, so01's remaining fixed paths need not
be freed.

Every step is separately fsynced. Any failure leaves the journal and preserved
artifacts for explicit reconciliation; existing journals/archives block another
apply. There is no automatic rollback or restore command. The returned
`installation_unbound` describes the scoped execution quarantine, not permanent
protection against a privileged operator intentionally undoing it. Root must
independently verify the resulting state and issue a fresh741 terminal/containment
observation before endpoint archival. This tool does not create that evidence on
root's behalf.

Seven local tests pass using real temporary rename/inode/hash operations and
controlled host/systemd fixtures. They cover preserved files, only-daemon-reload
behavior, changed inputs, existing intent refusal, interrupted retention,
unsafe file reads, original-boot refusal and active/triggered-unit refusal. No
live quarantine, CP hold equality or runtime acceptance is established.

Quarantine process refusal includes versioned Firecracker/jailer and recovery node/helper/CP executable prefixes, plus original source69093/start4123994 and peer69183/start4128754 identities. The partial resume never recorded a runtime PID: it is bound by operation5d170a95714ccae24b6d384354903f36, exact command hash and retirement receipt32fcb4f6…225d5f in unchanged v2/revision3 ownership, not an invented process identity. Namespaces/cgroups and executable scans supplement these exact pins.

The separate `persistent-checkpoints/5d170a95714ccae24b6d384354903f36.resume-retired.json` record is also pinned to SHA256 `4114b3a0b921e4e30d9db7733e977acfdf355887b74f7c732d82ed3d8fca2600` before and after quarantine; its only recorded PID is the original source exit.


The first actual quarantine inspection safely refused before writing a manifest:
the retained jail contains two dead Unix sockets and four character nodes, while
the original15-file inventory intentionally contains regular files only. The
focused correction pins exactly those six paths, file types/modes, uid/gid200000,
device64784, inodes and device major/minor numbers from independent inspection.
It never opens or hashes a socket/device. It requires both socket paths absent
from the bounded `/proc/net/unix` table, rejects unknown/replaced special entries,
and requires the complete six-entry set unchanged before/after. The15 regular
files retain their original exact hash/inode baseline. Nine controlled local
tests pass; actual corrected inspection/apply remain separate runtime gates.

### Read-only verification after interrupted final checks

The actual apply preserved all four trees/unit files, created both masks and ran
daemon-reload, then failed its final systemd check: systemd reported the exact
unit-file path as `FragmentPath` while both state fields were `masked`. This is
not permission to retry apply. The original seven-step journal remains failed
and must not be rewritten or supplied a fabricated terminal step.

The focused correction accepts either `/dev/null` or the exact owned unit-file
path as the fragment only when `lstat` proves that exact unit path is a symlink
whose target is exactly `/dev/null`. Other fragments, regular files and other
symlink targets refuse. Existing inactivePID0/drop-in/trigger/alias checks remain.

Use the separate read-only command with the **original** reviewed manifest and
digest, after deploying/reviewing the corrected source:

```sh
python3 quarantine_retained13345.py verify --manifest ORIGINAL_PRIVATE_MANIFEST \
  --expected-manifest-sha256 ORIGINAL_REVIEWED_MANIFEST_SHA256
```

`verify` opens the existing transition lock read-only/shared (never creates it),
requires the exact interrupted seven-step journal and matching manifest, and
checks masks, configuration-path absence, private archive identity/content/set,
source15-file and six-special-object preservation, retained retirement record,
database dump, original boot and process/resource absence. It compares the entire
journal's identities and hashes before/after. It never calls apply, appends an
event, reloads systemd, renames anything or changes a mask. The returned scope is
`retained13345_quarantine_postconditions_only`, with `original_apply_completed:false`
and `journal_unchanged:true`. Root may preserve that separate observed outcome;
it does not retroactively turn the failed apply into success.

Eleven controlled local tests pass, including the actual systemd fragment shape,
wrong mask targets, unchanged interrupted-journal verification, no additional
service commands and corrupted-step refusal. No corrected live verification
result is claimed by this source change.


Installed postcondition verification subsequently passed at reviewed source
`f7086116d8755a3a9cdbbe34227355765fc4c368`, executor SHA256
`84c53b9831252655f9826f3a098f8c7fce82aacffa876fb654f8a463540d79ef`.
QGA73906 exited0, verified the original manifest
`564eb8907e6e8f10732b6d773baa3cb404eeeea8f89909a49aa9d3bf498da583`,
unchanged seven-step journal, source files/specials/archives, masked services and
unbound installation on the original boot. The result explicitly retains
`original_apply_completed:false`: the earlier apply failure was not rewritten.
A separate CP comparison passed unchanged holds/generation against the
coordinator-verified baseline SHA256
`3f40ebabb02f7139b1a76ebeb5b41d8b022b6e26b70c7d7f16805041b52cf71b`,
and the original failed report is unchanged. [Curated receipt and boundaries](../reports/evidence/retained-13345-retirement/quarantine-postconditions.json)
records these separate proof layers. Subsequent parent comparison found identical running services and original VM UUID,
and unchanged non-render container rows. Render containers were replaced/scaled
from workers1–5 plus RTMP to workers1–20 plus RTMP; the cause is not established.
Our quarantine actions used QGA only and performed no parent mutation. Firewall
was not compared. This does not establish all applications unchanged, witness
archival, checkpoint resume or any new network cycle.

### Fresh read-only741 terminal collector

`collect_network741_terminal.py` produces the operator terminal receipt required
by the strict741 planner from current observations on the original lab01. It
performs no SSH, QGA calls, service changes, archive, restart, checkpoint action,
or database mutation. Its only writes are two new exclusive, fsynced mode0400
evidence files in operator-selected existing private directories. If the second
write fails, retain the first file and use new output names; it never overwrites
or automatically retries.

The collector requires root, exact lab01 SMBIOS UUID and original boot, the
reviewed quarantine verifier at its fixed staged path/hash, and the unchanged
quarantine manifest/seven-step journal. It holds the existing quarantine lock
shared without creating it. Source hashes/inodes/specials and masked/unbound
installation are verified through that verifier. The original failed report and
retained local launcher inputs have exact compiled SHA256 pins:

- `launcher/terminal.json`: `8712a65e48f64a59a6ffbabcce1939f1e9c3206af213195a841b10f731d24e47`
- `launcher/live-handle.json`: `652548491aeff51197918dbd2e1d568faa0b76b59fcb66b1a3491ab8206ecfb8`

These bind the already observed terminal QGA68666 result to lab01. They are not a
new QGA query. Current terminal proof comes from repeated live process, resource,
unit and control-plane checks: the two report PID/start-tick pairs and helper
lineage are absent; both original prepared/launched journals equal the pinned
report; no process uses either runtime UID or a recognized execution binary;
matching cgroup names or historical inode identities are empty; and all three
runtime namespaces are absent. The partial resume must have its exact retained
retirement receipt/ownership and no prepared/launched journal. No target PID is
invented for that never-launched attempt.

Two read-only PostgreSQL queries must exactly match the preserved baseline
`3f40ebabb02f7139b1a76ebeb5b41d8b022b6e26b70c7d7f16805041b52cf71b`.
Only the existing protected original database configuration is read. The URL must
use loopback and exactly `search_path=node_smoke_642d7318df07&sslmode=disable`;
inherited PostgreSQL environment overrides are removed. The collector forces
read-only transactions, a10-second statement timeout and the exact schema.
Neither credentials nor the URL are printed or included in evidence.

The detailed observation includes the original owner metadata, current lineage
observations, process-inventory digest, cgroup events/process lists, namespace
absence, typed retirement ownership, units, and non-secret control-plane baseline
comparison. Its canonical hash is embedded in both containment/recovery fields
of the planner-compatible terminal receipt. Collection taking more than300
seconds refuses; the downstream planner independently enforces its existing
300-second freshness window measured from the earliest collection time, not its
completion. The detail file separately records completion time.

Stage the reviewed collector and its imports (`plan_network741_witness_retirement`,
`plan_failed_network_witness_retirement`, `network_endpoint_rotation`,
`network_endpoint_transition`, `checkpoint_network_terminal`) in a private
root-owned lab01 directory. Preserve the already reviewed quarantine verifier
and original manifest. Copy the three exact retained local inputs into that
private staging directory without editing their bytes, with mode0400 or0600.
After verifying source/input hashes, the coordinator may invoke, with fresh
output names:

```sh
python3 -B /opt/agents-cloud-lab/REVIEWED-741-COLLECTOR/collect_network741_terminal.py \
  --report /opt/agents-cloud-lab/REVIEWED-741-COLLECTOR/failed-report.json \
  --launcher-terminal /opt/agents-cloud-lab/REVIEWED-741-COLLECTOR/launcher-terminal.json \
  --launcher-handle /opt/agents-cloud-lab/REVIEWED-741-COLLECTOR/launcher-live-handle.json \
  --observation-output /var/lib/agents-cloud/recovery-backup-13345-88cv3v8k/REVIEWED-FRESH-observation.json \
  --output /var/lib/agents-cloud/recovery-backup-13345-88cv3v8k/REVIEWED-FRESH-terminal.json
```

The capitalized path components are operator-selected reviewed staging/output
names, not shell variables. A refusal emits only a generic error; investigate
without weakening pins or copying old terminal booleans. A successful receipt
permits the separate741 planner to validate fresh terminal evidence, but does
not itself authorize witness archive or new runtime execution.

Nine controlled local tests cover planner compatibility, all input hash pins,
wrong launcher/VM/boot/PID identities, stale/change-between-observation refusal,
actual temporary proc/cgroup/journal fixtures, and PostgreSQL URL/environment
boundaries. No remote collector execution or new witness archival is credited by
these source tests.


Installed741 collection, archival and fresh activation subsequently completed;
the old failed result remains unchanged and no new network cycle is credited.
See the [observed rotation report](../reports/witness741-rotation-2026-11-16.md)
for exact receipts, initial safe refusals and remaining acceptance gates.
