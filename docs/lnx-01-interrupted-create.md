# LNX-01: interrupted create, single-host recovery

Status: source and local fault tests (fake kernel side). There is no installed-host
Firecracker run yet. Two-host scheduling is out of scope (needs D-01).
Register: [LNX-01](security/findings-register.md#lnx-01), with the remainder in
[LNX-17](security/findings-register.md#lnx-17) to
[LNX-19](security/findings-register.md#lnx-19). The defect found by the
tests is [LNX-20](security/findings-register.md#lnx-20).

## What changed

- **Interrupted-create recovery.** Before this change, a create whose helper
  died after its start intent and before its started record had no recovery
  path. `RecoverStopped` refused it for good, the owner stayed fenced and its
  capacity stayed charged. Explicit operator recovery
  (`internal/hostruntime/persistent_recovery.go:183` →
  `recoverInterruptedStart`, `persistent_recovery_interrupted.go:40`) now
  retires it under the started-owner rules:
  - the identity matches exactly and the preparing helper is dead;
  - the resources are pinned or proved absent;
  - a durable recovery intent is written before any mutation;
  - the disks are retained.

  It publishes the never-started stopped terminal that `failedCleanStart`
  publishes (`persistent.go:561`). The control plane then releases compute
  only (`internal/machines/observations.go:258`); the disks stay charged until
  an ordinary deletion. It never signals or adopts a process.
- **Empty journal directory is no history** ([LNX-20](security/findings-register.md#lnx-20),
  found by test). `Start` creates `persistent/` before its first intent
  (`persistent.go:207`). A kill between the two left an empty directory, which
  `history` refused. That fenced the owner and, through fleet resource usage,
  all helper admission on the host. An empty directory now holds no history
  (`persistent.go:462`). The parent barrier now runs on every start
  (`persistent.go:212`): a retry finds the directory already present but
  possibly not durable. This is the same defect shape as
  [LNX-09](security/findings-register.md#lnx-09).
- `interruptedStartAbsent` validates the operation id before it joins host
  paths (`persistent_recovery_linux.go:655-658`, `TestHostPathInventoryGuard`).
- **Tenant network retention.** The pool prune tombstones the allocations of
  owners with D3 evidence: a valid `persistent/X.stopped.json`. Interrupted-create
  recovery runs its absence proof, validation and drain only while that terminal
  is absent. An open recovery intent without a receipt keeps X out of the victim
  set (`tenantNetworkOpenRecoveries`). The receipt-absent drain now refuses a
  terminal explicitly (`TestCreateInterruptTerminalWithoutReceiptHoldsProofs`).
  The three functions are classified in `tenant_network_retention_guard_test.go`.
  The code cannot reach that state. After its recovery intent, only recovery
  publishes a terminal, and it writes its receipt first. A failed start
  publishes only while it holds the owner lock, and recovery needs that lock
  free. If the state is ever found, it means tampering or a defect. The owner's
  history is terminal there, so it does not fence the host. The open intent
  keeps one pool allocation out of the prune. The operator action is to
  investigate and report it. Removing the terminal by hand is not a supported
  repair.

## Step map

"Retry" means that after a restart the node agent re-reads its durable command
inbox. `runtimeLookup` then finds no owned runtime (`internal/nodeclient/runtime.go:69`),
so the agent asks for a fresh grant and calls `StartProfile` again. That call
replays the existing route. "Recovery" means explicit operator recovery
(`shapebox` → `internal/localhelper/operator_recovery.go:109` → `RecoverStopped`,
`persistent_recovery.go:106`), followed by ordinary deletion.

| # | Durable step | Code | Marker / record | Helper crash | Node-agent crash | Host power loss |
|---|---|---|---|---|---|---|
| 0 | CP create: machine, reservation, command in one transaction | `internal/machines/admission.go:272-305` | CP rows | n/a | n/a | Before commit nothing exists; after commit the keyed retry returns it (`create_retry_integration_test.go:37`) |
| 1 | Agent persists the command, acks, persists the receipt | `internal/nodeclient/commands.go:78`, `:82`, `:93` | `command-inbox/<id>.command.json`, `.receipt.json` | n/a | Inbox re-read; unacked command acked again | Same; immutable files are fsynced |
| 2 | Start grant | `internal/machines/authorization.go:14` | CP grant | n/a | Fresh grant on retry | Same |
| 3 | Fleet route = host capacity reservation | `internal/hostruntime/fleet.go:604` | `fleet/<id>.json` | No intent: `Inspect` answers not-found, the route keeps the slot reserved, and the retry completes the create | The helper start continues on the manager context (`persistent.go:192`); the agent's retry finds it | Route lost (nothing to do) or durable (retry) |
| 4 | Owner workspace | `fleet_journal.go:235` | `fleet/<id>/` | Retry | as 3 | as 3 |
| 5 | Start lock, history, journal dir + parent barrier | `persistent.go:131`, `:154`, `:207`, `:212` | `persistent/` (empty) | Retry. **Before this change** the empty directory fenced all admission ([LNX-20](security/findings-register.md#lnx-20)) | as 3 | as 3 |
| 6 | Start intent | `persistent.go:216` | `persistent/<id>.intent.json` | Recovery: resource absence proved, nothing removed. **Before this change** no recovery path existed | as 3 | Intent lost → retry; durable → recovery |
| 7 | Session dirs, pinned binaries, jail, reflinked disks + dir barrier | `persistent_linux.go:129`, `:151`, `:236`, `:246`, `:266`, `:273` | `persistent-disks/<id>/…` | Recovery; disks retained, then removed by ordinary deletion | as 3 | as 6; disk bytes not used by recovery |
| 8 | Network namespace; network claim, host veth, nft table, TAP (restricted); cgroup | `persistent_linux.go:304`, `:327` (`network_pool_linux.go:999`, `:1025`, `:1045`), `persistent_linux.go:343` | pool claim; kernel objects | Before N3 **refused** ([LNX-18](security/findings-register.md#lnx-18)): the objects had no pinned identity. Since N3: the kernel intent (new creates) or an operator evidence record ([W1 and W2](#windows-w1-and-w2-owner-decision-n3)) | as 3 | Kernel objects gone at reboot; cross-boot is [LNX-02](security/findings-register.md#lnx-02) |
| 9 | Prepared ownership | `persistent_linux.go:360` → `persistent_ownership_linux.go:204` | `persistent-ownership/<id>.prepared.json` | Recovery: the pinned cgroup must be empty or gone; drain | as 3 | as 8 |
| 10 | Spawn the jailer/VMM in the cgroup; launched record | `persistent_linux.go:379`, `:414` → `persistent_ownership_linux.go:299` | `.launched.json` | Recovery refuses while a VMM is alive in the pinned cgroup. The operator stops it (recovery never signals), then recovery drains | as 3 | as 8 |
| 11 | Configure and boot over the API | `persistent_linux.go:434-458` | none | as 10 | as 3 | as 8 |
| 12 | Started record | `persistent.go:246` | `persistent/<id>.started.json` | Existing owner-lost recovery (started path). A running VMM is never adopted | Agent reports the runtime (`nodeclient/runtime.go:112`) | as 8 |

A zero-length route, intent or started record is the poisoned form that
`writeExclusive` leaves after a failed write or data fsync. Recovery refuses it
([LNX-19](security/findings-register.md#lnx-19)). A zero-length ownership record
never committed, so recovery treats it as absent
(`persistent_recovery_interrupted.go:272`).

### Namespace identity (LNX-22)

The prepared record pins the network namespace by its nsfs `(dev, inode)`
and, since [LNX-22](security/findings-register.md#lnx-22), by its network
namespace cookie (`namespace_cookie`). The kernel reuses namespace inode
numbers once a namespace is freed, so a namespace bound later at the same
`/run/netns/ac-persistent-<id>` name could carry the pinned pair. The cookie
is taken from a per-boot 64-bit counter when the namespace is created and is
never handed out again (kernel 5.14 and later; the nsfs `NS_GET_ID` ioctl is
not in 6.8). `prepareOwnership` reads it from a socket made inside the
namespace (`ownershipNamespace`, `netnsCookieFD`), and every recovery that
finds the name (`recoveryResources.pinNamespace`, which interrupted-create,
started-owner, ordinary-resume, checkpoint and contained recovery share)
refuses a namespace whose cookie differs. While recovery holds the
namespace, its inode number cannot be reused, so the later unused, alias and
drain checks by `(dev, inode)` name the same namespace.

- Records written by older helpers (REV_S5 and earlier) have no cookie. The
  field is omitted, so their bytes and SHA-256 are unchanged, and recovery
  keeps the `(dev, inode)` check alone for them, as before.
- An older helper cannot read a record with a cookie (unknown field) and
  fails closed (recovery required).
- When the name is absent, recovery still refuses while any process or
  descriptor reaches a namespace with the pinned `(dev, inode)`, even an
  unrelated one with a reused number. That side fails closed and is a
  liveness limit only.

## Windows W1 and W2: owner decision N3

Owner decision N3, 5 December 2026 ([decisions brief](decisions-brief.md),
N3): both LNX-18 options, and the LNX-19 candidate rule. The code is
[PR #865](https://github.com/Shapehost/shapebox/pull/865); every rule is one
field of `interruptedCreateRules` in
`internal/hostruntime/interrupted_create_n3.go`, and `n3Rules` holds the
decided set.

Before N3, recovery refused both windows. The interrupted create's start
intent has no terminal, so `history` refuses the owner, and through fleet
resource usage that refuses helper admission for every owner on the host.
`shapebox` recovery refused and ordinary deletion needs a terminal, so the host
stayed fenced with no supported action. Any manual removal of the objects or
records is still outside the safety rules.

- **W1, unpinned kernel objects** ([LNX-18](security/findings-register.md#lnx-18)).
  A kill after `netns add` and before the prepared record leaves a network
  namespace, a network claim, a veth, an nft table, a TAP or a cgroup with no
  recorded identity. Their names come from the operation id (the host veth
  from its first 10 characters), so nothing proved that an object of that
  name is this create's. The same window had a race: the helper's
  `ip netns add` child does not die with the helper and did not hold the
  close-on-exec owner lock, so a recovery could prove the namespace absent
  before the orphan created it.
- **W2, poisoned lifecycle records** ([LNX-19](security/findings-register.md#lnx-19)).
  A zero-length route, start intent or started record after an I/O failure
  or a kill inside `writeExclusive`. Nothing tells "never committed" from
  "committed data lost" for these records.

### LNX-18 (a): pin an identity before the first kernel object (new creates)

- After its retained work directory and before `ip netns add`, a fresh
  create writes `persistent-ownership/<id>.kernel-intent.json`
  (`CreateKernelIntent`). It pins the helper process (PID and start ticks),
  the boot and the work directory. Restarts, restores, checkpoint resumes
  and contained starts keep their own contracts and write none.
- The window's children (`ip netns add` and the whole network setup)
  inherit the owner lock (`withCreateWindowLock`, `ExtraFiles` in
  `fixedCommand` and `networkCommand`). Recovery takes that lock without
  blocking, so it cannot run while any child of the window lives: this is
  the no-surviving-child proof, and it closes the race above.
- Recovery (`unpinnedKernel`, `persistent_recovery_unpinned_linux.go`)
  removes the window's objects by their exact derived names. Before it
  removes anything it requires the same boot, the pinned helper dead
  (`recoveryDead`, the dead-helper proof), a pool claim written by that
  helper and never staged or tombstoned, an empty cgroup no one else can
  write, a namespace with only `lo`, the veth peer, `tap0` and the claim's
  own table, unused and with no alias, and a host veth with the create's
  alias or none (for an active claim, the recorded ifindex and policy
  digests). The pool refuses two unreleased claims with the same veth
  prefix, so a name collision refuses. Each identity is re-checked just
  before its removal; the claim is released last, after the window is
  verified empty.
- The kernel intent is permanent history, like `prepared.json`. The reboot
  inventory accepts it only bound to its prepared record (same helper, boot
  and work directory, written before preparation) or to the never-started
  terminal of a cleanly failed start.

### LNX-18 (b): by-name removal on an operator evidence record (existing hosts)

This applies only to a create with no kernel intent, which is a create
started by a helper from before N3. It is the CKP-02 §5 rule
([design](design/failed-installation-teardown.md) §5, Q2), run by the same
engine with these differences:

- **Owner lock.** Recovery holds the owner lock throughout, as for every
  explicit recovery. A live creating helper holds that lock, so taking it
  also proves the creating helper is gone.
- **Dead-helper proof.** If a pool claim exists, its writer must be no live
  process (`poolOwnerLive`, a `/proc` scan for the claim's owner hash).
- **No surviving helper child.** Every process in the helper's own cgroup
  must be this helper or its own child (`noOrphanHelperChildren`). A child
  of a dead helper is reparented, so it refuses while it lives.
- **Operator evidence record.** `UnpinnedCreateEvidence` at
  `/run/shapebox-lnx18-evidence/<operation>.json`. It holds the host,
  the boot, the operation and command, the condition-5 attestation that no
  qualification, lab-network fixture or other tool made `ac`-prefixed
  objects on this host since boot, the reviewer, the ticket, and the
  identity of each object approved for removal (namespace and cgroup
  inode, host ifindex, nft table handle). Recovery refuses a present object
  that was not approved or whose identity differs. An approved object
  already gone is accepted, so a replay after a partial removal uses the
  same record. The receipt binds the record's SHA-256.

#### Operator procedure for LNX-18 (b)

1. Confirm the refusal: `shapebox node runtime-recover` for the exact
   operation, command hash and a stable recovery id refuses, and the
   operation has a start intent and no `prepared.json` or
   `kernel-intent.json` in `persistent-ownership/`.
2. Draft the record (read-only):
   `shapebox node runtime-recover-evidence --operation OPERATION --command-sha COMMAND_SHA256 > draft.json`.
   The draft carries this host, this boot and the identity of each live
   object of the window, and it is not yet a valid record.
3. Review. Check each listed object by its derived name
   (`ac-persistent-OPERATION`, `acpo` and `acpn_` with the id prefix, the
   runtime cgroup `persistent/OPERATION`), check that no qualification or
   lab-network fixture ran on this host since boot, and record the review
   in a ticket. Remove from the draft any object that must not be removed;
   recovery then refuses while it is present.
4. Complete the record: set `no_foreign_ac_objects_since_boot` to `true`,
   and set `reviewer` and `ticket` (printable ASCII, at most 128
   characters). Change nothing else.
5. Install it as root, on the same boot:
   `install -d -m 0700 /run/shapebox-lnx18-evidence` and
   `install -m 0600 draft.json /run/shapebox-lnx18-evidence/OPERATION.json`.
   The record lives under `/run`, so it never outlives the boot. A reboot
   makes the record and the window moot (kernel objects do not survive it;
   cross-boot retirement is [LNX-02](security/findings-register.md#lnx-02)).
6. Rerun `shapebox node runtime-recover` with the same identity. The receipt
   names `attribution: lnx18b_operator_evidence` and the record's SHA-256.
   Keep the record, the ticket and the receipt together as the evidence of
   the removal. The control plane then releases only compute, and ordinary
   deletion removes the rest, as for every LNX-01 recovery.

### LNX-19: discard a zero-length start intent

- `discardEmptyStartIntent` runs under the manager mutex and the owner
  lock, before history is read. It acts only on the exact form
  `writeExclusive` leaves (the helper's own regular file, mode 0600, one
  link, zero length).
- It requires that nothing else of the operation exists: no entry naming
  the operation in the workspace root or in any directory under it (every
  record family, including the kernel intent, the CKP-108 unspawned record
  and retained disks), no restore or import marker naming it, no restart
  lineage, and the LNX-01 absence proof (no kernel object, no claim). Then
  the intent never committed: `Start` returns as soon as its write fails,
  so no resource follows it.
- It re-checks the same inode before the unlink. The unlink and the
  directory barrier go through the durable seam. The call returns
  `ErrStartIntentDiscarded`; the operator socket answers 409 with a
  distinct body, which `shapebox` prints. There is no receipt. The operation
  is back to its route alone, which keeps its capacity reserved, and the
  control plane's retry of the same command completes the create.
- A zero-length started record (it follows a live VMM) and a zero-length
  route stay refused.

### Repairs found by the N3 crash-at-each-step tests

These apply to every explicit recovery, not only N3's:

1. A zero-length recovery intent or receipt never committed (the intent
   precedes every mutation, the receipt precedes the publication); a
   replay unlinks and rewrites it (`discardUncommittedRecovery`).
2. A zero-length recovered `stopped.json` is unlinked and republished only
   when this exact request's committed receipt binds its bytes
   (`discardUnpublishedRecoveredStop`). Without that receipt it stays
   refused. N3's text does not name this record; the owner accepted this
   rule on 2026-12-06 (register row
   [LNX-21](security/findings-register.md#lnx-21)).
3. `readInterruptedOwnership` syncs the ownership directory before a
   recovery reports success, so a failed kernel-intent write's name is
   durable.

## Tests

- The create family in the M5-05 matrices (`create-isolated`,
  `create-restricted`): process death
  (`durable_transfer_death_linux_test.go:182`), power loss and I/O error at
  every durable boundary (`durable_transfer_sequences_linux_test.go:628`). Each
  kernel step is reported through the durable seam, so the matrices also kill
  and fail there. After every kill (process death, and errHJAbort in the I/O
  matrix) and every injected I/O error, restart recovery must end with either
  a fully created machine or every resource gone. Under N3 the W1 and W2
  windows also converge. "Every resource" covers the fake netns, TAP, veth, nft table, claim
  and cgroup, the disks and jail, the helper capacity reservation and open
  recovery intents (`persistent_create_interrupt_linux_test.go`,
  `requireGone`). The fake kernel objects and the stand-in VMM survive the
  kill, which is the same-boot worst case. Cross-boot retirement is
  [LNX-02](security/findings-register.md#lnx-02).
- The power-loss matrix does not run recovery on each crash image. It checks
  every image of the uninterrupted run, and of each kill and its retry,
  against two things: the creation-order invariants (`createInterrupt.state`:
  route before workspace, intent before disks and prepared record, prepared
  before launched, launched before started) and the durability of every
  reported success. Lab run (review): create-isolated has 43 operations and
  157 power-loss states, and create-restricted has 47 and 161.
- The matrices drive a mirror of `Start` and use fake kernel proofs. The
  production proofs behind them are not exercised here:
  `inspectRecoveryResourcesLocation`, `recoveryDead` and
  `recoveryEmptyCgroup` need real cgroups and namespaces. The installed-host
  run is in the Remainder. `TestCreateInterruptProductionAbsenceProof` drives
  the production `interruptedStartAbsent` directly. Production `Start` is
  pinned to the mirror's order only by the source guard below, so a
  production-only change (for example dropping the retry barrier) fails only
  that guard.
- Focused tests: `TestCreateInterruptEveryStepConverges`,
  `TestCreateInterruptEmptyJournalDirectoryIsNoHistory`,
  `TestCreateInterruptRecoveryReceiptGapRevalidates`,
  `TestCreateInterruptReceiptCauseBindsStartProof`,
  `TestCreateInterruptTerminalWithoutReceiptHoldsProofs`,
  `TestCreateInterruptProductionAbsenceProof`,
  `TestCreateInterruptLiveLaunchedProcessRefuses`,
  `TestCreateInterruptFailedCleanStartIsNotRecovered`,
  `TestCreateInterruptReceiptStatusIsBound`,
  `TestCreateInterruptRestartLaunchIsNotACreate`. The last four were added
  in review because a mutant of each gate survived the matrices.
  `TestCreateInterruptDriverMirrorsProductionOrder` pins the driver's order
  against the production source.
- The control-plane reservation release is covered by the existing PostgreSQL
  tests (`internal/machines/create_retry_integration_test.go:233`).

## Remainder

- Two-host scheduling ([LNX-17](security/findings-register.md#lnx-17); D-01,
  second compute host).
- An installed-host run of the N3 paths on real nsfs, cgroupfs and
  `ip`/`nft` (the namespace, live-user and cgroup `rmdir` seams of
  `unpinnedKernel`), for example an LW4 extension that opens W1 and W2 on
  purpose.
- An installed-host run of the create family on real XFS, cgroups, netns and
  Firecracker.
- Cross-boot recovery of an interrupted create ([LNX-02](security/findings-register.md#lnx-02)).
