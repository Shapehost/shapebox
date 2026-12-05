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
  (`internal/hostruntime/persistent_recovery.go:143` →
  `recoverInterruptedStart`, `persistent_recovery_interrupted.go:36`) now
  retires it under the started-owner rules:
  - the identity matches exactly and the preparing helper is dead;
  - the resources are pinned or proved absent;
  - a durable recovery intent is written before any mutation;
  - the disks are retained.

  It publishes the never-started stopped terminal that `failedCleanStart`
  publishes (`persistent.go:491`). The control plane then releases compute
  only (`internal/machines/observations.go:214`); the disks stay charged until
  an ordinary deletion. It never signals or adopts a process.
- **Empty journal directory is no history** ([LNX-20](security/findings-register.md#lnx-20),
  found by test). `Start` creates `persistent/` before its first intent
  (`persistent.go:183`). A kill between the two left an empty directory, which
  `history` refused. That fenced the owner and, through fleet resource usage,
  all helper admission on the host. An empty directory now holds no history
  (`persistent.go:391`). The parent barrier now runs on every start
  (`persistent.go:186`): a retry finds the directory already present but
  possibly not durable. This is the same defect shape as
  [LNX-09](security/findings-register.md#lnx-09).
- `interruptedStartAbsent` validates the operation id before it joins host
  paths (`persistent_recovery_linux.go:631`, `TestHostPathInventoryGuard`).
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
(`vmctl` → `internal/localhelper/operator_recovery.go:99` → `RecoverStopped`,
`persistent_recovery.go:81`), followed by ordinary deletion.

| # | Durable step | Code | Marker / record | Helper crash | Node-agent crash | Host power loss |
|---|---|---|---|---|---|---|
| 0 | CP create: machine, reservation, command in one transaction | `internal/machines/admission.go:36` | CP rows | n/a | n/a | Before commit nothing exists; after commit the keyed retry returns it (`create_retry_integration_test.go:37`) |
| 1 | Agent persists the command, acks, persists the receipt | `internal/nodeclient/commands.go:73`, `:77`, `:88` | `command-inbox/<id>.command.json`, `.receipt.json` | n/a | Inbox re-read; unacked command acked again | Same; immutable files are fsynced |
| 2 | Start grant | `internal/machines/authorization.go:14` | CP grant | n/a | Fresh grant on retry | Same |
| 3 | Fleet route = host capacity reservation | `internal/hostruntime/fleet.go:576` | `fleet/<id>.json` | No intent: `Inspect` answers not-found, the route keeps the slot reserved, and the retry completes the create | The helper start continues on the manager context (`persistent.go:167`); the agent's retry finds it | Route lost (nothing to do) or durable (retry) |
| 4 | Owner workspace | `fleet.go:227` | `fleet/<id>/` | Retry | as 3 | as 3 |
| 5 | Start lock, history, journal dir + parent barrier | `persistent.go:118`, `:129`, `:183`, `:186` | `persistent/` (empty) | Retry. **Before this change** the empty directory fenced all admission ([LNX-20](security/findings-register.md#lnx-20)) | as 3 | as 3 |
| 6 | Start intent | `persistent.go:190` | `persistent/<id>.intent.json` | Recovery: resource absence proved, nothing removed. **Before this change** no recovery path existed | as 3 | Intent lost → retry; durable → recovery |
| 7 | Session dirs, pinned binaries, jail, reflinked disks + dir barrier | `persistent_linux.go:144`, `:163`, `:196`, `:202`, `:210` | `persistent-disks/<id>/…` | Recovery; disks retained, then removed by ordinary deletion | as 3 | as 6; disk bytes not used by recovery |
| 8 | Network namespace; network claim, host veth, nft table, TAP (restricted); cgroup | `persistent_linux.go:229`, `:252` (`network_pool_linux.go:879`, `:905`, `:925`), `:265` | pool claim; kernel objects | **Refused** ([LNX-18](security/findings-register.md#lnx-18)): the objects have no pinned identity yet | as 3 | Kernel objects gone at reboot; cross-boot is [LNX-02](security/findings-register.md#lnx-02) |
| 9 | Prepared ownership | `persistent_linux.go:274` → `persistent_ownership_linux.go:193` | `persistent-ownership/<id>.prepared.json` | Recovery: the pinned cgroup must be empty or gone; drain | as 3 | as 8 |
| 10 | Spawn the jailer/VMM in the cgroup; launched record | `persistent_linux.go:289`, `:318` → `persistent_ownership_linux.go:266` | `.launched.json` | Recovery refuses while a VMM is alive in the pinned cgroup. The operator stops it (recovery never signals), then recovery drains | as 3 | as 8 |
| 11 | Configure and boot over the API | `persistent_linux.go:362` | none | as 10 | as 3 | as 8 |
| 12 | Started record | `persistent.go:219` | `persistent/<id>.started.json` | Existing owner-lost recovery (started path). A running VMM is never adopted | Agent reports the runtime (`nodeclient/runtime.go:112`) | as 8 |

A zero-length route, intent or started record is the poisoned form that
`writeExclusive` leaves after a failed write or data fsync. Recovery refuses it
([LNX-19](security/findings-register.md#lnx-19)). A zero-length ownership record
never committed, so recovery treats it as absent
(`persistent_recovery_interrupted.go:225`).

## Windows that need a human decision

> **Draft, awaiting owner decision N3** ([PR #865](https://github.com/ccycv/agents-cloud/pull/865), not merged).
> The draft implements the [decisions brief](decisions-brief.md)'s
> recommendation behind one seam, `interruptedCreateRules` in
> `internal/hostruntime/interrupted_create_n3.go`. Until N3 is decided and
> that PR merges, the text below this note describes the code on this branch.
>
> - **LNX-18 (a), new creates.** After its retained work directory and
>   before `ip netns add`, a fresh create writes
>   `persistent-ownership/<id>.kernel-intent.json`. The record pins the
>   helper process, the boot and the work directory. The children of the
>   window (`ip netns add` and the network setup) inherit the owner lock, so
>   recovery, which takes that lock without blocking, cannot run while an
>   orphan of the window lives. That closes the race described below.
>   Recovery then removes the window's objects by their derived names. It
>   first requires a dead creating helper, the same boot, a pool claim
>   written by that helper, an empty cgroup and a namespace with only the
>   create's links and table. It re-checks each identity before each removal
>   and releases the claim last.
> - **LNX-18 (b), hosts that already have the window.** These creates have
>   no kernel intent. The same removal runs only on a reviewed evidence
>   record (CKP-02 §5) at `/run/agents-cloud-lnx18-evidence/<id>.json`. The
>   record states the host, the boot, the attestation that no foreign tool
>   made `ac` objects since boot, the reviewer, the ticket and the identity
>   of each object approved for removal. Recovery also requires that the
>   claim's writer is no live process and that no orphan is left in the
>   helper's unit.
> - **LNX-19.** Explicit recovery unlinks a zero-length start intent under
>   the owner lock only when nothing else of the operation exists, and
>   answers 409 "start intent discarded", not a receipt. The control plane's
>   retry then completes the create. A zero-length route or started record
>   stays refused.
>
> The receipt and recovery intent of an LNX-18 recovery name the
> attribution (`attribution`, `attribution_sha256`, both omitted otherwise).
> No control-plane change, no migration.

Recovery refuses both windows, so the host stays fail-closed. Each fix would be
a new destructive cleanup with no defined safety rule, so neither is
implemented on the base branch.

The interrupted create's start intent has no terminal, so `history` refuses
the owner. Through fleet resource usage, that refuses helper admission for
every owner on the host. No supported operator action clears either window
today. `vmctl` recovery refuses, and ordinary deletion needs a terminal. The
host stays fenced until the decision below is made and implemented. Any
manual removal of the objects or records is outside the safety rules.

- **W1, unpinned kernel objects** ([LNX-18](security/findings-register.md#lnx-18)).
  A kill after `netns add` and before the prepared record leaves a network
  namespace, a network claim, a veth, an nft table, a TAP or a cgroup with no
  recorded identity (device/inode). Their names come from the operation id,
  and the host veth uses only the first 10 characters of the id. Nothing proves
  that an object of that name is the one this create made, so removing it by
  name could remove another start's object. A decision is
  needed on either recording an identity before the first kernel object, or
  defining a by-name removal rule (for example under the held owner lock,
  with the dead-helper proof).
  The same window has a narrow race. The helper's `ip netns add` child
  (`fixedCommand`) does not die with the helper, and the owner lock is
  close-on-exec, so the child does not hold it. A recovery that runs while
  such an orphan still runs can prove the namespace absent before the child
  creates it. The namespace then appears after the terminal, and ordinary
  deletion refuses it (fail-closed, nothing removed). The decision must cover
  this too, for example by recording an identity before `netns add`, or by
  requiring that no child of the dead helper is left.
- **W2, poisoned lifecycle records** ([LNX-19](security/findings-register.md#lnx-19)).
  A zero-length route, intent or started record after an I/O failure or a kill
  inside `writeExclusive`. Nothing distinguishes "never committed" from "lost
  committed data" for these records, so a rule is needed before any repair.
  One candidate rule: a zero-length start intent always precedes every
  resource, because `Start` returns as soon as its write fails. So it could be
  unlinked under the owner lock when no other record of the operation exists.
  A zero-length started record follows a live VMM and must stay refused.

## Tests

- The create family in the M5-05 matrices (`create-isolated`,
  `create-restricted`): process death
  (`durable_transfer_death_linux_test.go:182`), power loss and I/O error at
  every durable boundary (`durable_transfer_sequences_linux_test.go:624`). Each
  kernel step is reported through the durable seam, so the matrices also kill
  and fail there. After every kill (process death, and errHJAbort in the I/O
  matrix) and every injected I/O error, restart recovery must end with either
  a fully created machine or every resource gone, and may refuse only in W1
  and W2. "Every resource" covers the fake netns, TAP, veth, nft table, claim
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
- W1 and W2 (above).
- An installed-host run of the create family on real XFS, cgroups, netns and
  Firecracker.
- Cross-boot recovery of an interrupted create ([LNX-02](security/findings-register.md#lnx-02)).
