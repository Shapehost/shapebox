# Retained d03d installation teardown

`cmd/lab-d03-teardown` is a one-run, exact-allowlisted teardown for the retained
d03d network installation (`service-split-3577d3e36f91`, witness run
`d03ddde7a37f4c9e528131d0dde59bf1`) on lab02. It follows the
[e604 archive recovery](../retained-e604-archive-recovery.md) pattern: a read-only
plan writes a private manifest, a separately reviewed apply executes only that
manifest, and every installation path is moved with `renameat2(RENAME_NOREPLACE)`
into a root-owned 0700 anchor so its inodes and bytes are kept.

**Execution status, 17 November 2026 16:52 UTC:** the first lab02 run
[refused at `plan`](../reports/retained-d03-installation-teardown-2026-11-17.md)
and nothing was applied. The binary built from `cce1e563` (`cad3d3d4…`) refuses
the managed run's three fixture symlinks `tree/bin/{sh,mount,sleep} -> busybox`
under archive-12. PR #337 (merge `e4cb36cb`) now allows exactly those links (see
the plan checks below); the next run must use a binary rebuilt from that merge.
The refused run left only the staged binary directory and the empty plan state
directory and lock, which `plan` reuses. The installation, helper, forwarding and
account are unchanged. Do not reboot lab02.

**Second attempt, 17:12 UTC:** a [read-only survey](../reports/retained-d03-installation-teardown-2026-11-17.md#second-attempt-1712-utc-survey-stopped-before-plan)
found nothing that `plan` at `e4cb36cb` would refuse. The run stopped before
building, staging or planning because the plan's `install_file_drift` would be
`["/etc/agents-cloud-services/ticket", "/etc/systemd/system/agents-cloud-helper.service"]`.
`serviceinstall` journals the secret ticket input without a hash, so plan
step 4's exact expectation could not hold. PR #341 (merge
`ddb2bd5bceab4774cd419b17aeb31ca764377b1c`) resolved this in the tool: the
unhashed ticket is now reported under `install_secret_inputs_unhashed`, not as
drift (see plan step 4). The next run must build, stage and plan with a binary
rebuilt from that merge, in a new `teardown-<rev12>` directory, after re-checking
the boot ID.

**Third attempt, 17:23 UTC: done.** The [third run](../reports/retained-d03-installation-teardown-2026-11-17.md#third-attempt-1723-utc-teardown-applied-and-independently-observed)
used a binary built from `ddb2bd5b` (`cdb3eb28…`), staged in
`private/teardown-ddb2bd5bceab/`. `plan` printed exactly the expected
`install_file_drift` and `install_secret_inputs_unhashed`, with an empty
orphaned-ownership list. The manifest is `89a9360e…`. `apply` completed every
step, and its receipt `complete.json` is `1a2f15b8…`. A separate read-only
QGA observation confirmed the following:

- the units are `not-found`, and all 13 installation paths are absent;
- the four anchors are root 0700;
- account and UID/GID 61002 are gone;
- `ip_forward=0`, and there are no firewall rules or namespaces;
- no owned processes or cgroups remain;
- the report, backup dump and typed receipts hashes and the object store PID are
  unchanged;
- the CP schema is still present, and no SQL was issued.

The parent comparison is equal. Installation teardown is **done**, but
execution-order step 1 stays open until witness retirement completes. Three root-owned `/run` entries keep the
now-unmapped GID 61002, as recorded in the report. Witness retirement is the one
remaining step-1 item. It is still pending, and it needs a fresh lab02 absence
observation, so run it before step 2 reinstalls on lab02.

It continues the [peer cleanup report](../reports/retained-d03-peer-cleanup-2026-11-17.md#boundary-and-what-remains)
(item 1). Typed recovery, disposal, source cleanup and peer deletion are complete,
CP holds are zero and the restricted CP is stopped. This teardown has now run
and been independently observed, which was the precondition for witness
retirement ([runbook](failed-d03-witness-retirement.md)).

## Coordinator decisions applied

- **Archive location:** the e604 per-filesystem anchors, with suffix `d03d`:
  `/etc/.agents-cloud-recovery-d03d`, `/opt/.agents-cloud-recovery-d03d`,
  `/var/lib/.agents-cloud-recovery-d03d` and `/var/lib/agents-cloud/.recovery-d03d`.
  Each anchor holds an `owner.json` bound to the manifest SHA-256.
- **CP schema `node_smoke_614ebe8acf34`:** kept, read-only. The tool issues no SQL.
- **Verified backup dump** (`recovery-backup-f27a39b3-20261117/attempt-2/schema.dump`,
  `c3136301…`): kept and hashed before every step.
- **Network oneshot:** stopped only after `network-recover` succeeds, then archived
  with the other units.
- **Helper unit:** the original bytes (`27e54106…`, from
  `private/original-helper.service`) are restored, then archived. The recovery unit
  bytes (`845caf6f…`) stay in `private/proposed-helper.service`.

## Fixed bindings

The tool refuses to plan or apply unless all of these match.

| Binding | Value |
| --- | --- |
| Host | hostname `agents-cloud-m0-02`, SMBIOS UUID `cb9d447f-5fc1-4e42-9358-4db0d7925d83` |
| Boot | `d7a1d856-0f6c-4926-9782-064907e41b68` only. The `network-recover` journal is per-boot, so any other boot is refused |
| Recovery helper | `agents-cloud-helper.service`, MainPID 19789, start ticks 2000812, `Restart=no`, exe `…/recovery-a0432516-20261117/bin/node-agent` `3193d51c…`, exact `helper-recovery --config …/private/helper.json` argv, cgroup `/system.slice/agents-cloud-helper.service`, unit `845caf6f…` |
| Pinned vmctl | `…/recovery-a0432516-20261117/bin/vmctl` `6afd6a7f…`, root-owned, every ancestor root-protected |
| Units | node `9db2e080…` (inactive), network `a242f3f3…` (active/exited, no ExecStop), restricted CP `ac-d03-recovery-cp-a0432516.service` not-found |
| Account | exactly `agents-cloud:x:61002:61002::/nonexistent:/usr/sbin/nologin`, group `agents-cloud:61002` with no members, no other user on UID/GID 61002, `/nonexistent` absent |
| Preserved | failed report directory (`result.json` `8a17711d…`), the whole backup directory, typed receipts `ce4c1483…`, original and proposed helper units, helper config, all four staged binaries |

Pins are package variables in `internal/d03teardown/spec.go`; `TestProductionPins`
fails if they drift from the recorded values.

## Exact allowlist

`lab-d03-teardown allowlist` prints the scope without touching the host:

```text
step helper-stop: systemctl stop agents-cloud-helper.service bound to pid 19789 start_ticks 2000812 …
step helper-unit-restore: /etc/systemd/system/agents-cloud-helper.service <- …/private/original-helper.service sha256 27e54106…
step forwarding-rollback: …/bin/vmctl node network-recover --config /etc/agents-cloud-services/network.json (boot d7a1d856… only)
step network-unit-stop: systemctl stop agents-cloud-network.service
step archive-00: /etc/systemd/system/multi-user.target.wants/agents-cloud-node.service -> /etc/.agents-cloud-recovery-d03d/agents-cloud-node.service.enable-link [optional]
step archive-01: /etc/systemd/system/multi-user.target.wants/agents-cloud-helper.service -> /etc/.agents-cloud-recovery-d03d/agents-cloud-helper.service.enable-link [optional]
step archive-02: /etc/systemd/system/agents-cloud-node.service -> /etc/.agents-cloud-recovery-d03d/agents-cloud-node.service
step archive-03: /etc/systemd/system/agents-cloud-helper.service -> /etc/.agents-cloud-recovery-d03d/agents-cloud-helper.service [helper_unit_restored]
step archive-04: /etc/systemd/system/agents-cloud-network.service -> /etc/.agents-cloud-recovery-d03d/agents-cloud-network.service
step archive-05: /etc/agents-cloud-services -> /etc/.agents-cloud-recovery-d03d/configuration
step archive-06: /opt/agents-cloud-services -> /opt/.agents-cloud-recovery-d03d/installation
step archive-07: /opt/agents-cloud-lab/service-split-3577d3e36f91 -> /opt/.agents-cloud-recovery-d03d/work
step archive-08: /var/lib/agents-cloud-node -> /var/lib/.agents-cloud-recovery-d03d/node-mount-target [optional]
step archive-09: /var/lib/agents-cloud/service-agent -> /var/lib/agents-cloud/.recovery-d03d/service-agent
step archive-10: /var/lib/agents-cloud/service-install -> /var/lib/agents-cloud/.recovery-d03d/service-install
step archive-11: /var/lib/agents-cloud/service-network -> /var/lib/agents-cloud/.recovery-d03d/service-network [forwarding_rolled_back]
step archive-12: /var/lib/agents-cloud/runs/managed-service-split-3577d3e36f91 -> /var/lib/agents-cloud/.recovery-d03d/managed-run [runtime-owners]
step units-unloaded: systemctl daemon-reload; node, helper and network units must be not-found
step account-remove: userdel agents-cloud; groupdel agents-cloud (no files removed)
state: /opt/agents-cloud-lab/recovery-a0432516-20261117/private/installation-teardown-d03d
```

Node state (archive-09) includes the two consumed recovery-ticket files
(`recovery-ticket-1f451207….json` and `recovery-ticket-98c3c008….json`). Plan
refuses if either is missing. The managed run (archive-12) holds the runtime fleet
history. Its owners may be root, 61002 or the runtime range 200000–200099; every
other entry allows only root and 61002, and unit files and links only root.

## What plan checks

`plan --boot-id <id>` is read-only apart from creating the state directory, its
lock and the manifest. It refuses unless all of the following hold:

- Host, boot and the exact helper identity match. The process scan finds no other
  installation-related process: no UID/GID 61002 or 200000–200099, no
  firecracker/jailer, no executable under the release root or recovery `bin`, no
  member of an owned cgroup, no command line naming an installation path, and no
  helper descendant or helper-cgroup member.
- The serviceinstall verifiers pass:
  - `VerifyIPv4ForwardingPrepared`: the same-boot journal holds exactly intent and
    completion, and the live forwarding state equals the completion.
  - `VerifyForwardingWorkspaceDrained`: the installed-workspace and
    checkpoint-history half of the drain verifier, including the PR #307
    ordinary-cleanup adapter. It runs while the helper is still running.
- There are no nftables lines, no iptables or ip6tables `-A` rules, no `ac*`
  network namespaces, and no mounts at or under any source or anchor.
- Every required source exists. Every tree is inventoried by inode, owner, mode
  and SHA-256. Symlinks (other than the two exact enablement links and the
  three managed-run fixture applet links `tree/bin/{mount,sh,sleep}`, which must
  be `root:root` with the literal target `busybox` and are accepted only inside
  the managed-run entry and its archive location), hardlinked files, special
  files, setuid/setgid/sticky bits, foreign owners, nested filesystems and
  symlinked ancestors are all refused. The fixture-link exception was added
  after the first lab plan refused at `tree/bin/mount` (see the
  [teardown report](../reports/retained-d03-installation-teardown-2026-11-17.md)).
- No unit drop-in, shadow fragment (`/run`, `/usr/lib`, `/lib`, system.control or
  transient) or other link naming an installation unit exists.
- No anchor, archive target or `.creating` anchor exists yet.
- Every move can be a same-mount rename. Each source and the directory that will
  hold its anchor share one device and one statx mount ID, so a bind mount or a
  separate filesystem refuses here rather than after earlier moves. Both parent
  chains up to `/` are root-owned directories that no other user can write.
- `systemctl stop` of the helper and network units can only reach installation
  units. Their `RequiredBy`, `RequisiteOf`, `BoundBy`, `ConsistsOf` and
  `PropagatesStopTo` name only the node, helper or network unit, and `OnSuccess`,
  `OnFailure`, `UpheldBy` and `TriggeredBy` are empty. This is re-checked just
  before each stop.
- `network.json` and the install journal bind this installation. Every installed
  file is inside the allowlist; content drift is recorded as `install_file_drift`.
  The expected drift is only the helper unit, which runs the recovery unit until
  restored. The secret inputs `ticket` and `publication-credentials.json`
  are journalled by the installer without a hash (as `serviceinstall` replay
  requires); they are listed under `install_secret_inputs_unhashed` instead,
  must be present regular files with no journal hash, and any other unhashed
  journal entry refuses. `plan` prints both lists.
- Pinned preserved files match. Direct-child listings of `/var/lib/agents-cloud`,
  `…/runs`, `/opt/agents-cloud-lab` and `/opt` are recorded. Listed paths that
  stay owned by 61002 after account removal go into
  `orphaned_ownership_after_account_removal` for review, together with every
  path in the preserved report and backup trees owned by 61002. Plan does not
  scan the rest of the filesystem for 61002-owned files.

## What apply does

`apply --manifest-sha256 <sha>` takes the lock, re-validates the manifest's
structure, allowlist and preserved/listing key sets against the compiled ones,
and runs these journaled steps.
Before every step it re-runs the guard: host and boot, preserved inventories,
unrelated listings, restricted CP absent, lab02 object-store unit PID unchanged,
process scan, mounts, firewall and namespaces, and, once forwarding has been
rolled back, the live forwarding snapshot.

1. `01-helper-stop`: `systemctl stop` of the exact unit. Afterwards it requires
   the unit inactive with MainPID 0 (a `failed` result gets `reset-failed` on that
   unit only), PID 19789 with its start ticks absent, no process in the helper
   cgroup or running the helper executable, no helper cgroup residue and no
   `/run/agents-cloud-helper`.
2. `02-helper-unit-restore`: an owned temporary file is atomically renamed over
   the unit with the plan's mode, then daemon-reload. The unit must be loaded,
   inactive and `NeedDaemonReload=no`.
3. `03-forwarding-rollback`: requires node and helper inactive, the pinned vmctl
   re-verified, `VerifyIPv4ForwardingPrepared` and the full
   `VerifyForwardingRuntimeDrained`. It then runs `vmctl node network-recover`
   and requires its exact `rolled_back` / `owned_same_boot_forwarding` result.
   `VerifyIPv4ForwardingRolledBack` must then pass: four journal files, the
   rollback bound to the config hash, and the live state equal to the
   pre-installation snapshot. The network journal may differ from the plan only
   by the two private rollback files.
4. `04-network-unit-stop`: unit bytes and no ExecStop re-verified. The unit is
   stopped, and the forwarding snapshot must be unchanged afterwards.
5. `05-anchors` and `06-archive-NN`: before the first rename, every remaining
   source is re-inventoried and compared with the plan (or with the step 2/3
   records for the two mutated entries), and all anchors, targets, same-mount
   placement and root-protected parents are verified. Anchors are created under a `.creating` name holding `owner.json`
   and then renamed into place. Each move writes an intent, re-checks the same
   device and mount, renames without replacing, verifies the archived inode tree, then
   writes a completion.
6. `07-units-unloaded`: daemon-reload. All three units must be `not-found`.
7. `08-account-remove`: an intent records the exact account, then `userdel` and,
   if the group remains, `groupdel`. Afterwards no name or numeric mapping
   remains. No files are removed.
8. `complete.json`: the executor's receipt. It records `services_absent`,
   `install_paths_absent`, `account_absent`, `forwarding_removed`,
   `schema_actions: none`, the retained schema, backup, report and receipts pins,
   `original_run_passed: false` and `runtime_acceptance: false`. It is **not**
   the independent absence observation that witness retirement needs.

### Interruption

Re-run the same `apply` command. Completed steps are re-verified; a step with
an intent but no completion continues only from a recognized state:

- the helper either still has its exact identity, or is gone;
- the temporary unit file is a prefix of the original bytes;
- forwarding is either still prepared, or fully rolled back;
- a move has its source or its target, never both;
- the anchor is a `.creating` directory holding only our `owner.json`;
- `userdel` has run and the group may remain.

An interrupted `network-recover` that leaves `rollback.json` without
`rolled-back.json` is refused for coordinator review. That is the product's
fail-closed contract. Never delete journal records, anchors or `.creating`
directories to force a retry. **Do not reboot lab02** until step 3 has completed:
on another boot the tool refuses, and forwarding would fall outside the rollback
contract.

## Procedure for the reviewed lab run

Use the established path: strict SSH to the parent, `virsh domuuid` pinned to
`cb9d447f-5fc1-4e42-9358-4db0d7925d83`, then QGA `guest-exec`. Do not run anything
on lab01, the parent (other than read-only observation) or the witness endpoint.

1. Build from the reviewed merge commit and record the hash:

   ```sh
   CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o lab-d03-teardown ./cmd/lab-d03-teardown
   sha256sum lab-d03-teardown
   ```

2. Take the parent "before" observation with the existing private
   `parent-observe.py` collector into the private run directory.
3. Deliver the binary through UUID-checked QGA into a new root-only directory
   `/opt/agents-cloud-lab/recovery-a0432516-20261117/private/teardown-<rev12>/`.
   The binary must be root-owned, mode 0500 and single-link. Verify its hash in a
   separate QGA call. Do not put an installation path or the run ID in the QGA
   command line around the binary: the process guard deliberately refuses any
   process that names them.
4. Plan, then review the private manifest. It holds inode, owner and hash
   inventories, including credential-file hashes, so never publish it.

   ```sh
   T=/opt/agents-cloud-lab/recovery-a0432516-20261117/private/teardown-<rev12>/lab-d03-teardown
   "$T" plan --boot-id d7a1d856-0f6c-4926-9782-064907e41b68
   ```

   Confirm that the printed allowlist matches the one above, that
   `install_file_drift` is exactly `["/etc/systemd/system/agents-cloud-helper.service"]`,
   `install_secret_inputs_unhashed` is exactly `["/etc/agents-cloud-services/ticket"]`,
   and review `orphaned_ownership_after_account_removal`.

5. Apply the reviewed manifest:

   ```sh
   "$T" apply --manifest-sha256 <reviewed manifest sha256>
   ```

6. Run a separate read-only QGA observation that does not use the tool. It should
   find the units not-found, the installation paths absent, the anchors present
   and root 0700, account and UID/GID 61002 absent, `ip_forward` back to its
   pre-installation value, no nft/iptables rules, no `ac*` namespaces, no owned
   processes, and unchanged report, backup, typed-receipts and object-store PID.
   Use this observation, not the receipt, for the witness retirement `absence`
   fields.
7. Take the parent "after" observation and compare the two. This step runs
   anywhere and does not touch the host:

   ```sh
   lab-d03-teardown parent-compare --before <parent-before.json> --after <parent-after.json>
   ```

   The comparison requires identical running containers and services, the same
   normalized firewall hash and normalization, and quarantined lab01 UUID
   `7d884427-4524-4109-a73b-fc847229a72d`, with a later `observed_at`.

## Validation

Local tests ran in a disposable `golang:1.27.3` container as root, which was
removed afterwards:

```sh
go test -count=1 ./internal/d03teardown/ ./cmd/lab-d03-teardown/ ./internal/serviceinstall/ ./cmd/vmctl/
```

- **Happy path:** plan, apply and an idempotent replay, with inode-preserving
  archive and the restored original helper unit archived.
- **Resume:** apply resumes after interruption at 11 points: before and after the
  helper stop, before the unit rename and reload, before and after
  `network-recover`, at the anchor rename, before and after archive renames, and
  after `userdel`.
- **Plan refusals:** 51 cases plus a wrong `--boot-id` flag, including wrong boot, host or UUID; helper
  ticks, hash or `Restart`; descendant or cgroup member; UID/GID or runtime-range
  process; VMM; command-line reference; restricted CP loaded; forwarding not
  prepared; workspace not drained; firewall rules; namespaces; mounts; symlink,
  hardlink, FIFO and foreign owner; runtime owner outside the run; symlinked
  ancestor; unexpected or foreign enablement link; drop-in; vendor shadow unit;
  anchor or target collision; account variants; missing ticket; changed pinned
  files; install file outside the allowlist; foreign network config; extra
  network journal; missing required path; a source or anchor holder on another
  mount; a writable or foreign-owned parent; helper or network stop coupled to an
  unrelated unit, upheld, or starting a unit.
- **Apply refusals:** 17 cases, including manifest hash, allowlist or preserved-set edit,
  reboot, replaced helper, a new owned process, preserved or unrelated path
  change, object-store restart, drain refusal (no `network-recover`), late drift,
  target collision, foreign anchor, a source moved to another mount, a holder made
  writable and stop coupling added after plan, none of which moved any path.
  Unrelated reuse of PID 19789 after the stop does not block apply. A surviving
  helper start identity refuses before rollback. An
  interrupted rollback is refused for review.
- **Real adapters:** real `renameat2(RENAME_NOREPLACE)` collision refusal and
  inode preservation; `/proc` identity parsing; refusal of out-of-scope
  `systemctl`, unit and account actions; real `useradd`/`userdel`/`groupdel`
  with `getent` parsing; strict `systemctl show` parsing (an omitted empty
  `ExecStop` means none).
- **Rollback verifier:** a strict Linux test of `serviceinstall.VerifyIPv4ForwardingRolledBack`.
- **Parent comparison:** acceptance and rejection cases.

These tests use a fake host for systemd, forwarding and process state. They do
not establish actual systemd stop or reload behavior, `network-recover` on lab02,
or the lab02 filesystem and device layout. The reviewed lab run and the
independent observation provide that.
