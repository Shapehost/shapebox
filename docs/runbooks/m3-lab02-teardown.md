# Lab02 M3 persistent installation teardown (step 4)

Status: **reviewed source only; not run on lab02.** This is the typed,
one-run teardown of the persistent M3 installation that
[the lab02 installation procedure](m3-lab02-installation.md) created on 18
November 2026 ([run report](../reports/m3-lab02-install-2026-11-18.md)). It is
step 4 of the [milestone execution order](milestone-execution-order.md): it
must complete before a fresh installation from a newer release (for example one
that includes relay rotation #407 and guest network limits #410).

`cmd/lab-m3-teardown` follows the [retained d03d teardown](retained-d03-installation-teardown.md)
pattern:

1. A read-only `plan` checks every binding and writes a private manifest.
2. A separately reviewed `apply --manifest-sha256` executes only that manifest.
3. Every installation path is moved with `renameat2(RENAME_NOREPLACE)` into a
   root-owned `0700` anchor, so its inodes and bytes are kept.

Nothing is unlinked. The tool never issues a write to PostgreSQL except the
optional reviewed drop. It never starts a service, and it never touches the
shared object store, PostgreSQL itself or the release and candidate inputs.

It is a Go tool rather than a new `m3_lab02_install.py` subcommand. The
teardown needs the product's own forwarding verifiers
(`serviceinstall.VerifyIPv4ForwardingPrepared`/`RolledBack` and the drain
verifiers), plus `renameat2` and statx mount identities. It also reuses the
reviewed d03d archive, journal and refusal design and its fake-host test
harness. The install tool stays pinned at `6754ca3c…` and unchanged.

**19 November installation (fresh cycle):** this document describes the
18 November installation and revisions up to r2. The installation made in
fresh-cycle phase D on 19 November (node `fb235e48…`, tool `f18bcf15…`) is
torn down by revision **r3** with its own bindings and payloads: see
[Fresh-cycle 2 teardown](m3-lab02-fresh-cycle.md#fresh-cycle-2-teardown-the-19-november-installation-o-6-revision-r3).
r3 keeps every step, refusal and the interruption procedure below; it reads the
control-plane account from the `cp-prepare` receipt and accepts the revoked
node unit only in its exact no-process forms. The table below stays the
18 November installation's (`Install20261118` in `internal/m3teardown/spec.go`).

## Fixed bindings

The tool refuses to plan or apply unless all of these match.

| Binding | Value |
| --- | --- |
| Host | hostname `agents-cloud-m0-02`, SMBIOS UUID `cb9d447f-5fc1-4e42-9358-4db0d7925d83` |
| Boot | `d7a1d856-0f6c-4926-9782-064907e41b68` only. `service-apply` ran on this boot, and the forwarding journal is per boot |
| Install journal | `/var/lib/agents-cloud-m3/journal.jsonl`, SHA-256 starting `9453a695`, **exactly** the 57 intent lines that the pinned tool writes for the recorded run. That is route-account (with `/run/sshd` created and no reload), cp-prepare, cp-start and node-prepare, in order, with exact kinds, targets and details. Times must be non-decreasing on 18 November. The uploaded ticket source must be absent |
| Install receipts | `route-account.json` `12048bc9…`, `cp-prepare.json` `25c39b6e…`, `cp-start.json` `2e6064c6…`, `node-prepare.json` `38d86803…`. They must record the exact accounts, release pins, database names, unit hash, node `a29b9f46…`, `enable_service: false` and the ticket source from the journal |
| Tool directory | `/opt/agents-cloud-lab/m3-install-6754ca3c-20261118` (root `0700`). It holds exactly `m3_lab02_install.py` (`6754ca3c…`, `0400`), `m3-forward.pub` (root `0666`, the one key in `authorized_keys`) and, optionally, `test_m3_lab02_install.py` (`3b5c99ea…`) |
| Tool-created trees | Each tree must be exactly its recorded shape. Every path, kind, owner and mode is fixed, and file hashes are bound to the receipts. Examples: `/etc/agents-cloud` root:987 `0750`; `private/` 987 `0700` with exactly `database-url`, `server.pem`, `server-key.pem`, `node-ca/{ca,ca-key}.pem`, `execution.key` and `bootstrap.token`; the fragment `2fd3c295…`; the CP unit `6178afe7…`; the binaries `186efc53…`, `47ea4c99…` and `5a629e1d…`; and Firecracker `9b15fcdc…` and jailer `86314fcb…`. `service-plan.json` (`c9f6710b…`) is the one product-written input |
| Product installation | `network.json` and `service-install/complete.json` bind the installation. Every installed file is inside the product entries and unchanged since `service-apply`. The only unhashed secret input is `/etc/agents-cloud-services/ticket`. The network journal holds exactly this boot's `intent.json` and `complete.json` |
| Services | CP `agents-cloud-control-plane.service` active and **enabled**, listening on 18443. Its exact process is `control-plane --config … --terminal-relay --desktop-relay --file-stream-relay` as 987:987. Node and helper are not enabled at boot. Each is either running its exact identity (`node-agent run …` as 61002, `node-agent helper …` as root:61002, both exe `5a629e1d…`), stopped, or waiting in `auto-restart` with no process (for example a revoked node agent). Cgroups: the CP and node main processes are in exactly `/system.slice/<unit>`. The helper main process is in exactly `/system.slice/agents-cloud-helper.service/supervisor` when the installed `helper.json` sets `smoke_profile_file` to `/etc/agents-cloud-services/smoke-profile.json` (the 18 November installation does), otherwise in exactly its unit cgroup; plan derives this from `helper.json`, requires those bytes and the smoke profile to be the ones the product install journal records, and binds the result into the manifest (`helper_delegated_cgroup`, `services`). No other process may be anywhere in these cgroups. Network oneshot active/exited. No other link, drop-in or shadow fragment names these units |
| Accounts | `ac-m3-forward` 999:988 (home `/var/lib/agents-cloud-m3-forward`), `agents-cloud-cp` 987:987 (`Agents Cloud control plane`, `/nonexistent`), `agents-cloud` 61002:61002 (`/nonexistent`). All use `/usr/sbin/nologin`, with no other name on the IDs, no supplementary memberships, no subordinate IDs and no mail spool |
| Database | Database `ac_m3_fc288b41952c`, owned by role `ac_m3_1bb86ccdff71`. The role can log in, is not privileged, owns only this database and is a member of no role |

Pins are package variables in `internal/m3teardown/spec.go`.
`TestProductionPins` and `TestFragmentMatchesInstallTool` fail if they drift
from the install tool, the shipped unit and sysusers files, or the recorded
fragment. Since the [fresh-cycle runbook](m3-lab02-fresh-cycle.md) re-pins the
live install tool for a new installation, these tests read frozen copies of the
18 November inputs in `internal/m3teardown/testdata/install-20261118/` (the tool
`6754ca3c…`, its tests `3b5c99ea…`, the installation runbook revision
`b2cd9421…` and the unit and sysusers files). The binary is built from
`git archive` of a reviewed merge commit, not from the working tree. The current
revision is **r2** (`fefb13505019fdd87b7539386129ed80f993a8a8`, see [step 1](#procedure-for-the-reviewed-lab-run)).
The first revision, `2043a18d…` (`421c981e…`), refused the 19 November plan
because it expected the helper in its unit cgroup
([report](../reports/m3-lab02-fresh-teardown-2026-11-19.md)); do not use it.

## Preconditions (before staging the tool)

1. **Workloads.** Step 3 is finished or abandoned. Every machine is deleted
   through the typed API (`vmctl user delete`). Checkpoints, snapshots and
   publications are deleted or disposed of
   ([uninstall order](../operator/uninstall.md#order-typed-workload-teardown-first)).
   The administrator maintenance plan for node `a29b9f46…` shows `machines: []`,
   `runtime_drained: true` and `retained_disks: 0`.
2. **Revocation.** Take one of the two paths. The tool refuses anything else:
   - **Revoked (preferred).** Run this over the tunnel as the administrator:

     ```sh
     vmctl user node-revoke --origin https://127.0.0.1:18443 --ca-file SERVER_CA \
       --state-dir ADMIN_PROFILE --node a29b9f4691c8a799a6e3359ac8bf3351 \
       --confirm a29b9f4691c8a799a6e3359ac8bf3351
     ```

     Then confirm that `vmctl user nodes` shows `Revoked`. Plan with
     `--revocation revoked`.
   - **Revocation not reached.** Use this when the coordinator decides to tear
     down without it, for example because step 3 never passed and revocation
     must follow a passing workflow. Write the reviewed decision as root `0600`
     JSON (exact keys, no others) at
     `/opt/agents-cloud-lab/m3-teardown-20261118/revocation-decision.json`:

     ```json
     {"version":1,"node_id":"a29b9f4691c8a799a6e3359ac8bf3351","decision":"teardown_without_revocation","reason":"<why>","decided_by":"<coordinator>","reference":"<PR or report>"}
     ```

     Plan with `--revocation not-reached`. The node must still be `Validating`.
     The decision is bound into the manifest and checked unchanged before
     every step. The node identity is never recreated. Its certificate and key
     are archived with `service-agent` in a root-only anchor, and the CP that
     could accept them is stopped. If the database is kept, the node row stays
     `Validating` in a database that no running CP serves. A fresh
     installation creates a new database, node CA and node identity, so the
     archived identity cannot authenticate to it. M1 revocation evidence stays
     **open** on this path.
3. **Route.** Close the owned Mac tunnel. No `ac-m3-forward` process,
   `/run/user/999` or `user-999.slice` may remain. Plan refuses otherwise.
4. **Boot.** lab02 is still on boot `d7a1d856…` with no `reboot-required`.
   **Do not reboot lab02** until apply has completed. On another boot the tool
   refuses, and forwarding falls outside the rollback contract.
5. **Database choice.** Keep is the default (see [Decisions](#decisions)). Pass
   `--database drop` only on an explicit coordinator decision.

## Exact allowlist

`lab-m3-teardown allowlist` prints the scope without touching the host. Each
step runs in this order. Steps marked *re-verified* re-run the guard first.

| Step | Action |
| --- | --- |
| `00-workload-recheck` | Re-reads the read-only database snapshot. It must equal the plan, and every tree must still equal its planned inventory. Nothing is stopped if this fails |
| `01-node-stop`, `02-helper-stop` | `systemctl stop` of the exact unit. Afterwards: unit inactive (a `failed` result gets `reset-failed` on that unit only), no process with that identity or in that cgroup, no cgroup residue, and `/run/credentials/agents-cloud-node.service` or `/run/agents-cloud-helper` absent |
| `03-forwarding-rollback` | `/opt/agents-cloud/bin/vmctl node network-recover --config /etc/agents-cloud-services/network.json`. Before it: vmctl `47ea4c99…` re-verified with root-protected ancestors, the network journal prepared on this boot, and the full runtime drain verifier. After it: the exact `rolled_back`/`owned_same_boot_forwarding` result, `VerifyIPv4ForwardingRolledBack`, and a network journal that differs from the plan only by the two private rollback files |
| `04-network-unit-stop` | Stops the oneshot (it has no ExecStop). Forwarding must be unchanged afterwards |
| `05-cp-stop` | `systemctl stop agents-cloud-control-plane.service`. Afterwards no CP process remains and nothing listens on 18443 |
| `06-paths-settled` | The read-only database snapshot is read again and must still equal the plan: the CP served requests until step 05, after the step-00 recheck. Every tree is re-inventoried. `service-agent` and the runtime tree, which the running node and helper write (for example on hourly certificate rotation), are recorded as settled, under the same owner, kind and shape checks. Every other tree must equal the plan. Drift refuses here, before the database step and before any rename |
| `07-database-dump` | `runuser -u postgres -- pg_dump --format=custom --dbname=ac_m3_fc288b41952c` into `state/database.dump.partial` (root `0600`, at most 1 GiB). The CP must be stopped and the database must have zero connections. The dump must start with `PGDMP`, and `pg_restore --list` must list exactly the catalog's public tables, with `TABLE DATA` for `nodes`, `machines` and `machine_reservations`. It is then made `0400` and renamed to `state/database.dump` |
| `08-database` | **keep** (default): verifies that the database and role still exist. **drop**: after step 07 only, and only with zero connections, `DROP DATABASE "ac_m3_fc288b41952c"`, then `DROP ROLE "ac_m3_1bb86ccdff71"` once the role owns nothing |
| `09-anchors` | Creates `/etc/.agents-cloud-recovery-m3-20261118`, `/opt/.agents-cloud-recovery-m3-20261118`, `/var/lib/.agents-cloud-recovery-m3-20261118` and `/var/lib/agents-cloud/.recovery-m3-20261118`. Each goes through a `.creating` name holding `owner.json` bound to the manifest |
| `10-archive-00` | The sshd fragment moves into the `/etc` anchor. It records `sshd -T` for every other account from `127.0.0.1` and `192.168.122.1` first, then runs `sshd -t` and requires the comparison unchanged. It reloads `ssh.service` only if it is active. `/run/sshd` is left to `ssh.service` |
| `10-archive-01`…`20` | `/var/lib/agents-cloud-m3-forward`, the CP enablement link (this disables the CP at boot; the link is kept in the anchor), the CP, node, helper and network units, `/etc/agents-cloud-services`, `/etc/agents-cloud-input`, `/etc/agents-cloud` (including `private/`), `/opt/agents-cloud-services`, `/opt/agents-cloud-input`, `/opt/agents-cloud`, the tool directory, `/var/lib/agents-cloud-m3-ca`, `/var/lib/agents-cloud-node` (optional), `service-agent`, `service-install`, `service-network`, `m3-desktop-runtime`, and the install journal directory `/var/lib/agents-cloud-m3` last |
| `11-units-unloaded` | `systemctl daemon-reload`. All four units must be `not-found` |
| `12-account-*` | `userdel`, then `groupdel` if the group remains, for `ac-m3-forward`, `agents-cloud-cp` and `agents-cloud`. Each needs an absent home and no session. No files are removed. Afterwards no name, numeric mapping, membership or subordinate ID remains |
| `complete.json` | The executor's own receipt. It is **not** the independent observation |

Each move works like the d03d teardown. Before the first rename, every
remaining source is re-inventoried and compared with the plan or the settled
record. All anchors, targets, same-mount placement (one device and one statx
mount ID) and root-protected parent chains are verified. Each move writes an
intent, re-checks placement, renames without replacing, verifies the archived
inode tree, then writes a completion.

The guard re-runs before every mutating step. It checks:

- host and boot;
- the decision record;
- the direct-child listings of `/opt`, `/opt/agents-cloud-lab`,
  `/var/lib/agents-cloud`, `/etc/systemd/system`, `multi-user.target.wants` and
  `sshd_config.d`;
- the object store and PostgreSQL units (state and main PID unchanged);
- the process scan;
- mounts, firewall rules and `ac*` namespaces;
- after rollback, the live forwarding snapshot.

The process scan refuses any process with UID or GID 61002, 61001, 987, 999 or
988, or in 200000–200099. It also refuses any firecracker or jailer process,
any executable under the installation roots, any member of an installation
cgroup or `user-999.slice`, and any command line naming an installation path
or `ac-m3-forward`. The only exception is the exact main process of an
installation service that this run has not stopped yet.

## Procedure for the reviewed lab run

Use the established path: strict SSH to the parent, `virsh domuuid` pinned to
`cb9d447f-5fc1-4e42-9358-4db0d7925d83`, then QGA `guest-exec`. Do not run
anything on lab01, on the parent (beyond read-only observation) or on the
witness endpoint.

1. Build revision r2 from the reviewed merge commit of the teardown cgroup
   fix, `fefb13505019fdd87b7539386129ed80f993a8a8` (PR #460), in a disposable `golang:1.27.3`
   container. Use `git archive`, so neither a working tree nor VCS stamping can
   change the bytes:

   ```sh
   git archive fefb13505019fdd87b7539386129ed80f993a8a8 | docker run -i --rm golang:1.27.3 sh -c \
     'mkdir /src && cd /src && tar -xf - && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
      go build -trimpath -buildvcs=false -o /tmp/lab-m3-teardown ./cmd/lab-m3-teardown && cat /tmp/lab-m3-teardown' > lab-m3-teardown
   sha256sum lab-m3-teardown
   ```

   The expected SHA-256 is
   `2c67f6f2620601bc81f312345c3ea03935f9f32510dcfe9b4c8cc6f42a5d098e`. Two independent builds
   of the merge commit produced it. If the hash differs, stop.
   Building from a later revision needs its own review, and a new pin here.
   The binary directory is `teardown-r2` (the fresh-cycle payloads name it).
   The first revision (`2043a18d…`, `421c981e…`, directory
   `teardown-2043a18de000`) refused the 19 November plan and stays unused in
   the stage.

2. Take the parent "before" observation with the private `parent-observe.py`
   collector.
3. Stage the tool:
   1. Create the root `0700` stage `/opt/agents-cloud-lab/m3-teardown-20261118`
      and a root `0700` `teardown-r2/` inside it. After the refused 19 November
      plan the stage exists: add only `teardown-r2/` (fresh-cycle
      [B.2r](m3-lab02-fresh-cycle.md#b2r-rerun-after-the-refused-19-november-plan)).
   2. Deliver the binary through UUID-checked QGA as root, mode `0500`,
      single-link.
   3. Verify its hash in a separate QGA call.
   4. For the not-reached path only, write the decision record (see the
      preconditions).

   Do not name an installation path or `ac-m3-forward` in the QGA command line
   around the binary: the process guard refuses any process that names them.
4. Plan, then review. The manifest under `state/` holds inode, owner and hash
   inventories, including credential-file hashes, so never publish it.

   ```sh
   T=/opt/agents-cloud-lab/m3-teardown-20261118/teardown-r2/lab-m3-teardown
   "$T" plan --boot-id d7a1d856-0f6c-4926-9782-064907e41b68 --revocation revoked
   # or: --revocation not-reached; add --database drop only by decision
   ```

   Confirm all of the following:
   - the printed allowlist matches the table above;
   - `install_journal.sha256` starts `9453a695`, with 57 lines and the expected
     `ticket_source`;
   - the four receipt hashes match their prefixes;
   - `control_plane` shows exactly node `a29b9f46…` with the expected state,
     `machines_not_deleted: 0` and every hold `0`;
   - `install_secret_inputs_unhashed` is exactly
     `["/etc/agents-cloud-services/ticket"]`;
   - `database` and `revocation` are the reviewed choices;
   - `helper_delegated_cgroup` is `true` and `services` names the helper cgroup
     `/system.slice/agents-cloud-helper.service/supervisor` and the CP and node
     cgroups `/system.slice/<unit>`.

   Also review `orphaned_ownership_after_account_removal`. It is expected to be
   empty. The three root-owned `/run` entries with GID 61002 recorded in step
   2 become unmapped again, as after the d03d teardown.
5. Apply the reviewed manifest:

   ```sh
   "$T" apply --manifest-sha256 <reviewed manifest sha256>
   ```

6. Run a separate read-only QGA observation that does not use the tool:

   ```sh
   systemctl show -p LoadState,ActiveState agents-cloud-control-plane.service agents-cloud-node.service agents-cloud-helper.service agents-cloud-network.service   # not-found/inactive
   ss -ltn '( sport = :18443 )'                                       # no listener
   ls -ld /etc/agents-cloud /etc/agents-cloud-input /etc/agents-cloud-services /opt/agents-cloud /opt/agents-cloud-input /opt/agents-cloud-services \
     /var/lib/agents-cloud-m3 /var/lib/agents-cloud-m3-ca /var/lib/agents-cloud-m3-forward /var/lib/agents-cloud-node \
     /var/lib/agents-cloud/service-agent /var/lib/agents-cloud/service-install /var/lib/agents-cloud/service-network \
     /var/lib/agents-cloud/m3-desktop-runtime /opt/agents-cloud-lab/m3-install-6754ca3c-20261118 \
     /etc/ssh/sshd_config.d/40-agents-cloud-m3-forward.conf /etc/systemd/system/multi-user.target.wants/agents-cloud-control-plane.service   # all absent
   ls -ld /etc/.agents-cloud-recovery-m3-20261118 /opt/.agents-cloud-recovery-m3-20261118 /var/lib/.agents-cloud-recovery-m3-20261118 /var/lib/agents-cloud/.recovery-m3-20261118   # root 0700
   getent passwd ac-m3-forward agents-cloud-cp agents-cloud 999 987 61002; getent group ac-m3-forward agents-cloud-cp agents-cloud 988 987 61002   # nothing
   cat /proc/sys/net/ipv4/ip_forward                                   # 0 (pre-installation value)
   nft list ruleset; iptables-save | grep -c '^-A'; ip netns list      # empty, 0, no ac*
   sshd -t && sshd -T -C user=root,host=localhost,addr=127.0.0.1,laddr=127.0.0.1,lport=22 | sha256sum
   runuser -u postgres -- psql -XAtc "select datname from pg_database where datname like 'ac_m3_%'"   # keep: the database; drop: nothing
   sha256sum /opt/agents-cloud-lab/m3-teardown-20261118/state/database.dump   # equals the receipt
   pg_restore --list /opt/agents-cloud-lab/m3-teardown-20261118/state/database.dump | grep -c 'TABLE DATA public'
   systemctl show -p MainPID agents-cloud-local-object-store.service postgresql@16-main.service   # unchanged
   ls -ld /run/sshd /run/user/999                                      # /run/sshd present (left), /run/user/999 absent
   ```

   Use this observation, not the receipt, as the absence evidence in the step-4
   report.
7. Take the parent "after" observation and compare the two. This runs anywhere
   and does not touch the host:

   ```sh
   lab-m3-teardown parent-compare --before <parent-before.json> --after <parent-after.json>
   ```

8. On the Mac, remove the task SSH key, its `known_hosts` and the tunnel
   configuration. The operator directory with the passwords, sessions and
   consumed token and ticket copies refers to a CP that no longer runs. Delete
   or archive it under operator policy; the tool does not touch the Mac.

### Interruption

Re-run the same `apply`. Completed steps are re-verified. A step with an intent
but no completion continues only from a recognized state:

- a unit is either still running its exact identity or already stopped;
- forwarding is either still prepared or fully rolled back;
- a dump is either a removable owned partial file (`0600`, or `0400` when the
  final rename was interrupted) or the final `0400` file, which is
  re-verified;
- a drop has either happened or not, and each half is checked separately;
- a move has its source or its target, never both;
- the `sshd` comparison recorded before the fragment moved is reused;
- an anchor is a `.creating` directory holding only our `owner.json`;
- `userdel` has run and the group may remain.

An interrupted `network-recover` that leaves neither the prepared nor the
rolled-back state is refused for coordinator review. Never delete step records,
anchors, `.creating` directories or the dump to force a retry. A refused `plan`
writes nothing but the state directory and its empty lock; the next plan reuses
both (`TestPlanRepeatsOnRefusedPlanLeftovers`), so it can be repeated after the
cause is resolved and reviewed. A manifest makes the tool one-run: after a refused
`apply`, review the step journal before anything else.

## Decisions

- **Database: keep by default, after a verified dump.** Keeping it preserves
  the M3 control-plane evidence: users, projects, the node row, deleted
  machines and operations. It costs nothing on lab02, and a fresh installation
  uses a new random `ac_m3_*` name. The dump is taken either way. Choose
  `--database drop` only when the coordinator wants no stale role on the
  shared PostgreSQL. The role can still log in with the password in the
  archived `database-url`, which lives only in a root-only anchor.
- **Revocation not reached.** See [Preconditions](#preconditions-before-staging-the-tool).
  The path exists because typed revocation must follow a passing workflow and
  rediscovery (the [M1 report](../reports/m3-lab02-persistent-m1-2026-11-18.md)).
  It requires an explicit, reviewed record, and it leaves the M1 revocation
  item open.
- **Archive, not delete.** As with the d03d teardown, every path is moved into
  root `0700` anchors. The anchors still hold secrets: the server CA key,
  execution key, node issuer, node identity, database URL and ticket copies. A
  later purge of the anchors is a separate, reviewed decision.
- **Left in place:** `/run/sshd` (`ssh.service` adopted it), PostgreSQL, the
  object store, the release and candidate inputs, the d03d anchors and the
  three pre-existing GID-61002 `/run` entries.

## Validation

All tests below ran in disposable containers that were then removed:

```sh
go test -count=1 ./internal/m3teardown/ ./cmd/lab-m3-teardown/      # golang:1.27.3 as root, M3_TEARDOWN_CONTAINER=1
go test -count=1 -tags integration -run TestStateQueriesAgainstMigratedSchema ./internal/m3teardown/   # with a postgres:16.15 container
```

The package test binary also ran `TestRealPostgresAdapter` inside a
`postgres:16.15` container.

- **Allowlist equals the install tool's recorded host changes.**
  `TestAllowlistEqualsInstallToolHostChanges` resolves the tool's own
  `CP_PATHS`, `NODE_PATHS`, `ROUTE_PATHS` and `STATE` constants from its
  source. They must equal the allowlist, except for the journaled enablement
  link and the operator's upload directory, and with the helper runtime
  directory, which the helper stop must remove. Every path in the runbook's
  host-change table must be covered or explicitly left in place. Every tool
  entry, account and the database must appear there. Every product entry must
  appear in the teardown checklist. `TestJournalCoveredByAllowlist` maps each
  of the 57 expected journal lines to an allowlist entry, account, database or
  left-in-place item, and pins the tool's 18 journal call sites.
- **Happy paths (simulated host fixture):**
  - revoked with keep: plan, apply, inode-preserving archive, no ssh reload
    while inactive, then an idempotent replay;
  - not-reached with drop: the decision is bound, the database and role are
    dropped after the dump, and ssh is reloaded while active;
  - a revoked node agent in `auto-restart`.
- **Resume:** apply resumes after interruption at 16 points:
  - before and after the node stop, and after the helper stop;
  - before and after `network-recover`, and after the CP stop;
  - after the dump write, after the dump is made read-only (before its final
    rename), and after the database drop;
  - at the anchor rename;
  - before and after the fragment move, after the `/etc/agents-cloud` move,
    and before the journal-directory move;
  - after two `userdel` calls.
- **Plan refusals:** 78 cases. Each was checked to fail for its own reason, and
  none writes a manifest. They include:
  - host, UUID and boot;
  - every hold, an undeleted machine, an open checkpoint, a second node, a
    missing schema;
  - revoked-mode with an unrevoked node, and every decision-record variant;
  - the database owner, privileges, other owned databases and memberships;
  - the journal: an extra line, a changed target, too few lines, a prefix
    mismatch;
  - receipts: wrong prefix, wrong account, missing file;
  - the ticket source still existing;
  - in the trees: an extra private file, changed content, a key mode, the
    fragment, the uploaded key, extra tool-directory content, the tool hash,
    the service plan;
  - symlink, hardlink, FIFO, foreign owner and setuid;
  - an enabled node unit, an extra wants link, a drop-in, a shadow unit, a
    coupled stop, the CP not running or not exact;
  - helper child, VMM, forwarding session and path-reference processes,
    `/run/user/999`;
  - firewall, namespace and mount;
  - forwarding not prepared, workspace not drained;
  - install drift, extra network journal file, non-empty mount target;
  - every account variant, mail spool, `/nonexistent`;
  - anchor collisions;
  - PostgreSQL down, `sshd -t` failure;
  - a writable stage or parent, a missing required path.
- **Apply refusals:** 16 cases, none of which moved a path, removed an account
  or dropped the database. They include:
  - manifest hash, an edited allowlist or database choice;
  - a new machine or hold since plan, a reboot, a replaced CP, an object-store
    restart, an unrelated new path (all with no service stopped);
  - a drain refusal (no `network-recover`);
  - drift before any stop, and drift after the stops (caught at
    `06-paths-settled`);
  - a machine, hold or node change made while the CP still served (after
    step 00, before step 05), caught at `06-paths-settled` before the dump,
    any drop or any move (`TestControlPlaneRecheckedAfterStops`);
  - a short or non-custom dump, a live database connection;
  - an interrupted rollback.

  Separate tests cover a fragment that changes another account's effective
  `sshd` settings (refused after the fragment alone moved, and refused again
  on resume), a tampered completed dump, and a manifest free of secret bytes.
- **Helper cgroup (r2):** the fixture now models the real helper: `helper.json`
  in the shape `service-apply` writes, with `smoke_profile_file`, and the
  helper main process in `…/agents-cloud-helper.service/supervisor`, written out
  rather than taken from the code under test. The `2043a18d` tool fails its own
  plan/apply tests on that fixture with the lab02 message (`… main process 3003
  is not the exact service identity`). `TestPlanAcceptsLab02DelegatedHelper`
  plans and applies the lab02 shape; `TestPlanAcceptsUndelegatedHelper` keeps
  the unit cgroup when the key is absent, and applies with it. `TestHelperCgroupLookalikesRefused`
  refuses 31 variants without writing a manifest: `supervisor2`, `super`,
  deeper nesting, `smoke`/`persistent`, a sibling unit's `supervisor`, the node
  unit, another slice, the unit cgroup while the profile is set, `supervisor`
  without the profile, a second process in `supervisor` (with or without the
  main PID there), a different exe, UID, GID, exe hash or argv, the CP or node in
  a `supervisor` child, a wrong, empty, `null` or non-string profile path, the key
  in another case (the helper's decoder would still match it) or duplicated with a
  wrong last value, helper bytes
  the journal does not record, a profile key without the installed profile and
  the reverse, and an unprotected or missing `helper.json`.
  `TestApplyRechecksDelegatedHelper` refuses apply (nothing stopped or moved)
  when the helper later sits elsewhere, when the manifest's delegation flag
  disagrees with its identities, and when a manifest's helper binding disagrees
  with its own inventory of `helper.json` and the smoke profile even though its
  identities are consistent and the live helper matches them. `TestHelperStopRequiresNoDelegatedResidue`
  refuses a process left in `supervisor` after the helper stop.
  `TestHelperDelegationMatchesProduct` pins the product source lines that place
  the helper and the node/CP unit settings that keep them in their unit cgroup.
- **Real adapters:**
  - out-of-scope `systemctl`, unit, account, database, dump-path and `sshd`
    queries are refused before execution;
  - `/proc` identity parsing, `/proc/net/tcp` listener parsing and strict
    `systemctl show` parsing;
  - real `useradd`/`userdel`/`groupdel` of the three exact accounts with
    `getent` parsing;
  - the state and catalog SQL against a freshly migrated schema;
  - the real `runuser`/`psql`/`pg_dump`/`pg_restore --list`/drop command
    lines with the pinned names, including the table-of-contents check;
  - parent comparison.

These tests use a fake host for systemd, forwarding, `sshd` and process state.
They do not establish actual systemd stop or reload behavior,
`network-recover`, `sshd -T` on lab02, or the lab02 filesystem and device
layout. The reviewed lab run and the independent observation provide that.
