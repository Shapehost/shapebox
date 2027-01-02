# Upgrade

Status: DRAFT. **No upgrade procedure is accepted for any component.** This page
states what the source does today when versions change, so that an operator does
not lose state by accident. Under the [beta support policy](../supported-versions.md#beta-release-policy),
only the latest beta receives fixes. Until an upgrade procedure is accepted,
each fix requires a fresh installation.

## Node services

Source: `internal/serviceinstall/apply.go`, `internal/serviceinstall/replay.go`,
[split-service installation](../runbooks/service-install.md).

- **Not supported.** `shapebox node service-apply` refuses a host that has any
  existing installation path, with
  `existing installation path requires explicit reconciliation`. If a journal
  already exists, apply replays it only when the plan digest is the same. A new
  plan, for example one with a new `node-agent` SHA-256, is refused with
  `ErrRecoveryRequired`. Releases install under
  `/opt/shapebox-services/releases/<sha256>/`, but no command switches an
  installation to a new release directory.
- The inventory-agent front end (`shapebox node install --apply-plan`) is removed
  ([INS-44](../security/findings-register.md#ins-44)). An inventory-agent installation is not upgraded
  or migrated: remove it by hand and install with `service-apply` ([removed workflow](../node-installer-apply.md)).
- **Journal replay is not an upgrade.** Replaying the same plan re-verifies the
  completed install and its live health. It never replaces generated
  configuration, never re-enrolls, and never changes binaries.
- **The helper unit sets `OOMPolicy=continue`** (owner decision U4, register
  [INS-37](../security/findings-register.md#ins-37),
  [INS-04 map](../ins-04-oom-capacity.md#oompolicycontinue-on-every-helper-unit-ins-37)).
  From this release, every rendered `shapebox-helper.service` has that
  line, so systemd does not stop the helper unit, and every co-tenant microVM
  with it, when the kernel OOM-kills one VMM. An OOM kill of the helper
  process itself still restarts the unit and ends every VMM. Nothing restarts
  the killed VM and nothing releases its compute: it stays held until the
  machine is stopped or deleted, as before.
  - **Earlier plans no longer validate.** The unit bytes are part of the plan,
    so this is the same as any unit template change. A plan written by an
    earlier `shapebox node service-plan` without `helper_memory_limit` is refused
    by this release's `shapebox` with `unit template mismatch`. That covers
    `service-apply --plan` (fresh and replay) and `node teardown-plan` /
    `teardown-apply --install-plan` (refusal `invalid_install_plan`). Replay,
    verify and tear down such an installation with the `shapebox` of the release
    that wrote its plan. Plans with `helper_memory_limit: true` already
    rendered the line and keep their bytes and digest.
  - **Existing installations are not changed in place.** There is no
    supported drop-in: replay refuses any drop-in on the owned units. On
    systemd 243 and later (Ubuntu 24.04 has 255), the earlier unit's implicit
    policy already resolves to `continue` because the unit sets `Delegate=`.
    Fresh completion and replay require `OOMPolicy=continue` even without
    a memory limit. Check `systemctl show shapebox-helper.service -p OOMPolicy`.
- Helper-only changes on the same host and boot have a separate, explicit
  **checkpoint transition** protocol
  ([design](../checkpoint-helper-upgrade-compatibility-design.md),
  [API](../checkpoint-transition-api.md), `shapebox user checkpoint-transition-*`).
  The [handoff runbook](../runbooks/checkpoint-transition-handoff.md) is a lab
  tool. It records `runtime_acceptance: false` and is not an installer upgrade.
  An admitted transition whose launch never obtained a grant is closed with
  `shapebox user checkpoint-transition-cancel` (explicit `acknowledge_closed_unrun`;
  [execution](../checkpoint-transition-execution.md#cancelling-an-admission-that-was-never-launched)),
  never with a `never_launched` terminal request.
- **Qualification history retention ships as one release on both sides.** The
  release after REV_S3 adds control-plane row retention (A.1, migrations
  `0069` and `0070`) and node-agent archive retention (A.2,
  [design](../cp-qualification-row-retention.md) §6). Install both together:
  with A.1 alone, a node still exits at its 1,025th local
  `qualification-history` archive, about 10 days after its first challenge.
  With A.2 alone (an older control plane), the agent behaves exactly as before
  against it (it never sees the typed codes or `pruned`), except that its own
  archive no longer fills, so the node then stays up but goes `Validating` for
  good at the control plane's old 1,024-row cap. A node agent that replaces a
  REV_S3 agent with a full or nearly full archive needs no operator step: its
  next renewal, generation change or `qualification-recover` prunes 64 old
  records first ([nodes](nodes.md#a-full-node-local-qualification-history)).

- **The renewal smoke's allow-probe retry: control plane first, then an
  opted-in install.** The release after REV_S3 can retry one failed
  `dns-allow`, `http-allow` or `tcp443-allow` probe once in the renewal smoke
  ([design](../renewal-smoke-probe-retry.md),
  [what an operator sees](nodes.md#a-retried-allow-probe)). It is off unless
  the smoke profile sets `"qualification_allow_probe_retry": true`.
  1. **Upgrade the control plane first.** A control plane of this release
     decodes and validates the receipt's `network.allow_retry` record. An
     older one refuses a retried receipt with 400 `invalid_request` (the node
     defers it, not Ready); its provenance authorization and restart path
     would refuse the record too.
  2. **Then set the opt-in at install time.** Set the field in the smoke
     profile file that the `shapebox node service-apply` plan pins
     (`smoke_profile_file`), and only for an install whose `node-agent`
     artifact is this release or later; the node agent and the helper are one
     executable, so they always move together. It needs
     `"restricted_network": true`; without it the helper refuses the profile.
     The REV_S3 lab install tool (`scripts/lab/m5_lab02_install.py`) is
     byte-pinned and never sets it; its release successor sets it.
  3. **It is a host change.** The profile digest is part of the host
     generation, so setting or clearing the field on an existing installation
     changes the generation (a fresh qualification, and the
     [checkpoint restriction](#suspended-ram-checkpoints-restrict-host-changes)
     below). With fresh installation as the only supported procedure, set it
     when you install.
  Without the opt-in, receipts omit `network.allow_retry`. A failed IPv6
  probe can still add a field older readers reject (see rollback limits).

### Recover a witnessed swap after reboot

Use this procedure only for the **first** class II attempt interrupted
at `swapped`, before either candidate service started. It restores the
previous release. Both service units must have automatic startup disabled
and must still be unused on the new boot. Keep the node cordoned and
drained, block competing work, and retain the original installation,
journal, backups and disks. If any evidence is missing, stop and preserve
the installation. Do not start either service by hand.

This procedure needs a trusted Linux supervisor on the recovery host.
The normal CLI and control plane implement the two ends of the exchange.
They do not supply a supervisor, an independent witness for the interrupted
upgrade, or a general forward upgrade command.

1. Compare the retained installation plan, the witnessed checkpoint and
   the operator's separate intent commitment against the interrupted
   authorization. Check the original and new boot IDs independently.
   Keep the original `launch-reboot`, `launch-owner` and `launch-intent`
   directories together under the protected recovery directory.
2. Verify the publisher and both Linux amd64 release packages independently.
   In the protected release directory, provide `publisher.pem` and
   `shapebox-VERSION-linux-amd64` with each of the suffixes
   `.manifest.json`, `.manifest.sig` and `.tar.gz` for both versions.
   Use single-link files owned by root with mode 0600. The publisher ID
   hashes the public key's DER SubjectPublicKeyInfo. The source manifest
   digest covers the canonical manifest of the previous release.
3. Approve a fresh rollback for this boot. The decision digest covers
   the ASCII string `shapebox/ins01-reboot-rollback/v1`, one zero byte,
   then the checkpoint digest, operator intent digest, upgrade plan digest,
   previous boot ID and current boot ID in order, without separators or
   a trailing newline. Use lowercase hexadecimal digests and canonical
   boot IDs. A matching digest does not replace the operator's review.
4. Have the supervisor create one unnamed Unix stream socket pair.
   Start the reviewed control plane and CLI as direct root children.
   Give each its own endpoint on descriptor 3 and close the supervisor's
   copies. Keep the supervisor alive through the entire operation.
   Use root-owned, single-link executables with mode 0555 or 0755.
   Pin each peer's executable digest from the independent release review.

These are the arguments for the two supervised children. Running them
as separate shell commands cannot supply the shared parent and socket.

```sh
control-plane --config "$control_config" \
  --upgrade-recovery-observer-fd=3 \
  --upgrade-recovery-authorization-sha256 "$authorization_sha256" \
  --upgrade-recovery-cli-sha256 "$cli_sha256"

shapebox node upgrade-apply --recover \
  --plan "$original_install_plan" --recovery-dir "$recovery_dir" \
  --releases "$release_dir" --schema "$schema" \
  --checkpoint-sha256 "$checkpoint_sha256" \
  --operator-intent-sha256 "$operator_intent_sha256" \
  --decision-sha256 "$decision_sha256" --publisher-sha256 "$publisher_id" \
  --source-manifest-sha256 "$source_manifest_sha256" \
  --control-plane-sha256 "$control_plane_sha256" --observer-fd 3
```

Use the regular control-plane configuration with split database roles
and TLS. The observer cannot be combined with the launch observer,
historical recovery or development loopback. Start the CLI as soon as the
control plane is healthy. It has at most five minutes, bounded by the
original grant and node certificate. The helper and node need at least
four minutes of available budget before the rollback intent is written.

Require both a successful CLI exit and one complete JSON receipt with
`Outcome` equal to `rolled_back`. Retain the exact receipt without the
output newline and check its digest against the journal. Keep the node
out of service until [independent verification](#verify-an-installed-rollback-after-reboot)
and the normal admission review have completed. A missing reply or a
failed exit can still leave a durable record. Preserve it for inspection.
Do not rerun the write, clear the reservation or uncordon the node on
the strength of the receipt alone.

See the [installed results](../reports/upgrade-installed-supervised-recovery-2027-01-02.md).

### Verify an installed rollback after reboot

Use `shapebox node upgrade-verify` as root on the recovered Linux node
during the same boot that restored both services. The ordinary CLI can
check the first class II attempt interrupted at `swapped` with disabled
startup and a witnessed checkpoint. Verification is read-only. For the
write path see [supervised recovery](#recover-a-witnessed-swap-after-reboot).

Keep competing upgrades, service changes and maintenance excluded.
Use the original installation plan and the existing recovery directory
containing `launch-reboot`, `launch-owner` and `launch-intent`. Obtain
all four SHA-256 digests independently of the files being checked.
Use the pre-reset checkpoint witness, the operator's archived commitment
to the intent, the captured terminal receipt and the control plane's
accepted qualification for the restored generation. Each value must be
64 lowercase hexadecimal characters.

For the qualification digest, have a platform administrator read the
[maintenance plan](#maintenance-plan) using a trusted control-plane
profile. Compare the node, generation and epoch against the recovery
observations. The heartbeat sequence may advance after recovery. It must
not be earlier than the sequence in the receipt. At the recovery sequence
require the reported invocation to match the witnessed node start. Later
heartbeats normally omit it. Use the independent record of the first
heartbeat and the local service checks to verify that start.
Use `upgrade_qualification.receipt_sha256` for `--qualification-sha256`.
This is the digest of the qualification, separate from the local rollback
receipt supplied to `--receipt-sha256`. Stop if the field is missing,
expired or inconsistent. Never fill it from the local rollback receipt.

```sh
shapebox node upgrade-verify \
  --plan "$original_install_plan" --recovery-dir "$recovery_dir" \
  --checkpoint-sha256 "$checkpoint_sha256" \
  --operator-intent-sha256 "$operator_intent_sha256" \
  --receipt-sha256 "$receipt_sha256" \
  --qualification-sha256 "$qualification_sha256"
```

A successful check prints one JSON record with `outcome=rolled_back`,
eight journal stages and the heartbeat sequence recorded at recovery.
Later heartbeats can advance without changing that result. The command
checks the local records and live services. It does not query the control
plane, start services, change the journal or clear the reservation.
`ready=not_claimed` leaves admission to the control plane. If verification
fails, preserve all records and keep the node out of service for review.
See the [installed verification results](../reports/upgrade-installed-reboot-verification-2027-01-02.md).
The [control-plane test](../reports/upgrade-installed-recovery-qualification-2027-01-02.md)
shows how the accepted qualification changed across a real guest reboot.

### Check the local supervisor channel

On Linux, root can rehearse the launcher before scheduling an upgrade.
Use the 64 lowercase hexadecimal characters of the reviewed plan's
SHA-256 digest. The installed CLI must have one link, belong to root
with group root and have mode 0555 or 0755.

```sh
shapebox node upgrade-supervisor-check --plan-sha256 "$PLAN_SHA256"
```

A successful check prints `supervisor_channel_verified`. This means a
child running the same CLI received the digest and boot identity from
its live parent and replied before the deadline. It also exchanged a
single probe over the separate stage socket. The launcher checks the
sender and executable identity on that exchange. The stage server
rejects rehearsal packets and the rehearsal rejects installation requests.
The check never reads
the plan itself, accesses the installation, contacts the control plane
or changes a service. It cannot certify the digest, release signature,
independent service control or readiness to apply an upgrade. If the
check fails, check the CLI ownership and mode, Linux procfs access,
pidfd support and permission to clear supplementary groups.

## Suspended RAM checkpoints restrict host changes

Source: [checkpoint ownership](../checkpoint-ownership.md), `internal/machines/checkpoint_resume.go`.

A RAM/device checkpoint's compatibility record binds the exact host ID, **host
boot ID** and node generation. Any of these changes makes the checkpoint
impossible to resume: a reboot, a kernel or microcode change, a
Firecracker/jailer change, or a helper or cgroup change that alters the reported
generation. Resume never silently falls back to a cold boot, and no path
relocates a RAM checkpoint to another host.

So, before any host-level change, including the reboot that clears `NeedsReboot`:

1. Read the node's maintenance plan (below) to find the machines and
   checkpoints placed on it. `shapebox user checkpoint --checkpoint ID` shows one
   checkpoint in detail.
2. Resume each suspended machine on the unchanged stack, then stop it. Or
   explicitly delete the checkpoint (`shapebox user checkpoint-delete`) after
   accepting that process state is lost.
3. Only then cordon the node (see [nodes](nodes.md#cordon)). Cordon also refuses
   resume, because the resume admission query requires `NOT maintenance`. So
   resume has to happen **before** you cordon.

### Maintenance plan

Source: `internal/machines/node_maintenance.go`,
`internal/httpapi/node_maintenance.go`, `cmd/shapebox/user_onboarding.go`,
[resilience drills](../runbooks/resilience-drills.md).

```sh
shapebox user node-maintenance-plan --origin ORIGIN --ca-file CA --state-dir PROFILE --node NODE
```

For a fully cordoned, drained node with a current heartbeat, Ready
inventory and no upgrade blockers, the plan can include
`upgrade_qualification`. Its `heartbeat_sequence` describes the latest
observation. An enrolled node includes `service_invocation_id` on its
first marker-free startup heartbeat only. The plan never carries this
value forward to a later heartbeat. The accepted
qualification supplies `epoch`, `generation_sha256`, `receipt_sha256`,
`accepted_at` and `valid_until`. The control plane checks the current
certificate, the receipt and one matching acceptance event. It omits
this object if the evidence is stale, incomplete or inconsistent, or an
upgrade marker is pending. A database error fails the request.

The observation cannot establish that a service restarted or that a
rollback occurred. Compare it with the [local verification](#verify-an-installed-rollback-after-reboot)
and the independent operator record before making any admission decision.

This is `GET /v1/nodes/{node}/maintenance-plan`: a platform-administrator-only,
read-only drain and upgrade assessment taken from one database snapshot. It
never cordons, stops or moves anything, and it is not evidence that a runtime
stopped. For each machine on the node it lists the observed state, any
non-terminal checkpoint, the explicit choices that exist (for example
`resume_same_host_then_stop`, `stop`, `explicit_checkpoint_recovery`,
`operator_verified_fencing`) and the refusals that apply. In particular:

- A suspended RAM checkpoint is refused relocation
  (`ram_checkpoint_relocation_unsupported`). If the node is cordoned, the plan adds
  `resume_refused_while_cordoned`.
- A checkpoint whose source generation differs from the node's reported
  generation, or cannot be attributed, is marked `stranded`: explicit recovery or
  delete, or delete alone once the node's qualification shows another boot (CKP-109).
- A machine believed running without a current observation is
  `runtime_ambiguous_requires_verified_fencing`.
- Stopped machines do not block an upgrade, but their disks stay on the host
  (`retained_disks`).
- A machine that holds a `transition_running` checkpoint (a helper transition
  resume launched on this node) has a `transition` object and the refusal
  `transition_checkpoint_uncollected`. It blocks the drain and the upgrade
  until the transition is collected or cleaned up. Both routes require the
  node's current generation, so a host change first would strand the capture
  and private copy. From the release after `REV_S3`, the plan offers the next
  explicit step instead of only `wait`:

  | `transition` facts | Choices | Next step |
  |---|---|---|
  | No `exit_proof`, `current`, machine running with a current observation | `suspend_same_host`, `stop`, `wait` | Suspend on the same host to record the exit in a successor checkpoint, then collect. A stop needs the ownership observation, then cleanup, which deletes the machine. Suspend is refused while the node is draining or cordoned, so suspend before you cordon. |
  | No `exit_proof`, `current`, machine stopped | `transition_ownership_observation`, `wait` | `shapebox user checkpoint-transition-ownership-observation`. It is a read-only host observation. An accepted one is the exit record cleanup needs. |
  | `exit_proof` set and `collectable: true` (collection admission's check, which itself requires the successor receipt naming the transitioned runtime; an accepted ownership observation can follow it) | `transition_collect`, `wait` | `shapebox user checkpoint-transition-collect`. It is the only release that keeps the machine. Collect **before** you stop the machine, because collection is refused once it is stopped. |
  | `exit_proof` set, not collectable, machine stopped, suspended or still on the transition's operation | `transition_cleanup`, `wait` | `shapebox user checkpoint-transition-cleanup`. It **deletes the machine** and releases everything the transition held. |
  | `exit_proof` set, a later runtime running | `stop`, `wait` | Stop it, then clean up. |
  | Anything else: no exit record for a transition the machine no longer runs, more than one transition (`count` > 1), a later checkpoint operation in flight, an explicit recovery state, or an ambiguous runtime | `explicit_checkpoint_recovery` or `operator_verified_fencing`, `wait` | The plan fails closed. Resolve it with the typed recovery routes ([transition launch](../checkpoint-transition-launch.md)). |

  `exit_proof` names an accepted typed record and nothing else:
  `successor_suspend` (the successor's suspend receipt records the exit of the
  exact transitioned runtime), `ownership_observation` (an accepted protected
  observation) or `terminal_recovery`. Neither a stop request, the observed
  state nor heartbeat silence counts. `collectable` is computed, whenever an
  exit record exists, by the same check that collection admission runs, from
  the plan's snapshot, and collection is offered ahead of cleanup whenever it
  holds. The plan
  never offers collection or cleanup while the transitioned runtime may still
  run. All three commands take `--project` and a protected `--input-file`
  containing `{}`. Collection and observation take `--checkpoint`, cleanup
  takes `--machine`, and collection and cleanup take an admission key
  (`--request`). Each command only admits the operation. The node then delivers
  it (`node-agent checkpoint-transition-deliver`,
  [transition launch](../checkpoint-transition-launch.md)), and admission
  rechecks every precondition. Ordinary `delete` is never offered here: it is
  refused while the transition holds its checkpoint reservation.

`upgrade.allowed` is true only when no machine blocks, the node is cordoned and
the node has not been revoked. Its heartbeat must also be no later than
database time and less than two minutes old. Otherwise
`upgrade.reasons` lists why. A node with more than 1,000 machines, or more than
2,000 `transition_running` checkpoints, is refused rather than summarised.

The plan is advisory. **No installer path consults it**, and nothing stops a host
change when `allowed` is false ([known gaps](known-gaps.md#upgrade-and-maintenance)).
Since [PR #368](https://github.com/Shapehost/shapebox/pull/368) the installer has
its own node-local preflight instead: `service-plan` and the fresh `service-apply`
path refuse before any side effect when the runtime workspace is not drained
(`ErrUpgradeRuntimeNotDrained`) or holds checkpoint history not verified as fully
collected (`ErrUpgradeCheckpointDependency`) (`internal/serviceinstall/upgrade_preflight.go`). Fleet installs also check [workspace compatibility](#fleet-workspace-compatibility).
The plan also reports `maintenance_mode`; a `draining` node does not get
`resume_refused_while_cordoned` and its upgrade is refused with
`node_draining_permits_resume` until it is fully cordoned.
The drain and upgrade drills that would exercise it on an installed node have not
run.

## Control plane

Source: `migrations/migrate.go`, `cmd/control-plane/main.go`, `cmd/shapebox/main.go`.

- At startup, `control-plane` (and `shapebox bootstrap`) apply every pending
  embedded migration. They run in one transaction under a PostgreSQL advisory
  lock. Migrations are forward-only. The repository has no down migrations.
- A binary refuses a database that contains a migration version it does not
  know (`ErrUnknownVersion`), or whose recorded name or checksum differs
  (`ErrDrift`). So **starting a newer control plane upgrades the schema in place,
  and the older binary can no longer start against that database**. This is the
  only refusing downgrade protection that exists. Release verification refuses
  an older release only when you assert `--min-security-epoch`.
- In the same transaction, after the schema check, the binary compares its
  compiled release security epoch with the database's floor (migration 0083,
  [REL-05](../security/findings-register.md#rel-05)). It raises the floor to its
  own epoch and never lowers it. A start below the floor is not refused yet: it
  logs one line beginning `below_security_floor:` and continues. Restoring a
  backup brings back the floor as of the backup.
- `shapebox diagnostics` and `shapebox auth recover` only verify the schema
  (`migrations.Verify`). They never migrate.
- **The packaged units set `ReadOnlyPaths=/run`**
  ([INS-45](../security/findings-register.md#ins-45)). From this release,
  `share/systemd/shapebox-control-plane.service` and
  `shapebox-control-plane-backup.service` make all of `/run` read-only for
  `shapebox-cp`; before, `ProtectKernelTunables=` and `ProtectControlGroups=`
  left it writable despite `ProtectSystem=strict`. Neither service writes
  below `/run`, and a local PostgreSQL socket there still connects. The units
  are installed by hand, so an installed copy changes only when you copy the
  new file to `/etc/systemd/system/`, run `systemd-analyze verify` on it and
  `systemctl daemon-reload`, as at install; the new sandbox applies from the
  service's next start. A drop-in that adds
  `RuntimeDirectory=` still gets that directory writable; a drop-in that
  needs another path below `/run` writable must name it in `ReadWritePaths=`.
- With the SEC-07 **database role split** (`database_runtime_role` and
  `migration_database_url_file`, [audit log](audit.md#database-role-split)),
  neither `control-plane` nor `shapebox bootstrap` migrates. Upgrade with the new
  release's `shapebox db migrate --config FILE`, run as the account that owns
  `migration_database_url_file`, **before** you start the new control plane.
  It applies the pending migrations and the floor check as the owner role and
  reconciles the runtime role's privileges in the same transaction. The new
  control plane refuses to start against a schema that is not current
  (`database schema is not current for this release`) or a runtime role with a
  missing or extra privilege (`database runtime role refused: …`).
  Since [SEC-91](../security/findings-register.md#sec-91) the run also revokes
  `TEMPORARY` on the database from `PUBLIC` and the runtime role, and the
  control plane refuses a runtime role that can create temporary tables
  (`… may create temporary tables …`). This is not a migration and needs no
  stop beyond the usual one. Only the database owner can revoke what `PUBLIC`
  holds: if the owner role does not own the database the run refuses and
  applies nothing; make it the owner, or have an administrator revoke
  `TEMPORARY` from `PUBLIC`, and run it again. Other roles of the same
  database that need temporary tables must then be granted `TEMPORARY` by
  name. Without the split nothing changes. A rollback needs nothing: an older
  control plane does not need `TEMPORARY`.

Before you start a newer control-plane binary against an existing database, run
the **newer** release's read-only preflight against it
(`cmd/control-plane-recovery/main.go`, `migrations/upgrade_check.go`):

```sh
control-plane-recovery upgrade-check --config SERVER.json
```

It reads the migration ledger, table-size estimates (`pg_class.reltuples` and
`pg_stat_user_tables.n_live_tup`, no table scan) and the index catalog in one
read-only snapshot, and never applies, creates or repairs anything. Its JSON
lists `pending_migrations`, and for each pending migration whose build time
grows with table size (`0080`, `0101` and `0111`, below): `estimated_rows` and
`row_threshold` per table, each index's `state` (`absent`, `prebuilt`, or
`invalid_or_differs`, which the migration would refuse), `advice`, and the
proposed `statements`. When `prebuild_recommended` is true, inspect the
advice before starting the newer control plane. If a name refers to a
different index, stop and resolve the conflict with the database owner.
The check withholds repair statements during [maintenance or index changes](../reports/s36-active-prebuild-2026-12-14.md).
Wait and repeat the check. Before any drop, confirm the build has stopped
and verify the definition, schema, table and owner. The check refuses a database
with an unknown or drifted migration, as the control plane would. It exits 0
whenever it could read the database; the decision is in the JSON. A migration
that has already been applied is not listed.

Then take a backup with the **current** release. `control-plane-recovery backup` refuses
when its embedded migrations differ from the database's
([backup and restore](backup-restore.md)). The only way back after a schema
upgrade is a restore of that backup into a separate fresh installation. No
in-place rollback exists.

Development Compose is not an upgrade path. Its initializer refuses existing
volumes ([Compose](../control-plane-compose.md)).

Migration `0069` (qualification row retention, the release after `REV_S3`)
adds the `node_qualification_tombstones` table, two indexes on
`node_qualifications` and four triggers. It
removes and rewrites nothing: each node's first challenges afterwards prune its
old rows, 64 per challenge, so a node at the old 1,024-row cap qualifies again
at its next challenge
([nodes](nodes.md#control-plane-qualification-history)). An older control
plane cannot start against the upgraded database (as for every migration), and
a restore of an older backup brings the pruned rows back without their
tombstones. Install it together with the node-side archive retention of the
same release (see "Qualification history retention ships as one release on
both sides" above).

Migration `0070` (publication journal retention, the release after `REV_S3`)
adds three empty tables (`snapshot_publication_journal_retirements`,
`snapshot_publication_cancellation_refusals`,
`snapshot_publication_collector_reports`), one index and five triggers. It
changes no row. Nodes of the same release retire their old terminal journal
records over their next polls, 64 per poll, down to 512
([publications](publications.md#node-publication-journal-retention)). A node
agent of an older release never calls the new endpoints. A newer node against
an older control plane gets `404` for each retirement and keeps every record,
as before.

Migration `0071` (qualification anchor retention, the same release as `0069`;
[design](../qualification-anchor-retention.md)) adds the
`node_qualification_anchors` ledger, a `retirement_key` column on the
tombstones, a replaced delete trigger and three ledger triggers. It also moves
no row and changes no existing row, and an upgraded database answers every
reader the same until a node's next challenge. From then on a challenge also
compacts the node's generation anchors older than a day into the ledger and
removes retired rows older than 7 days, so a node already at 1,024 live rows
qualifies again in place; if it is also at the daily rate limit, it does so
once the 24-h window rolls. `0071` is a release gate for `0069`: a control
plane with `0069` alone never frees anchors, and a node that collects about
1,024 anchors and retired rows stays `Validating` for good
([nodes](nodes.md#control-plane-qualification-history)). Do not install one
without the other. A restore of a version-69 backup brings back the compacted
anchor rows without their ledger rows.

Migration `0072` (qualification update guard, the same release as `0071`;
[design](../qualification-anchor-retention.md) §2.5) adds one `BEFORE UPDATE`
trigger, `node_qualification_update_guard`, on `node_qualifications`. It adds
no row and changes no row. From then on the database refuses every UPDATE of a
qualification row except the control plane's own two: accepting a pending
row and retiring a row, each at the current time. Clearing or rewriting an
accepted row's receipt, generation or times, moving a challenge window,
back-dating a retirement or clearing one all fail with SQLSTATE `23514`
and constraint `node_qualification_update_guard`. An anchor can therefore no
longer leave the table except into the ledger, whatever statement is used.
No supported operator procedure updates these rows. A hand-written repair
that needs to must go through a reviewed migration; the table owner (the
control plane's role) can still disable the trigger, as for the other
qualification guards. As with every migration, an older control plane refuses
to start against the version-72 schema (see "Rollback limits").

Migration `0073` (certificate recovery ticket cancellation, register INS-08) adds a
nullable `cancelled_at` column with an exclusivity CHECK and a finality
trigger on `node_certificate_recoveries`, and the empty
`node_certificate_recovery_cancellations` audit table. It changes no row and
cancels nothing: outstanding tickets stay redeemable until they expire or are
cancelled ([nodes](nodes.md#cancelling-a-certificate-recovery-ticket)). An
older control plane cannot start against the upgraded database. A restore of an
older backup brings cancelled tickets back uncancelled; a fenced restore
expires every outstanding ticket anyway.

Migration `0074` (resume failure causes, register CKP-12) adds the empty
`checkpoint_resume_failures` table: one bounded diagnostic cause per failed
ordinary resume attempt, written only by the attempt's own node through
`/v1/nodes/checkpoints/resume-failure`
([checkpoint resume diagnostics](../runbooks/checkpoint-resume-diagnostics.md)).
It changes no row and no lifecycle state. Causes older than 30 days are
deleted as new reports arrive. Nodes and helpers of either version work with
either control plane: an older node never reports, and a newer node drops its
report when an older control plane refuses the unrouted path
(`403 invalid_origin`). An older control plane cannot start against the
upgraded database. The helper's node-local guest console tail lives in
`/var/lib/shapebox-helper/console`, which no teardown tool removes.

Migration `0075` (resume retirement refusal, register CKP-103) adds a nullable
`refusal` column to `checkpoint_resume_retirements`. It replaces the
one-retirement-per-attempt unique constraint with a unique index over rows
that are not refused, so a corrected retirement can follow a refused one. It
also requires one outcome per settled row and keeps refused rows immutable. It
changes no existing row. A helper that durably refuses an admitted retirement
before any retirement intent exists lets the control plane settle it back to
`resuming` without releasing anything
([resume retirement refusal](../checkpoint-resume-retirement-refusal.md)).
Nodes, helpers and control planes of either version interoperate: older
components never send or accept a refusal and keep the old behaviour. A newer
node retries an unacknowledged refusal without blocking other work. An older
control plane cannot start against the upgraded database. The frozen r4
teardown tooling does not know refused rows or the helper's
`checkpoint-resume-retirement-refusals` directory and fails closed on them.

Transition resume causes (CKP-12 remainder) need no migration: a transition
attempt is a `checkpoint_resume_attempts` row, so its cause is stored in the
same table, with the optional report fields `attempt_kind` and `phase`.
Helpers, nodes and control planes of either version still interoperate: an
older helper sends no cause header on a transition refusal (the node logs
`cause=unavailable`), an older node ignores the header, and a newer node's
transition report is refused by a #663 control plane (`400`, strict decoding)
or a REV_S3 one (`403 invalid_origin`) and dropped. Ordinary reports are
unchanged.

Migration `0077` (dead-VMM observation, register INS-40) adds the empty
`machine_vmm_exits` table. It holds at most one row per reported machine
incarnation: the helper's fixed VMM exit class (`oom_killed_own_limit`,
`oom_killed_ancestor`, `requested_stop`, `signaled`, `exited`, `unknown`).
Only the machine's own node writes it, through
`/v1/nodes/commands/vmm-exit`, after the helper answers that incarnation's
lookup with `409` and the `X-Shapebox-VMM-Exit` header
([INS-04 map](../ins-04-oom-capacity.md)). The machine list then shows an
optional `vmm_exit` object (`class`, `reported_at`) while that incarnation is
current. The migration changes no row. A report changes no machine, operation,
reservation or capacity state, and nothing restarts the machine. Capacity is
still released only by the stop, delete and recovery proofs. Rows of
incarnations that are no longer current are deleted as new reports arrive.

Nodes, helpers and control planes of either version interoperate:
- an older helper sends no class, so the node reports nothing;
- an older node never reports;
- a newer node sends each operation and class once. An older control plane
  refuses the unrouted path (`403 invalid_origin`); the node logs that once
  and does not retry it.

An older control plane cannot start against the upgraded database.

Migration `0080` (operation scan indexes, register OPS-14 and OPS-17) adds
three indexes for the metrics and diagnostics reads:
`operations_action_status` and `operations_created` on `operations`, and
`operation_transitions_created` on `operation_transitions`. It changes no row
and removes nothing. Both tables still grow without bound, because
operation-history retention is decision D-06.

The runner applies every migration in one transaction, so these are plain
`CREATE INDEX` builds, not `CONCURRENTLY`. From the first build until the
migration commits, writes to `operations` and `operation_transitions` wait.
Reads continue. Measured on the lab host (PostgreSQL 16, 8 CPUs,
`maintenance_work_mem` 64 MB, 2 parallel maintenance workers): with 1M
operations (347 MB) and 5M transitions (1.6 GB), the three builds took 0.9 s,
0.3 s and 1.4 s, about 2.6 s together. Build time grows roughly with table
size. All pending migrations share one 30-second ceiling. If they run past it,
the transaction rolls back and records nothing, and no index is left behind.
The newer control plane then logs `database migration timed out` and does not
start (systemd restarts it, and each attempt runs the builds again), while the
current release still can start. A write transaction
left open on either table also makes the build wait; an open read does not.

Check the table sizes before the upgrade:

```sql
SELECT relname, n_live_tup, pg_size_pretty(pg_total_relation_size(relid))
FROM pg_stat_user_tables WHERE relname IN ('operations','operation_transitions');
```

With 5M operations (2.1 GB) and 25M transitions (8.6 GB) the same builds took
24 s on a cold start and 18 s warm, most of it the `operation_transitions`
index (13 s). Build time grows roughly linearly. If `operation_transitions`
holds more than about 10M rows (3.5 GB), or the database host is slower than
the lab host, build the indexes beforehand. `upgrade-check` reports this: it
recommends pre-building above 10M estimated transitions or 2M operations (the
same 1:5 ratio as the measurement) and prints the statements below. Build
them outside a transaction, while the current release runs. Each takes seconds at these sizes and blocks no writes:

```sql
CREATE INDEX CONCURRENTLY operations_action_status ON operations(action, status);
CREATE INDEX CONCURRENTLY operations_created ON operations(created_at, id);
CREATE INDEX CONCURRENTLY operation_transitions_created ON operation_transitions(created_at, operation_id, transition_key);
```

Run these in the control plane's schema, as the role that owns the tables.
The current release ignores extra indexes. Migration `0080` then skips each
index that already exists, if it is valid and matches this definition exactly.
If one differs or is invalid, `0080` refuses with SQLSTATE `42P07`,
`index … is invalid or differs from migration 0080`, and records nothing. An
interrupted build can leave an invalid index. Only after confirming the
build has stopped and the index matches the intended definition and table,
drop that failed prebuild and retry. Preserve unrelated indexes.

Migration `0081` (publication credential holders, SNP-06/SNP-13 S1 and S2;
[publications](publications.md#credential-holders)) adds the empty
`snapshot_publication_credential_holders` table, its two indexes and guard
triggers that refuse DELETE, TRUNCATE and changes to a grant, a nullable `credential_role` column on
`snapshot_publication_collector_reports`, and replaces the unnamed
`snapshot_publication_collection_assignments` disposition CHECK by a named one
that also allows `source_not_collector`. It changes no row and backfills no
holder. Older node agents send no role and are unaffected. Do not set `role`
in a backend file until the control plane, `control-plane-recovery` and the
node agent are upgraded.

Migration `0082` (retained history TRUNCATE guard, register SEC-83) adds a
`BEFORE TRUNCATE` trigger, `<table>_no_truncate`, to 33 tables whose row
trigger refuses DELETE: the 0048–0068 checkpoint resume, transition and
ordinary recovery history, the 0063 reboot collection history, the 0079
`node_ca_rotation` and `node_ca_retired` tables, and the 0070
`snapshot_publication_dispatch` and `snapshot_publication_cancellations`
receipts (DELETE of those stays refused only after journal retirement). A
`TRUNCATE` of any of them, or a `TRUNCATE … CASCADE` that reaches one, now
fails with SQLSTATE `23514` (`… history is retained and cannot be truncated`).
It changes no row, column or existing trigger. Nothing in the product
truncates these tables, and restore (`pg_restore` into an empty database)
does not truncate. A manual cleanup that relied on `TRUNCATE` must drop the
schema instead. The tables' owner, which is the control plane role, can still
disable the triggers; that boundary is the SEC-07 role split (Q12). An older
control plane cannot start against the upgraded database.

Migration `0084` (reboot fence for snapshot and publication holds, register
CKP-06 slice F1′) adds a `BEFORE INSERT OR UPDATE OR DELETE` row trigger,
`reboot_fence_<table>`, to eight tables of 0020–0025:
`snapshot_reservations`, `snapshot_publication_reservations`,
`snapshot_transfer_references`, `snapshot_publication_dispatch` and
`snapshot_publication_cancellations` (by the snapshot's source machine), and
`snapshot_restore_references`, `publication_restore_references` and
`publication_restore_aborts` (by the restored machine). A write of a row whose
machine has a reboot retirement, or whose lineage does not resolve, fails with
SQLSTATE `23514` and constraint `machine_reboot_recovery_fence`, as the 0047
and 0062 fences do. It changes no row, column or existing trigger, and no
product path that reboot admission leaves open is refused. A manual SQL release
of a fenced machine's snapshot or restore hold is now refused. An older control
plane cannot start against the upgraded database.

Migration `0085` (node-scoped reboot fence for node-held snapshots, register
CKP-06 slice S1) adds a `BEFORE INSERT OR UPDATE OR DELETE` row trigger,
`reboot_node_fence_<table>`, to `disk_snapshots` and `snapshot_reservations`.
While a reboot registration on the row's node binds the snapshot in its
ownership closure (`snapshots`, closure version 3), a write of that row fails
with SQLSTATE `23514` and constraint `machine_reboot_recovery_fence`, until the
registration's `expires_at` (at most 15 minutes after it was issued). A
snapshot delete request on such a node during that window is refused and can
be retried after it. It changes no row, column or existing trigger, and nothing
outside a live registration is refused. An older control plane cannot start
against the upgraded database.

Migration `0086` (reboot collection of a deleted owner, register CKP-99 and
CKP-06 slice D1) adds the column `machine_reboot_collections.deletion_operation_id`
and widens the one-authority check to three columns. It also adds the insert
trigger `reboot_deleted_collection_authority`: a row naming a deletion is
admitted only for a completed deletion of a deleted, released, never fenced
machine without checkpoint history. A completed `machine_deletions` row
becomes immutable: an `UPDATE` or `DELETE` of it fails with SQLSTATE `23514`
and constraint `machine_deletion_history`, and a `TRUNCATE` (also through
`CASCADE` from `machines`) with constraint `retained_history_truncate`, as for
the 0082 guards. `CompleteDelete` writes a
row only once, while it is incomplete, so no product path is refused. The
migration rewrites no row. An older control plane cannot start against the
upgraded database.

Reboot registration of a root holding a deleted machine (CKP-06 D1) needs both
halves: the control plane with migration 0086 and the helper of the same
release. Upgrade the control plane first; an older helper still refuses the
`persistent-deletions` family by name. Before registering a root, complete
every pending machine delete. A delete whose helper receipt is durable but
whose completion the control plane never recorded refuses registration with
`deletion_pending`, and the ordinary delete path can finish it only while the
root is not yet fenced. Collect deleted owners in the first registration after
a reboot.

Migration `0087` (typed checkpoint suspend failure, register CKP-105 follow-up
slice S1) adds two nullable columns to `machine_checkpoints`,
`suspend_failure` (a `jsonb` object of at most 65,536 bytes) and
`suspend_failure_recorded_at`, two CHECKs (the pair is set together, and only
on a checkpoint with a suspend command) and a `BEFORE UPDATE` row trigger,
`checkpoint_suspend_failure_once`, that refuses any change of a recorded
failure with SQLSTATE `23514`. A node's `suspend-failure` report fills them
once; nothing changes state, holds or reservations. It changes no existing
row, column, constraint or trigger. An older control plane cannot start
against the upgraded database. It was proposed as `0086` and renumbered
after #821 took that number.

Migration `0088` (session record retention, register BRW-05,
[session record retention](../session-record-retention.md)) adds the table
`session_record_tombstones`, the nullable column `file_transfers.ended_at` and
nine indexes for live counts and the prune walk. On `terminal_sessions`,
`desktop_sessions`, `file_transfers` and `preview_routes` it adds an insert and
key-update trigger, `<surface>_tombstoned`, that refuses a pruned record's ID
or request key (SQLSTATE `23505`, constraint `session_record_tombstoned`), and
a deferred delete trigger, `<surface>_tombstone_required`, that refuses at
commit the removal of a row that is live, ended less than 24 hours ago, or has
no matching tombstone (SQLSTATE `23514`, constraint
`session_record_tombstone_required`). On `preview_routes` the insert trigger
and a `BEFORE DELETE` trigger, `preview_route_host_release`, take a per-host
advisory lock, so a create racing a prune of its host waits and is refused.
Tombstones refuse `UPDATE`, `DELETE` and `TRUNCATE` (constraint
`session_record_tombstone_immutable`). The migration
rewrites no row; rows that ended before it keep a NULL `ended_at` and age from
their expiry. The upgraded control plane starts pruning on its first
maintenance pass, 30 days after each record ended unless
`session_record_retention_seconds` is set. An older control plane cannot start
against the upgraded database. It was proposed as `0087` and renumbered after
#850 took that number.

Migration `0089` (typed terminal failure of a publication restore, register
[SNP-56](../security/findings-register.md#snp-56) (a)) adds the table
`publication_restore_failures`: per unstarted publication restore, the last
reported failure class (the closed SNP-56 (b) set), the last attempt ID, the
report count and the consecutive `integrity_mismatch`/`store_missing` count
(0 to 5), and once terminal the class, time and the abort operation it
requested. A `BEFORE UPDATE` row trigger,
`publication_restore_terminal_failure_once`, refuses any change of a terminal
row and of a row's identity or first report (SQLSTATE `23514`). It changes no
existing table, row, constraint or trigger. An older control plane cannot
start against the upgraded database. A node agent without this change sends
no reports, so its restores behave as before (held until an operator abort);
a new node agent against an older control plane gets 404 for its reports and
drops them. Upgrade the control plane first.

Migration `0090` (node revoke checkpoint holds, register CKP-104,
[checkpoint holds block the revoke](nodes.md#checkpoint-holds-block-the-revoke))
adds the table `node_revoke_checkpoint_holds`, one row per node revoked while it
still held checkpoint storage (basis `accepted` or `compromised`, administrator,
time and the counts by kind). A `BEFORE INSERT OR UPDATE OR DELETE` row trigger
and a `BEFORE TRUNCATE` statement trigger, both
`guard_node_revoke_checkpoint_holds()`, accept a row only while its node is
revoked in the same transaction and refuse any change, deletion or truncation
(SQLSTATE `23514`). It writes and rewrites no row. The upgraded control plane
refuses `node-revoke` of a node that still holds checkpoint storage unless the
administrator passes `--accept-checkpoint-hold-leak` or the reason is
`compromised`; a script that revokes nodes through `POST /v1/nodes/{id}/revoke`
must handle `409 checkpoint_holds_remain` and the `200` answer of an accepted
leak. An older control plane cannot start against the upgraded database.

Migration `0091` (read-only probe of a failed checkpoint suspend, register
CKP-105 follow-up slice S2,
[post-Pause recovery](../design/checkpoint-post-pause-recovery.md)) adds the
checkpoint state `suspend_recovery_required` to the `machine_checkpoints`
state CHECK and to the unique `machine_checkpoint_active` index (it is
rebuilt), two nullable `jsonb` columns of at most 65,536 bytes,
`suspend_probe` and `suspend_observation`, three CHECKs (a probe needs a
recorded suspend failure, an observation needs a probe, and the held state
needs a held observation class) and a `BEFORE UPDATE` row trigger,
`checkpoint_suspend_observation_guard`, that refuses clearing either column,
any change of a held observation or its probe, and any change of an
observation once the checkpoint left `suspending` (SQLSTATE `23514`). It
rewrites no row. An older control plane cannot start against the upgraded
database. Upgrade the control plane before the node agents: a node advertises
the heartbeat capability `checkpoint_suspend_recovery` and the control plane
issues a probe only to such a node; an older control plane answers the new
node routes 404 and the node drops them. The helper route
`checkpoints/suspend-recovery-probe` is new: an older helper answers 404 and
the node logs `helper_unavailable`; nothing changes on the host either way.
It was proposed as `0089` and renumbered after #963 took that number, then
to `0091` after #957 took `0090`.

Migration `0092` (database role split for the audit log, register
[SEC-07](../security/findings-register.md#sec-07), design question Q12,
[audit log](audit.md#database-role-split)) revokes every privilege `PUBLIC`
holds on `audit_events` and `audit_chain_head`. PostgreSQL grants `PUBLIC`
nothing on a new table, so it changes nothing unless an operator added such a
grant by hand. It also pins the `search_path` of the three audit trigger
functions to the migration's schema followed by `pg_temp`, so that a
temporary table named `audit_events` cannot answer their checks. It grants
nothing to a named role and rewrites no row. An older
control plane cannot start against the upgraded database. The role split
itself is configuration, not a migration: an existing installation keeps
running as one role, and every start logs `audit_role_split: off:` until the
two keys are set (see
[moving an existing installation to the split](audit.md#moving-an-existing-installation-to-the-split)).
An older release refuses those keys as unknown fields; remove them before a
rollback.

CKP-105 follow-up slice S3 (host abort of a failed suspend,
[post-Pause recovery](../design/checkpoint-post-pause-recovery.md) §10.3)
adds the helper routes `checkpoints/suspend-abort` and
`checkpoints/suspend-abort-lookup`, the grant scope
`linux_checkpoint_suspend_abort`, and two helper journal records beside a
retained suspend intent, `<suspend>.suspend-abort-intent.json` and
`<suspend>.suspend-aborted.json`. No migration and no control-plane change:
only an S4 control plane with `checkpoint_suspend_abort` on issues the command
(below), so otherwise an upgraded helper behaves as before. Downgrade: once a helper has
written either record, an older helper refuses that owner's checkpoint journal (it knows
neither name), and so does a reboot inventory older than slice S5a, which accepts the settled records.

Migration `0093` (checkpoint damage diagnosis, register
[CKP-10](../security/findings-register.md#ckp-10) slice S1,
[design §2.1](../design/checkpoint-damaged-recovery.md#21-read-only-damage-diagnosis))
adds two tables. `checkpoint_damage_probes` holds the one pending damage probe
challenge per checkpoint. `checkpoint_damage_diagnoses` records each accepted
diagnosis, append-only: a row-level guard refuses UPDATE and DELETE and a
statement-level guard refuses TRUNCATE (SQLSTATE `23514`). No existing table,
column or row changes. An older control plane cannot start against the
upgraded database. Upgrade the control plane before the node agents: an older
control plane answers the new node routes `/v1/nodes/checkpoints/damage-probe`
and `damage-observed` with 404, and the node logs `checkpoint_damage_probe`
`outcome=unsupported` and drops the diagnosis. The helper route
`checkpoints/damage-probe` is new: an older helper answers 404 and the node
logs `helper_unavailable`. A diagnosis changes nothing on the host or in the
control plane's holds either way. The new configuration key
`checkpoint_damage` is optional ([checkpoint damage](checkpoint-damage.md)); an
older release refuses it as an unknown field, so remove it before a rollback.

Migration `0094` (R4 residue disposal, register
[CKP-105](../security/findings-register.md#ckp-105) follow-up slice S5b,
[post-Pause recovery](../design/checkpoint-post-pause-recovery.md) §10.5)
adds the table `checkpoint_suspend_residue_disposals` (one platform-operator
disposal per checkpoint, its command and, once delivered, the helper's
receipt; a row guard refuses UPDATE of anything but the first receipt and
DELETE, a statement guard refuses TRUNCATE) and the terminal checkpoint state
`suspend_disposed`, which stays in `machine_checkpoint_active`. No existing
column or row changes. An older control plane cannot start against the
upgraded database. Upgrade the control plane, then the node agents and
helpers together: the control plane admits a disposal only for a node that
advertises `checkpoint_suspend_residue_disposal`, which a node agent of this
release does when its helper socket is configured. The helper gains the
routes `checkpoints/suspend-residue-dispose` and
`checkpoints/suspend-residue-dispose-lookup`, the grant scope
`linux_checkpoint_suspend_residue_disposal` and two journal records beside a
retained suspend intent, `<suspend>.suspend-dispose-intent.json` and
`<suspend>.suspend-failed.json`; the R4 probe now also names the jail outputs
of a lost owner. Downgrade: once a helper has written either record, an older
helper, reboot inventory or drain verifier refuses that owner's journal (they
know neither name). The node agent's delivery journal is the new directory
`checkpoint-suspend-disposals/` under its state directory. An `owner_lost` observation that an older (S2) helper recorded names no jail outputs; if the lost owner's jail outputs are still on disk, the disposal of that checkpoint refuses `observation stale`, and a held observation is never probed again ([post-Pause recovery](../design/checkpoint-post-pause-recovery.md) §10.5).

Migration `0095` (control-plane abort of a failed checkpoint suspend,
register CKP-105 follow-up slice S4,
[post-Pause recovery](../design/checkpoint-post-pause-recovery.md) §10.6,
[failed suspend abort](checkpoint-suspend-abort.md)) adds the checkpoint states
`suspend_aborting` and `suspend_aborted` to the `machine_checkpoints` state
CHECK and `suspend_aborting` to the unique `machine_checkpoint_active` index
(it is rebuilt), five nullable columns (`suspend_abort_operation_id`, unique
and referencing `operations`; `suspend_abort_command` and
`suspend_abort_receipt`, `jsonb` objects of at most 65,536 bytes;
`suspend_abort_refusal` of a fixed set; `suspend_abort_refused_at`), seven
CHECKs (among them: the command embeds the recorded observation exactly, the
aborting state has a command and no outcome, the aborted state has its
receipt), a replaced `machine_checkpoint_suspend_recovery_required` CHECK that
also admits a refused abort, and a `BEFORE UPDATE` row trigger,
`checkpoint_suspend_abort_guard`, that refuses any change of a recorded
command, receipt or refusal, reopening a settled abort, admitting an abort
from any state but `suspending`, and leaving `suspend_aborting` except by its
receipt or refusal (SQLSTATE `23514`). It rewrites no row. An older control
plane cannot start against the upgraded database. The abort itself stays off
until `checkpoint_suspend_abort` is set (it must stay off outside a lab until
the S0(a) real-Firecracker check has run). Upgrade the control plane before
the node agents: a node advertises `checkpoint_suspend_abort` and the control
plane admits and hands out an abort only for such a node; an older node agent
never sees one. An older release refuses the `checkpoint_suspend_abort` key as
an unknown field; remove it before a rollback.

Migration `0096` (checkpoint damage fence, register
[CKP-10](../security/findings-register.md#ckp-10) slice S2,
[design §2.2](../design/checkpoint-damaged-recovery.md#22-damage-fence-the-abort-equivalent))
adds the checkpoint states `damage_fencing` and `damage_fenced` to the
`machine_checkpoints` state CHECK and to the unique `machine_checkpoint_active` index
(rebuilt; every state of `0094` and `0095` is kept), the machine observed states `checkpoint_damaged`, `checkpoint_lost` and
`awaiting_operator_disposal`, the outbox event type `machine.checkpoint_damaged`, the
maintenance transition source `checkpoint_damage`, and the table
`checkpoint_damage_fences`: one fence per checkpoint, its command immutable, its
receipt and its tenant delete each written once, no DELETE or TRUNCATE (SQLSTATE
`23514`), with the machine reboot fence trigger. It rewrites no row. An older control
plane cannot start against the upgraded database. The decided `checkpoint_damage`
periods are now floors: a configuration that shortened one of them (other than the plan
expiry) is refused at start; remove or raise it before upgrading. Upgrade the control
plane before the node agents: an older control plane answers the new node routes
`/v1/nodes/checkpoints/damage-fence-next`, `-authorize` and `-complete` with 404 and the
node does nothing. The helper routes `checkpoints/damage-fence` and
`damage-fence-lookup` are new; an older helper answers 404, the fence stays pending and
nothing changes. A helper of an older release refuses an owner whose
`persistent-checkpoints/` holds a `.damage-fenced.json` record (fail closed), so do not
roll a helper back past S2 while a fence exists ([checkpoint damage](checkpoint-damage.md)).

Migration `0098` (reboot registration and collection of a checkpoint-deleted
owner, register CKP-102 and CKP-118,
[design](../design/reboot-checkpoint-deleted-owner.md) §10) adds the nullable
column `machine_reboot_collections.checkpoint_cleanup_operation_id`
(unique, referencing `machine_checkpoints(cleanup_operation_id)`), widens the
one-authority check to four columns and adds the insert trigger
`reboot_checkpoint_deleted_collection_authority`: such a row is admitted only
for the completed checkpoint delete of a deleted, released, never fenced
machine with no machine delete, ordinary cleanup, cold recovery or unreleased
checkpoint hold. Once a checkpoint delete completed, its anchor row, every
checkpoint row it pinned and their released holds are retained history: an
`UPDATE` of the bound columns or a `DELETE` fails with SQLSTATE `23514` and
constraint `machine_checkpoint_cleanup_history` (rows) or
`machine_checkpoint_cleanup_release_history` (holds), and a `TRUNCATE` of
`machine_checkpoints` or `machine_checkpoint_reservations` with
`retained_history_truncate`. No product path writes those rows after the
completion. The deleted-owner collection trigger of 0086 is replaced to also
admit a released `suspend_disposed` checkpoint (CKP-118). It rewrites no row.
An older control plane cannot start against the upgraded database. Upgrade the
control plane before the helper: an older control plane refuses the
checkpoint-deleted owner through the cleaned-owner rule, and an older helper
refuses `checkpoint-deletions` by name (`checkpoint_cleanup_history`). As for a
machine delete, complete every pending checkpoint delete before registering a
root (`checkpoint_deletion_pending` otherwise).

Since CKP-06 D2 a deleted owner that also holds `guest-files` or
`exec-retirement` registers too. No migration and no wire change. Upgrade the
control plane first: a D1 control plane accepts such an owner without binding
its exec retirement row to the host state. An older helper still refuses the
families beside a delete (`deleted_owner_history`). A deleted machine with a
`machine_files` row that is pending or unknown, or an open file transfer,
refuses `deleted_owner_file_outcome`, as such a machine was already refused
before.

Since OPS-05 K3 and K5 (owner decisions of 2026-12-05,
[decisions brief](../decisions-brief.md) K3 and K5 Q5a), two operator
commands changed. No migration and no wire change.

- `control-plane-recovery restore --mode fenced` requires
  `--source-execution-key retained|compromised`. It had defaulted to
  `retained`. A fenced restore without it, or with any other value, now
  refuses before it opens a publication backend or reads the backup, with
  `fenced restore requires --source-execution-key: retained (…) or
  compromised (…)`. Takeover still refuses the flag. **A script that runs a
  fenced restore without the flag now fails;** add
  `--source-execution-key retained` when the source execution key is not
  known to be compromised, and `compromised` when it may be
  ([disaster recovery](../runbooks/disaster-recovery.md)). In this repository:
  `scripts/lab/control_plane_dr_drill_inner.sh` and
  `scripts/lab/ops36_node_ca_drill.sh` pass `retained` now. The LW12a payload
  `scripts/lab/lw12_dr/lw12-dr-restore.sh` is pinned
  ([pins](../runbooks/control-plane-dr-drill.md#pins-of-the-lw12a-payloads))
  and passes `retained` too since it was re-pinned (gap G-DR4, closed). The
  pinned M5 records are historical and are not run again.
- `shapebox node-ca-init` makes a node CA valid **three years** (it was one).
  `--validity-years 1|2|3` chooses another length; any other value refuses
  before the directory is created. A fenced restore's fresh node CA and the
  Compose initializer's CA are three years too. **An existing CA keeps its own
  date:** nothing rewrites `ca.pem` or `ca-key.pem`, `node-ca-init` still
  refuses an existing directory, and the 60-day and 14-day expiry alerts
  ([alerts](../runbooks/alerts.md#shapeboxnodecaexpiring)) are unchanged.
  An installation made before this change still reaches its one-year expiry
  and needs the [node CA replacement](../runbooks/node-ca-replacement.md)
  before it; the replacement's new CA then lasts three years.

## Rollback limits

- Scheduled control-plane backup with `custody_identity_file`
  ([key bundle check](../runbooks/control-plane-backup-schedule.md#key-bundle-check)):
  an older release refuses the schedule configuration, so every run takes no
  backup. Remove the field before you roll the control-plane host back.
- Node services: no rollback or uninstall command. A failed apply keeps its
  intent and every owned file ([install](install.md#what-apply-does)).
- Managed IPv4 forwarding is the only installer change with an explicit
  rollback: `shapebox node network-recover`, same boot only
  ([uninstall](uninstall.md#managed-ipv4-forwarding)).
- Helpers with qualification history retention
  ([design](../qualification-history-retention.md#compatibility)): a prune
  interrupted by a process death, power loss or I/O error can leave a lone lane
  receipt or a partly removed released pool claim. A cancelled renewal does not
  leave either. A helper without retention refuses both: its qualification lane
  blocks and its network pool reader fails for every allocation. Before a node
  runs an older helper again (by any path, including a checkpoint transition),
  let one qualification renewal finish under the newer helper; that renewal
  completes the prune. In the helper's service journal, a
  `qualification_retention_incomplete` event with `"prune":"history"` after
  the last renewal means the prune has not completed yet.
- Node agents with qualification history retention: an older agent run again
  on the same state reads the pruned history without trouble (it only counts
  entries), but it refuses its archive again at 1,024 records. A staged
  `.staging-*` file a crash left counts as one entry for it.
- **Tenant network pool retention is one-way for reboot registration**
  ([design](../tenant-network-pool-retention.md#5-upgrade-and-downgrade)).
  From this release, each qualification renewal relocates dead tenant
  allocations out of the shared pool (`persistent-network`) into owner
  tombstones (`fleet/<owner>/persistent-network-released/<id>.json`). Nothing
  changes until the first prune. After any prune, an older helper:
  - runs normally (after a completed prune the pool holds only complete sets,
    and live sessions never read tombstones);
  - **refuses reboot registration** of that root: its inventory refuses the
    `persistent-network-released` family and a restricted prepared ownership
    without a pool record. Registration then needs this release again;
  - after an *interrupted* prune (a process death, power loss or I/O error
    left a released record with some of its earlier records removed), refuses
    every pool read, tenant and qualification alike, so the node blocks. Let
    one qualification renewal finish under the newer helper first; it
    resumes the prune. A `qualification_retention_incomplete` event with
    `"prune":"tenant_network"` after the last renewal means a prune has not
    completed yet;
  - passes the service-install drain verifier (it ignores the tombstones).

  Do not roll a node that may need reboot registration back below this
  release. A `qualification_retention_pool_occupancy` event in the helper's
  journal means the pool held at least 768 of its 1,024 allocations after a
  renewal: launches are outpacing the 24-hour keep floor.
- **Deleted-owner collection (CKP-06 D1).** An older helper refuses a version
  2 collection command without `cleaned_owner`. So a deleted-owner collection
  whose intent or quarantine the newer helper already published cannot be
  resumed by the older one, and the root stays fenced until the newer helper
  returns. An older control plane decodes a stored deleted-owner command
  without `deleted_owner`, so the command hash no longer matches and its
  grants and completion are refused. Such a collection stalls, closed, until
  the control plane is upgraded again.
- **Checkpoint-deleted-owner collection (CKP-102 CD2).** The same holds for
  the `checkpoint_deleted_owner` variant: an older helper refuses it, and an
  older control plane cannot hash a stored command that carries it.
- **Preflight digest version 2 (one-time break for helper transitions).** A
  helper with the self-relative preflight digest
  ([design](../m5-transition-preflight-digest.md#6-the-implemented-contract-b))
  records `preflight_policy_sha256` with preimage version 2. No version 2
  digest equals a version 1 digest, even for byte-identical `preflight.json` on
  the same host and boot. Every helper upgrade already changes the node
  generation (its `HelperSHA256`), so ordinary readiness and requalification are
  unchanged. The break shows only where a generation of the old helper is
  compared with one of the new helper and the helper digest is the allowed
  difference:
  - **RAM/device checkpoints retained across the upgrade.** A checkpoint
    transition from a version 1 source capture to a version 2 target is refused
    at I.2 (helper 409, `helper probe rejected`), I.3 and the launch check,
    because the transition diff requires the digest to be equal. The upgrade to
    the first version 2 helper therefore cannot carry a suspended machine:
    resume or delete it on the old helper first
    ([Suspended RAM checkpoints](#suspended-ram-checkpoints-restrict-host-changes)).
    Transitions between two version 2 helpers are not affected.
  - Version 3 reboot generation sets (design only) that mix a version 1 and a
    version 2 generation are `divergent` for the same reason.
  - Nothing is rewritten. Qualification captures, acceptances, CP
    `node_qualifications` rows and checkpoint ownership/retirement receipts keep
    their recorded values as history; ownership and receipts bind generation
    hashes, which a helper change replaces anyway.
  - Rolling back to a version 1 helper is the same break in reverse.
- **Allow-probe retry records and the opt-in** (the release after REV_S3,
  [design](../renewal-smoke-probe-retry.md) §4.5). Every older strict reader
  refuses a receipt that carries `network.allow_retry`, and a REV_S3 helper
  refuses an opted-in smoke profile:
  - an older helper does not start with the opted-in profile (strict
    `LoadProfile`), so a checkpoint transition to an older target stops at
    the target helper start. The handoff never changes `smoke-profile.json`,
    so clear the opt-in only by a fresh installation;
  - an older helper refuses a retried receipt in its lane journal
    (`scanJournal`), so the lane blocks, and it refuses provenance sidecars
    and reboot-retirement records that embed one;
  - an older node agent refuses `identity.json` that retains a retried
    receipt (`invalid node state` at `Open`); node rollback is not supported
    anyway (fresh install only);
  - an older control plane refuses the result, the provenance authorization
    and the restart path's re-read of such a receipt, which is why it is
    upgraded first.
- **Failed IPv6 probes.** A failed `ipv6-deny` check can write
  `network.ipv6_observation` even with allow-probe retries disabled.
  Strict readers predating that field, including REV_S3, reject receipts
  that contain it. Use `node-agent smoke-inspect` from the helper's revision
  to [inspect the retained failure](nodes.md#qualification-awaiting-explicit-recovery).
  The value `incomplete` means the measurement did not finish. With
  `unverified`, the measurement completed but did not establish denial.
  An absent field leaves that distinction unknown. Neither value identifies
  the cause. Preserve the original receipt.
- **Fleet route retention, release N (readers and root history budget).**
  This helper reads retired fleet routes
  (`fleet/<owner>/retired-routes/<op>.json`,
  [design](../fleet-route-retention.md#6-upgrade-and-downgrade)) and retires
  none, so rolling it back changes nothing on disk. It adds one admission
  refusal: a new launch (start, restart, warm or transition resume, cold
  recovery, snapshot restore, publication import) is refused as busy once the
  helper root holds 14,745 entries (90% of the reboot inventory's 16,384),
  before a reboot registration of the root would fail. Replays of existing
  operations and transition repairs are not refused.
  **Order for the next release, which retires routes:** upgrade the control
  plane to a release with this graph validator first. An older control plane
  refuses a registration whose graph has a retired route node. Rolling a node
  back past this release after any route was retired breaks reboot
  registration of its root (the older inventory refuses `retired-routes`), and
  the older start and restart writers no longer see retired operations.
- Control plane: see above. A restore, not a rollback.
- Releases: an older signed release still verifies if you name it explicitly.
  Nothing prevents you from installing it fresh, and nothing makes it safe
  against a newer schema.


## Runtime event age index (0101)

The index applies to runtime observations in the outbox. The migration
builds it even when pruning is disabled. A normal build blocks writers
and shares the migration time limit. Above one million estimated outbox
rows, plan a concurrent prebuild before the upgrade. This is an advisory
threshold. Smaller tables on busy hosts can also need a prebuild.
Use the migration owner and the target schema outside a transaction.

```sql
CREATE INDEX CONCURRENTLY outbox_runtime_age ON outbox_events(created_at) WHERE event_type = 'machine.runtime_observed';
```

Rerun `upgrade-check` and verify the prebuilt index. If a failed build
left an invalid index, inspect it and its dependencies before arranging a
repair. A different definition under the same name blocks the migration.
Keep pruning disabled during rollout. Reverting to an earlier control plane
requires the pre-upgrade backup and configuration. See the
[retention design](../design/outbox-retention.md#43-opt-in-prune-of-runtime-events-o3).

## Publication key ID reports (0103)

[Migration 0103](../../migrations/0103_publication_access_key_id.sql) adds
nullable `access_key_id_sha256` to `snapshot_publication_collector_reports`.
Existing reports keep their destination, role and timestamp. The new column
starts as `NULL`. A digest requires a destination and a credential role.
This change applies even if reporting stays off.

**Compatibility order.** These constraints apply to a fresh installation
or a migration rehearsal. [Node service upgrades](#node-services) remain
unsupported.

1. For an existing database, run the newer release's read-only
   [upgrade check](#control-plane). Before applying 0103, take and verify
   a [backup](backup-restore.md) with the release matching the current
   database. Retain that release and its configuration for recovery.
   A schema 102 control plane refuses a database that has applied 0103.
2. Use the new control plane and matching `control-plane-recovery`,
   including for scheduled backups. With the [database role split](#control-plane),
   run the new release's `shapebox db migrate --config FILE` as the account
   that owns `migration_database_url_file` before starting the control
   plane. After migration, confirm that `upgrade-check` shows no pending
   migrations.
3. Keep `report_access_key_id_sha256` **absent** from a publication backend
   file until every reader of that file understands the option. Older
   readers reject the field even when set to `false`. This includes the
   installer, agent and any recovery tool using that file. Keep a compatible
   backend file for restoring older backups.
4. Only enable reporting on a new agent paired with a control plane that
   accepts `access_key_id_sha256` on paged `collection-next` requests.
   Older control planes reject that field. Use a named `publisher` or
   `collector` role. For managed nodes the backend is pinned in the
   installation plan. Replaying a plan cannot enable the option.

Older agents can continue polling the new control plane without the digest.
An accepted report that omits it immediately clears any previous digest
for that node. The [administrator's holder list](publications.md#credential-holders)
shows the latest reported evidence. The digest alone cannot establish
[provider rotation](publications.md#credential-rotation-report) or change
collector eligibility.

## Fleet workspace compatibility

For fleet installations the same preflight then compares the selected
workspace with the requested base profile and retained runtime identities.
A stopped machine can still have a route tied to its original image hashes
and runtime UID/GID allocation. For a profile change, preserve the old
workspace, verify it independently and use a separately reviewed clean
workspace. The [local rehearsal](../reports/m1-fleet-preflight-2026-12-14.md)
covers the selected workspace only. An install replay uses its own checks.

## Customer preview reservations (0104)

[Migration 0104](../../migrations/0104_preview_customer_reservations.sql)
adds two empty tables for customer site claims and reservation history.
It leaves existing preview routes and retired hosts alone. Standalone
installations need no customer domain or extra listener. This migration
does not enable customer routing.

1. Run the target release's [upgrade check](#control-plane). A release
   containing this migration needs `cp_min_schema_version` of at least
   104 in its signed compatibility record.
2. Before upgrading a schema 103 installation, take and verify a backup
   with the matching schema 103 tool. Retain the old release and recovery
   tool. Complete the [role split](audit.md#database-role-split) migration
   as the owner before starting a split-role control plane. The runtime
   role gets only SELECT and INSERT on both new tables.
3. Verify the migration ledger and runtime grants. Check that the existing
   dashboard and single preview base still work with customer routing off.
   Keep the [customer binding lifecycle](../design/customer-preview-domains.md)
   disabled until all gateways and restore procedures enforce it.

A schema 103 control plane refuses a database at 104. To roll back, restore
the verified pre-upgrade backup into a fresh matching installation. Keep
traffic fenced until every claim and revocation since that backup is
reconciled. Never clear a reservation to make an older binary start.

## Customer preview proofs (0105)

[Migration 0105](../../migrations/0105_preview_customer_proofs.sql)
retains challenge commitments and proof receipts for the
[existing reservations](#customer-preview-reservations-0104).
It creates no proofs for older reservations. The control plane still
has no public customer binding endpoint. No DNS configuration is needed
for an upgrade.

Use the [control plane procedure](#control-plane) with a signed release
that declares `cp_min_schema_version` of at least 105. Before upgrading,
take and verify a backup using the installed release. Keep its matching
recovery tool. With separate database roles, migrate as owner before
starting the runtime. Check that the runtime can only read and append to
the new tables. A schema 104 binary refuses the upgraded ledger.

For rollback, restore the verified pre-upgrade backup into a fresh matching
installation. Keep preview traffic fenced during reconciliation. A backup
can predate a successful proof or a later withdrawal. Never authorize a
domain from a restored receipt or reuse a restored pending challenge.

## Customer preview assignments (0106)

[Migration 0106](../../migrations/0106_preview_customer_assignment.sql)
adds a nullable assignment hash to the immutable reservation history.
Existing claims keep their names and generation. They have no hash.
Proof issuance and verification refuse any row without a hash, even
when a challenge from before the upgrade is still within its lifetime.
Obtain a fresh operator assignment and reserve a new generation before
requesting another challenge. Never backfill or delete old claims.

Use the [control plane procedure](#control-plane) with a signed release
declaring a minimum schema of at least 106. Verify the backup with the
matching release before upgrading. With separate roles, migrate as
owner and verify that the runtime can read and append reservations.
The migration requires no new grants. A schema 105 binary refuses the
new ledger. For rollback, restore the verified backup into a fresh
installation with its matching recovery tool. Keep previews fenced
until independent reconciliation of claims, proofs and withdrawals.

## Customer preview withdrawals (0107)

[Migration 0107](../../migrations/0107_preview_customer_withdrawals.sql)
records withdrawal of proof authority for a single binding. It starts
empty and preserves all reservations, challenges and receipts. An empty
ledger cannot establish that an operator still approves an assignment.

Use the [control plane procedure](#control-plane) with a signed release
declaring a minimum schema of at least 107. Verify a backup with the
installed release before migrating. With separate database roles,
migrate as owner and check the runtime has only SELECT and INSERT on
the new table. A schema 106 binary refuses the upgraded ledger.

For rollback, restore the verified backup into a fresh matching
installation. Reconcile withdrawals independently before admitting
traffic. A restored receipt can predate a withdrawal. Preserve both
records and require a new generation with fresh proof.

## Customer preview route bindings (0108)

[Migration 0108](../../migrations/0108_preview_customer_route.sql)
adds a nullable reservation ID to each preview route. Existing routes
retain NULL even if their host matches a customer domain. The binding
is fixed on insert. Keep customer routing disabled during upgrade.

Use the [control plane procedure](#control-plane) with a signed release
declaring a minimum schema of at least 108. Verify a backup before
migration. Migrate as owner and verify the existing runtime grants.
The migration requires no additional runtime privileges. Check that
existing shared previews still work and that a customer route cannot
receive a shared preview ticket.

A schema 107 binary refuses the upgraded ledger. For rollback, restore
the verified backup into a fresh matching installation. Reconcile
withdrawals and invalidated generations with the independent operator
records before considering new assignments. Never repoint a restored
route to a later generation.

## Inventory freshness (0109)

[Migration 0109](../../migrations/0109_inventory_freshness.sql) replaces
the node and runtime inventory views in place. A heartbeat must be no
later than the database clock and less than two minutes old. Running
observations also expire after two minutes and allow up to five seconds
of host clock skew. Stopped and deleted records retain their existing
semantics. The migration leaves stored observations and receipts intact.

Follow the [control plane procedure](#control-plane) with a signed release
declaring a minimum schema of at least 109. Verify a backup, migrate as
owner and verify the existing runtime grants. No new grants are required.
If a node loses readiness, check database time and wait for a fresh
heartbeat before retrying qualification. A future heartbeat alone cannot
prove a running machine stopped or release its reservation.

A schema 108 binary refuses the upgraded ledger. Roll back by restoring
the verified backup into a fresh matching installation. Reconcile live
node state before resuming placement.

## Upgrade heartbeat observation (0110)

[Migration 0110](../../migrations/0110_upgrade_heartbeat.sql) adds one
nullable 49-byte field per node for the first heartbeat during a service
upgrade. Existing nodes start with no observation. This field cannot
qualify a node or establish upgrade completion. Installed service upgrades
remain unsupported.

Follow the [control plane procedure](#control-plane) with a signed release
declaring a minimum schema of at least 110. Verify a backup and stop
control plane writers before migrating as owner. Allow time for the
exclusive lock and constraint scan on the nodes table. Verify existing
runtime grants after migration. No additional grants are required.

A schema 109 binary refuses the upgraded ledger. Restore the verified
backup into a fresh matching installation for rollback. Reconcile node
state before resuming placement. Never use a restored observation as
confirmation of a live attempt.

### Attach the control-plane observer for a rehearsal

On Linux or macOS a trusted supervisor can launch the control plane
with `--upgrade-observer-fd=3`. Give the child one end of a new unnamed
Unix stream socket pair at descriptor 3. Keep the other end exclusively
in the supervisor. Close duplicate descriptors immediately. Never hand
either endpoint to the installer, operator client or node. The option
requires dashboard TLS, enrollment authority and an execution signer.
It is unavailable in historical recovery.

After administrator login, independently review the actor and exact
login event, issuer head, installation state and direction. For rollback
also review the prior journal and intent. Use
[SendUpgradeObservation](../../internal/httpapi/upgrade_observer.go)
with the original deadlines and a context covering the full observation.
Wait for the receipt before starting coordination. Keep measuring
through confirmation. Cancel and close on any gap, including an aborted
start. The control plane accepts one frame per inherited stream.
A lost receipt requires reconciliation. Never resend the frame.

This interface requires a trusted launcher and independent measurement
source. A socket alone cannot verify the host or establish custody.

### Coordinate a supervised upgrade rehearsal

This command is for controlled rehearsals on a separate Linux or macOS
operator host. Installed service upgrades remain unsupported. Keep the
administrator profile and the client keys on the operator host. Use the
existing administrator login and complete the required step-up. The
control plane must have a reviewer bound to that session and attempt.
Never use a registration or trust settings supplied by the installer.

```sh
shapebox user upgrade-coordinate --origin "$ORIGIN" --state-dir "$PROFILE" \
  --review-dir "$REVIEW" --review-sha256 "$APPROVED_SHA256"
```

Use the same HTTPS origin and optional `--ca-file` as the existing
profile. Supply clean absolute directory paths without symlinks. Get
the lowercase SHA-256 digest of the exact reviewed document through an
independent channel. A digest computed only from the incoming directory
does not establish approval.

Prepare a private directory owned by the operator with mode 0700.
All input files must be owned by that user, have mode 0600 and have
only one link. The operator reads fixed names relative to that directory.

| Entry | Contents |
| --- | --- |
| `review.json` | Exact Go JSON encoding of [UpgradeReview](../../internal/userclient/upgrade_review.go), at most 256 KiB with no trailing newline |
| `installer.key` | Operator client key for the installer connection |
| `observer.key`, `custodian.key` | Separate client keys for rollback only |
| `confirmation.key` | Version 2 only. Operator server key for the witness connection |
| `confirmation-custody.key` | Version 2 only. Separate client key for read-only access to the custodian |
| `archive/` | Private 0700 directory for rollback only. Preserve existing records and use a fresh attempt with no prior confirmation for this plan |

Version 1 uses the fields `version`, `origin`, `registration` and
`installer`, followed by `observer` and `custodian` for rollback.
The [registration](../../internal/upgradegrant/coordination.go) selects
one direction. Each peer specifies an `address` with port, `server_name`,
`ca` containing one trusted CA certificate, `certificate` containing one
operator client certificate and `peer_sha256` containing the lowercase
SHA-256 of the server leaf DER. Use distinct identities. Each key must
match its certificate. Use standard PEM encoding with a final newline,
PKCS #8 for the private keys and at most 64 KiB per key.

For integrated witness readback, use version 2 for rollback. Append
`confirmation` and `confirmation_custody` in that order after the version 1
rollback fields. The latter is a client endpoint. Provision a separate
read-only custodian listener for the same operator pin directory, node
and plan. The former is a server endpoint on the operator host.

- Set `confirmation.address` to a canonical local IP and nonzero TCP
  port reachable by the witness. Restrict access to the witness. The
  command does not change firewall rules. Names, wildcard addresses,
  scoped IPv6 addresses and dynamic port allocation are refused.
- Set `confirmation.server_name` to the empty string. Supply the witness
  client CA in `ca`, the operator server leaf in `certificate` and the
  witness client leaf digest in `peer_sha256`. Give the witness the
  matching server name, CA and server pin independently.
- Keep the command running after the installer receives its reply.
  Within the original deadline, the witness must request one
  [independent read](../design/upgrade-report.md#reading-a-committed-rollback-confirmation)
  with its reviewed registration. The operator rechecks administrator
  status and verifies custody on both sides of the archive read.
  A failure here can occur after the control plane consumed the heartbeat.
  Reconcile the original attempt before taking further action.

Version 1 does not serve this additional connection. Forward reviews
use version 1. The command has a three-minute upper bound. Rollback requires
[observer readiness](../design/upgrade-report.md#observer-readiness-before-installer-contact)
and three independent restart samples. A successful command prints
`{"upgrade_coordination":"completed"}`. This confirms the exchange only.
Verify the installer receipt and service state separately. After an
interruption or lost reply, preserve the archive, check the control
plane audit events and reconcile the attempt before taking further
action. Never automatically repeat a registration.

## Publication restore history (0111)

[Migration 0111](../../migrations/0111_publication_restore_history.sql)
indexes both active and released imports by project, creation time and
operation ID. It preserves all history. The normal build blocks writers
and shares the 30 second migration limit. At one million estimated rows
or on a busy installation, plan a concurrent prebuild with the migration
owner in the target schema outside a transaction.

```sql
CREATE INDEX CONCURRENTLY publication_restore_history ON publication_restore_references(project_id, created_at, operation_id);
```

Rerun `upgrade-check` before applying the migration. A conflicting or
invalid index blocks the upgrade. Inspect its definition and dependencies
before repair. The history index requires schema 111. Verify
a pre-upgrade backup before rollout. The previous binary refuses a ledger
containing 0111. Rollback requires the previous database and configuration.

## Publication restore attempts (0112)

[Migration 0112](../../migrations/0112_publication_restore_attempts.sql)
requires minimum schema 112 for releases using restore attempt history.
Stop new restores, drain pending failure reports and quiesce older writers.
Rehearse with a verified backup and representative data. The migration scans
the failure aggregates and inserts one indexed row per aggregate within the
30 second migration budget. Only the last attempt ID and class survive from
each old aggregate. Earlier IDs cannot be reconstructed, so replaying older
reports could count them again. Counts and terminal decisions stay intact.

Verify the backfill before admitting writers. New attempt IDs are unique
within a restore and history is immutable. The previous binary rejects 0112.
Rollback requires the matching pre-upgrade database and configuration.

## Checkpoint incident cordons (0113)

[Migration 0113](../../migrations/0113_checkpoint_incident_cordon.sql)
requires schema 113 for writers that bind an incident to its maintenance
transition. Quiesce checkpoint writers and verify a restorable backup
before rollout. Rehearse the table lock, foreign key and unique index on
representative fence history within the 30 second migration limit.
The previous binary rejects 0113. Rollback requires the matching database
backup and configuration.

Existing fences retain a null sequence. Never infer one from a timestamp,
requester or node name. Only a new D4 or D7 completion that moves an active
node to cordoned records a sequence. A later maintenance transition ends
that association for recovery purposes. No migration starts a machine,
lifts a cordon or releases a disk.

### Checkpoint damage recovery admission

Schema 114 adds five nullable fields to checkpoint damage fences. Stop
older writers and verify a restorable backup before applying 0114.
Rehearse the table lock, constraints and unique index against representative
history within the 30 second migration limit. A schema 113 binary rejects
0114. Roll back with the matching database backup, binary and configuration.

Existing records stay unchanged. A pending recovery keeps both disk
charges and compute reserved. Preserve the fence, source and checkpoint.
Do not clear fields, uncordon a node or retry with a different key to
resolve a pending operation. No installed recovery path is enabled.

### Checkpoint recovery authorization

Schema 115 adds a nullable first authorization time to the damage
fence and preserves existing requests. Stop older writers and verify
a restorable backup before migration. Rehearse the table lock and
check constraint scan within the 30 second migration limit. A schema
114 binary rejects 0115. Rollback requires the matching backup,
configuration and binary.

Never backfill an authorization from a request, fence or heartbeat.
An authorization can commit before the node receives a reply. Preserve
all holds until the outcome is independently established.

### Recovery startup receipt lookup

Upgrade the control plane before using the node-only
`/v1/nodes/checkpoints/damage-startup-receipt` lookup. An older
control plane returns 404. A pending recovery can return 409.
Preserve the local startup result and retry the exact lookup after
the upgrade or application. Neither response permits a second boot,
release of a reservation or removal of retained evidence.

### Recovery startup evidence submission

The control plane needs schema 116 and the authenticated
`/v1/nodes/checkpoints/damage-startup` route before evidence delivery.
Keep both `damage-startup-outbox` and `damage-startups` with the node
state during upgrades. A storage acknowledgement confirms historical
evidence only. If the receipt lookup still returns 409, preserve both
inventories and all reservations. Do not copy files between the
directories or repeat the boot.

### Lost recovery startup replies

Older control planes can return 404 on `damage-startup-next`. The
node skips discovery and continues retrying previously queued evidence.
The root helper must support both `damage-startup-lookup` and
`damage-startup-manage`. A helper restart loses the live session
required for this handoff. Preserve all records and disks and keep
the owner on hold. Never reissue a boot to recover a missing reply.

### Recovery preparation and authorization

Upgrade the control plane before using `damage-recovery-next` and
`damage-recovery-authorize`. A held operation may return only a cursor.
Missing routes, missing commands or expired grants permit no launch.
Preserve existing reservations and the damaged journal. No operator
action to enable recovery follows from installing these routes.

Recovery authorization now requires a fresh helper challenge for
each preparation and boot. Install matching control plane, node and
helper builds in that order. A missing challenge, rejected upgrade,
generation change or lost socket reply leaves recovery unresolved.
Keep the disks and journal intact. Do not retry a boot manually.
The socket transport alone does not enable recovery scheduling.

The Linux fleet now handles the dedicated recovery request. Existing
attempts can return a fresh observation of the original process. A
reservation alone cannot authorize boot. A partial target, lost process
handle after launch or damaged ownership journal requires a hold.
Installing the handler does not schedule a recovery or authorize disposal.

For a recovered checkpoint, the node must report shutdown under the
pending stop ID with the helper's exact stop timestamp. If an earlier
terminal report lacks matching evidence, keep the machine on hold and
preserve its records. Do not rewrite the report or release reservations
manually. A previously completed stop can still replay its receipt.
The startup sweep has no production schedule.

### Holds during checkpoint deletion

This control plane requires schema 118 even when inspection delivery
is disabled. Ordinary checkpoint delivery, cleanup authorization, first
completion and the administrator report all read the inspection table.
Stop older writers, verify a restorable backup and apply through migration
0118 before starting the new control plane. Migration 0117 creates the
inspection table. Migration 0118 preserves each existing inspection as
sample one and replaces the identity indexes with per-sample indexes.
Rehearse the table lock, index rebuild and trigger installation within
the 30 second migration limit. Verify the original challenges, digests
and observations against the backup before restarting writers.

A schema 117 binary refuses the upgraded ledger. Before rollback,
check for retained inspections with all writers stopped.

```sql
SELECT count(*) AS retained_inspections FROM checkpoint_cleanup_inspections;
```

If the query fails or returns a nonzero count, keep the installation
on hold. Preserve the upgraded database, node journals, reservations
and disks. Restoring a backup taken before an inspection would hide
the hold and could allow cleanup to resume. An expired inspection
still counts. A damaged ownership journal requires operator review.
Never delete records to permit rollback. A zero count clears only
this check. Follow the normal rollback procedure with the matching
backup, binary and configuration.
