# Control-plane disaster recovery: backup, fenced restore and recovery objectives

This runbook covers the supported operator path for backing up a whole
control-plane installation and restoring it into a **separate, fresh**
installation (M7-01). The tool is `control-plane-recovery`
(`cmd/control-plane-recovery`, library `internal/cprecovery`). It reuses the
consistency and verification approach of the
[retained-schema backup](retained-schema-backup.md): an exported
`REPEATABLE READ` snapshot shared with `pg_dump`, a payload-free inventory
(catalog definitions plus per-table row counts and SHA-256 over sorted
canonical row JSON) and comparison of that inventory after restore instead of
dump bytes.

The [original container drill](../reports/m7-disaster-recovery-local-drill-2026-11-17.md)
and [repeated managed-role runs](../reports/local-storage-recovery-2026-12-13.md#checked-database-role-and-repeated-measurements)
provide local evidence. Installed recovery remains open. See the
[owner decisions](../decisions-brief.md#storage-and-retention) for provider
selection and D-06. Measured local times do not set recovery targets.

## What a complete backup consists of

A control-plane backup has three parts that must be stored **separately**.
None of them may be committed to Git or pasted into tickets or logs; every
output the tool creates is `0600` (directories `0700`), is created
exclusively (never overwritten), and is refused under a group/world-writable
parent or anywhere inside a Git work tree.

| Part | Command | Contents | Sensitivity |
|---|---|---|---|
| Metadata backup directory | `backup` | `metadata.dump` (custom-format `pg_dump` of the application schema at the snapshot), `inventory.json`, `artifacts.json`, and `manifest.json` written last | Whole metadata database: tenant metadata, password hashes, token hashes. Store on encrypted, access-controlled storage |
| Wrapped key bundle | `export-keys` | Node enrollment CA certificate and key, execution-grant signing key, sealed with AES-256-GCM. Only a public header (key fingerprints, source origin, wrapping-key id) is readable. Needed only for a **takeover** restore; a fenced restore never opens it (OPS-05 K1) | Ciphertext; useless without the wrapping key |
| Wrapping key and object-store access | `generate-wrapping-key`; publication backend file and credentials | 32-byte random key; the publication destination identity and its credentials | Secret. Hold in separate custody from both of the above (D-04) |

`manifest.json` records only public identities: the node CA certificate
SHA-256 and expiry, the execution-signing public key, the exact migration
identities (version, name, checksum) and the source `external_origin`. A
missing `manifest.json` marks an incomplete attempt.

Verification checks table, row and sequence totals against the inventory
and compares excluded publication counts by state against the artifact
file. Duplicate JSON names, incorrect field casing and invalid UTF-8
invalidate recovery documents. Keep the original files intact on refusal.
Check the independently retained pin and select another verified copy
if necessary. A matching pin alone cannot resolve contradictory counts.

Scheduled retention treats a record with absent or null row counts,
sequence count, verification duration or encryption flag as foreign.
Startup requires explicit artifact reference, verification, logical MiB
and duration counts even for an empty set. Preserve explicit zeros.

`artifacts.json` lists every **restorable** remote publication: state
`verified` or `released`, a verified node result, an unreleased remote charge
and no cancellation. Each entry pins the manifest SHA-256 recorded by the
control plane, the source disk binding and the exact backend identity
(`backend_id` + configuration SHA-256). Publications excluded by state are
counted, not listed. The backup **references** object-store artifacts; it does
not copy them. Durability of the object store itself (replication, versioning,
retention) is outside this tool and is part of D-05.

A backup lists at most 100,000 restorable publications. Every reader of `artifacts.json`
(`verify-backup`, `restore`, the scheduled run and unseal) accepts the largest file that many
references can produce with the longest identifiers, about 141 MB, so any backup `backup`
completes can also be verified and restored ([OPS-40](../security/findings-register.md#ops-40));
at that size `verify-backup` and `restore` hold about 620 MiB of heap for it (1 GiB allocated,
measured), and `backup` as much again: it reads `artifacts.json` back with the same reader before
it writes `manifest.json`. More than 100,000 restorable publications fail the backup at
`artifact_manifest`; a file the reader would refuse fails it at `seal` with "backup wrote an
artifacts.json that verify-backup and restore cannot read back"; a scheduled run reports either
as a failure at stage `backup`. A refused file says `artifacts.json is too large: N bytes exceeds
the M-byte limit` when only its size is wrong and `artifacts.json is malformed` otherwise. A
release from before OPS-40 with the same migrations stops at 64 MiB: it reports a larger
`artifacts.json` as malformed (unseal: "sealed backup members are malformed"), so verify and
restore such a backup with the release that wrote it or a later one.

Not exported, by design: dashboard TLS and preview TLS keys, the OIDC client
secret and database credentials are installation-specific and are issued
afresh for the target installation. The product has no snapshot/data
encryption key today (D-05); if one is added it must join the key bundle.
Node-local runtime state, local disk snapshots, local checkpoints and running
VM memory are not part of a control-plane backup (see objectives below).

## Backup procedure

Use a single PostgreSQL endpoint and specify the port explicitly for
nondefault TCP connections. Clear conflicting PGPORT settings before
running recovery. The preflight compares the driver host, port, user
and database with the target passed to the PostgreSQL tools. Every
fallback must use the same host and port. Empty host overrides, socket
directory lists and database names containing an equals sign are refused.
Still verify that the endpoint routes to the intended cluster, especially
when using a proxy or a hostname with multiple addresses.

Use the release whose embedded migrations equal the installation's
`schema_migrations`; the tool refuses any version or checksum drift. The
PostgreSQL client tools must live in a real (non-symlink) directory owned by
root or the operator that is not group/world writable, and use the server's
major version. Every command checks the majors before it writes anything
([`internal/cprecovery/pgversion.go`](../../internal/cprecovery/pgversion.go)):

| Command | Rule | Why (measured: PG 16.16 server, pgdg 16.16 and 17.12 tools) |
|---|---|---|
| `backup` | `pg_dump` major ≥ source server major | `pg_dump` refuses a newer server. A newer `pg_dump` dumps an older server, but its archive (format 1.16 from 17) is unreadable by an older `pg_restore` |
| `restore`, `verify-restore`, scheduled restore check | `pg_restore` major = target (or scratch) server major | `pg_restore` 17 into a 16 server stops at `SET transaction_timeout` ([#710](https://github.com/Shapehost/shapebox/pull/710) review) |
| `restore`, `verify-restore`, scheduled restore check | `pg_restore` major ≥ the major of the `pg_dump` that wrote the backup (`pg_dump_version` in the manifest) | `pg_restore` 16 refuses a 17 archive ("unsupported version (1.16) in file header") |

So use the source server's major for backups: a backup written by a newer
`pg_dump` restores only into a server of at least that major. A refusal names
both versions, for example `restore_check: pg_restore 17.12 (major 17) does not
match the target server 16.16 (major 16); use PostgreSQL 16 client tools`.
Manifests written before `pg_dump_version` was recorded have it empty; for
those, restore first asks `pg_restore --list` to read the archive.

```sh
# Once per key-custody rotation, by the custodian:
control-plane-recovery generate-wrapping-key --output /CUSTODY/wrapping.key
control-plane-recovery export-keys --config /etc/shapebox/server.json \
  --wrapping-key /CUSTODY/wrapping.key --output /CUSTODY/keys-YYYYMMDD.bundle \
  --identity-output /CUSTODY/custody-identity-YYYYMMDD.json
# (optional; the public identity lets scheduled backups report a stale bundle:
# control-plane-backup-schedule.md#key-bundle-check)

# Each metadata backup (new directory every time):
control-plane-recovery backup --config /etc/shapebox/server.json \
  --output /PROTECTED/backups/cp-YYYYMMDDTHHMMSSZ --postgres-bin /usr/lib/postgresql/16/bin

# Retain the SHA-256 of the completed manifest.json with the backup name
# under independent custody. Set manifest_sha256 from that record.
# Verify integrity and full artifact readability at any time:
control-plane-recovery verify-backup --backup /PROTECTED/backups/cp-... \
  --backup-manifest-sha256 "${manifest_sha256:?missing independent digest}" \
  --publication-backend /CUSTODY/publication-backend.json

# Inside custody, prove the bundle still opens and holds the keys this backup
# records (installs and writes nothing):
control-plane-recovery verify-key-bundle --backup /PROTECTED/backups/cp-... --backup-manifest-sha256 "${manifest_sha256:?missing independent digest}" \
  --keys /CUSTODY/keys-....bundle --wrapping-key /CUSTODY/wrapping.key
```

The backup refuses, before creating its output directory, an installation
that configures no authority keys (no node enrollment CA and no execution
signing key). A takeover restore needs a wrapped key bundle whose identity
equals the one in `manifest.json`, a fenced restore replaces each recorded key
with a fresh one, and `export-keys` refuses an installation without keys, so
such a backup would seal but could never be restored. Configure the
keys first. A key-less backup sealed by an older release is refused by
`restore` at its `keys` stage, before the attestation or target configuration
is read.

The backup runs against the live installation; writers do not have to stop.
`pg_dump`, the artifact manifest and the inventory all read the same exported
snapshot. Sequences are not MVCC: the tool re-reads every sequence after
`pg_dump` and refuses the attempt if one advanced, so retry with a new output
directory (the current schema defines no sequences).
`verify-backup` re-reads every referenced manifest and chunk and both full
logical disk hashes (`snapshotpublication` pinned restore into a discarding
writer), so its cost is linear in the referenced logical bytes.

### Artifact verification time and `--timeout`

`verify-backup` and the `artifacts` stage of `restore` verify
`--artifact-concurrency N` publications at once (default 4, 1–16). Each one
reads two chunks ahead of the chunk being hashed. A chunk that several
publications reference on the same backend is read once while the copies are
in flight together or in the run's 16-chunk cache, otherwise again. Nothing is
verified less: every chunk is checked against its digests, every logical byte
enters its publication's full-disk SHA-256, and failures are listed in
publication order whatever finishes first.

- **Memory:** at most (9 × N + 16) × 8 MiB of live chunk buffers for N ≥ 2
  (416 MiB at the default, 1.25 GiB at 16) and 16 MiB at 1, plus one manifest
  per publication in flight (up to about 172 MiB for a 1 TiB publication at the
  format bound), plus the reference list (about 620 MiB of heap at 100,000
  references, above). The Go heap may grow to about twice its live size
  between collections.
- **Store:** up to 3 × N object GETs in flight per backend (12 by default). Each
  GET has a 30 s whole-request limit, so the path to the store must carry about
  3 × N × 280 KiB/s (about 3.3 MiB/s at the default) or GETs time out and the
  verification fails. On a slower link lower N. `--artifact-concurrency 1` is
  the strictly serial verification of earlier releases (one GET at a time).
- **CPU:** up to about two cores per publication in flight (chunk checks run
  beside the full-disk hash), limited by the host. On the 4-CPU lab container
  N=4 used 3.4–3.95 cores and N=8 was no faster.

`restore` has one overall deadline, `--timeout` (default 2 h, no upper bound),
shared by the `artifacts` stage and `pg_restore`. The scheduled backup does not
verify artifacts at all ([schedule runbook](control-plane-backup-schedule.md#how-one-run-works)),
so measure the time a full verification takes with `verify-backup`, which has no
deadline, on the latest backup and the publication backend the restore will use:
read `artifacts.duration_ms` and `artifacts.logical_mib` from its output. Then
set the restore's `--timeout` to at least twice that duration, plus the
`pg_restore` time from the last scheduled run's `verify_restore` stage, and
repeat the measurement when the referenced data grows. A restore that runs out
of time in `artifacts` has not touched the target yet and can be rerun with a
larger `--timeout`; one that runs out during `pg_restore` leaves an incomplete
target that must be recreated (above).

Measured on the lab host (4 CPUs, MinIO on the same host, mixed v2 data) and
modelled for remote stores, per TiB of referenced logical data at the default
N=4 ([report](../reports/ops18-artifact-verification-speedup-2026-12-06.md)).
The model is a lower bound. Measure your own:

| Store path | Verification time per TiB | Logical TiB in the 2 h default |
| --- | ---: | ---: |
| Local, page cache (measured) | 0.16 h | ~12 |
| LAN, 10 Gbit/s, 20 ms (model) | ~0.16 h | ~12 |
| Remote S3, 1 Gbit/s, 50 ms (model) | ~1.3 h | ~1.5 |
| Remote S3, 200 Mbit/s, 80 ms (model) | ~6.6 h | ~0.3 |

On a remote store the transfer time dominates: concurrency hides the per-GET
latency but not the bytes.

## Restore procedure

1. **Declare the disaster and record `t0`** (UTC) in the incident record.
2. **Decide the identity mode** (next section). Default is `fenced`.
3. Provision the target: a separate PostgreSQL database with the same
   encoding and collation as the backup, owned by the restoring role (no
   superuser needed: [managed role](#managed-postgresql-role)), a `server.json`:
   - its own `database_url_file` whose URL `search_path` selects the backed-up
     schema name (the schema must not exist; for `public` it must be empty);
   - a new `external_origin` (required for `fenced`);
   - `node_ca_cert_file`, `node_ca_key_file`, `execution_signing_key_file`
     paths that do not exist yet, under protected directories (the restore
     creates the keys there: fresh ones for `fenced`, the source's for
     `takeover`);
   - for `fenced` with an execution key in the backup, count the source
     key against the four verification-only
     slots in `execution_retired_public_keys` when choosing `retained`.
     Startup adds it if absent, leaving room for three other keys.
     With `compromised`, exclude the source key. All four slots remain
     available for unrelated keys. See the [disposition checks](../reports/scheduled-fenced-2026-12-16.md#source-signer-disposition-on-26-december).
   - `recovery_receipt_file` pointing to a new path under a protected
     directory. Omit `recovery_receipt_sha256` while restoring. Only the
     completed restore determines that digest.
   - fresh TLS (and, if used, OIDC/preview) material for the target.
4. For either mode, set `manifest_sha256` to the 64 lowercase hexadecimal
   digits recorded independently for this backup. The CLI still accepts
   older invocations without the flag. Those invocations cannot check the
   operator’s selection against this record. The digest identifies the
   backup and grants no takeover authority.
   Run the restore. If pinning the receipt, capture standard output in
   a fresh private file under independent custody. Keep standard error
   separate and check the restore exit status. A failed operation can also
   emit JSON. A fenced restore takes **no key bundle and no wrapping
   key**; it refuses them, so neither travels to the target:

   ```sh
   (umask 077 && set -C && control-plane-recovery restore --backup /PROTECTED/backups/cp-... \
     --backup-manifest-sha256 "${manifest_sha256:?missing independent digest}" \
     --target-config /etc/shapebox-restored/server.json \
     --postgres-bin /usr/lib/postgresql/16/bin --mode fenced \
     --source-execution-key "${disposition:?choose retained or compromised}" \
     --publication-backend /CUSTODY/publication-backend.json >/CUSTODY/restore-output.json)
   ```

   `--source-execution-key` is **required** for a fenced restore and has no
   default (OPS-05 K5 Q5a, decided 2026-12-05). Decide it before you run the
   restore:

   - `compromised` when the restore is made because the source's execution
     key, or the source CP host, may be compromised. The target never lists
     the source key, so no grant the source signed verifies on the target.
   - `retained` only when the source key is not suspected. The target keeps
     the source public key as a verification-only retired key, so grants the
     source signed still verify until they expire.

   Without the flag, or with any other value, the restore refuses at once,
   before it opens a backend or reads the backup, with
   `fenced restore requires --source-execution-key: retained (…) or
   compromised (…)`. For later suspicion of a retained key, use
   [the offline receipt procedure](#suspected-source-signer-after-fenced-restore).
   Changing the receipt requires separate review and an updated pin. A
   takeover adds `--keys /CUSTODY/keys-....bundle --wrapping-key
   /CUSTODY/wrapping.key --attestation FILE` and takes no
   `--source-execution-key`.

5. With services stopped, [pin the receipt](#pin-the-restore-receipt) if using this check.
   [Review account changes](#account-changes-after-the-backup) before reopening access. Start the control plane with
   the target configuration and record when it reports serving (`t_serving`). Then follow the node and user steps below.

The restore verifies, in order, and refuses **before touching the target** if
any check fails:

- identity mode and its key inputs, before the backup is read (fenced: no
  bundle or wrapping key, and a `retained` or `compromised` source execution
  key; takeover: a bundle and a wrapping key);
- backup directory protection and every sealed file digest; migration
  identities equal to this release; the manifest records at least one
  authority key; for takeover, the attestation;
- target configuration: receipt and key paths new, origin separation, the
  same set of authority keys as the backup; for fenced, the retired execution
  keys follow the source-key disposition (below);
- **fenced:** a fresh node CA (`nodepki.CreateCA`, three years, the same as
  the `shapebox node-ca-init` default; the source CA's date does not carry over) and a fresh execution signing key are generated in
  memory, one for each key the backup records, and each must differ from the
  source's. The source's private keys are never read, decrypted or written;
- **takeover:** the key bundle decrypts with the wrapping key, its
  authenticated header and decrypted material match, the CA certificate and
  key form a valid issuer and both keys equal the identities recorded in
  `manifest.json`;
- **every referenced artifact** is present and matches its pinned manifest
  digest, chunk digests and both full disk digests on a backend whose identity
  equals the one recorded at publication time;
- the target database is fresh, matches encoding/collation, and its search path
  will select the restored schema.

Then it runs `pg_restore --single-transaction --exit-on-error --no-owner
--no-privileges`, and in one `REPEATABLE READ` transaction re-checks the
selected schema, migration rows and checksums, inventory and [publication references
and excluded counts](../reports/s32-restored-publications-2026-12-14.md) before fencing. Keys are installed `0600`
only after that commit, and the receipt is written last. On failure after
`pg_restore` starts and before receipt commit, the tool attempts full node fencing and an incomplete
receipt. If restore fails or its result is unknown, keep the target offline.
Follow the [interrupted restore procedure](#interrupted-restore) and retry
in a fresh installation.

## Pin the restore receipt

A different successful restore can have the same schema, origin and keys.
To detect substitution of its receipt, bind the protected configuration
to the exact bytes from this restore before the first start.

1. Require a zero restore exit status and a complete receipt. Check the
   expected backup manifest digest, source, target, mode, fencing and
   key identities against the restore record. If receipt output failed,
   the restore may already have committed. Keep the target offline and
   follow [interrupted restore](#interrupted-restore). Never repeat a
   restore against the same target to recover missing output.
2. Compare the independently retained successful standard output with
   the protected file named by `recovery_receipt_file`. Both include the
   final newline. Run as the authorized operator, with the paths set to
   the private copies for this restore.

   ```sh
   cmp -- "$retained_output" "$receipt_file" && sha256sum -- "$retained_output"
   ```

3. Stop on any error or mismatch. Set `recovery_receipt_sha256` in the
   protected target configuration to the 64 lowercase hexadecimal digits
   printed for the retained copy. Keep the trusted digest separately
   from the target. Recomputing it from the startup file on every boot
   defeats the check.

Preserve both fields through configuration changes and CA rotation.
An authorized receipt change needs a separate review and updated pin.
Older binaries that reject unknown configuration fields refuse this setting. Existing
configurations that omit the digest keep their previous behavior.
The pin detects changes to the receipt, including whitespace. It cannot
detect replacement of both the configuration and the receipt, prove
the database is current or authenticate the operator's attestation.

## Startup gate

When `recovery_receipt_file` is set, the control plane refuses to start unless
the protected receipt is complete (all artifacts verified, [fencing recorded](#fencing-counts-in-the-startup-receipt),
attestation present for takeover), its target origin equals the configured
`external_origin` (and a fenced restore [differs from the original origin](#fenced-origin-comparison)), the
selected schema and the leading `schema_migrations` rows match the restored
plan before migrations run, and the loaded node CA certificate and execution
signing public key equal the restored identities.

A fenced restore writes receipt format **v2**: `keys` holds the target's fresh
identities and `source_keys` the source's (from `manifest.json`), with
`source_execution_key` set to `retained` or `compromised`. The gate refuses a
v2 receipt whose target keys share a key with `source_keys`, and refuses to
start when the loaded CA certificate or execution key is the source's, even
mixed with a target key. When `source_keys` records `node_ca_spki_sha256` (backups from this release on), any CA certificate for the source CA's key is refused too, active or verify-only; an older receipt compares the certificate hash only. The field is hashed from the parsed public key, and a release without it refuses such manifests, bundles and receipts as malformed, so roll back only to a release that has it. With `retained`, the control plane adds the source
execution public key to `execution_retired_public_keys` itself (verify-only:
retained records signed by the source still verify for inspection and
cleanup; no new execution is authorized under it). With `compromised`, it is
never added, and the control plane refuses to start if the configuration
lists it, so the source's retained records fail closed. A takeover, and a
fenced restore made by an older release, writes v1 and keeps the checks
described above. Keep the field for the life
of the restored installation. The gate is configuration-driven: the restored
database carries no marker of its own, so a configuration without the field
starts as an ordinary installation. Removing the field does not undo
fencing already committed in the database, but it disables the receipt,
origin and key checks; never remove it, and treat a target whose receipt is
incomplete as unusable.

Check [verification keys during rotation](#verification-keys-during-rotation) first. The [rolling CA procedure](../operator/nodes.md#node-ca-rotation) has
an additional constraint after restore. When present, the receipt's node CA must remain
loaded exactly once, either as issuer or in the single verify-only slot
(`node_ca_verify_cert_files`). Recording a cutover does not release that
pin. Never remove or retire the receipt CA. Once it occupies the
verify-only slot, a later replacement has no overlap window for the
outgoing issuer. Prepare every affected node before switching. Follow
[restored installations](node-ca-replacement.md#7-restored-installations)
and preserve the receipt's execution signer throughout. The
[two-switch fixture](../reports/scheduled-fenced-2026-12-16.md#two-ca-replacements-after-fenced-recovery-on-26-december)
retired the intermediate CA only. It used disposable nodes without workloads.

## Identity, fencing and nodes

A restored database is a second copy of the original's metadata. Two
installations must never both command the same nodes, and since OPS-05 K1 a
fenced restore no longer shares the original's authority keys.

**Fenced (default)** — for drills, for standing up a replacement while the
original's state is unknown, and whenever writes after the backup are
possible. The restore revokes every node identity (`nodes.state='Revoked'`,
all node certificates `retired`), revokes all browser and preview sessions,
discards in-flight OIDC flows and expires unconsumed enrollment,
certificate-recovery and administrator bootstrap tokens. The original's nodes therefore cannot
authenticate to the restored installation and receive no commands from it;
the original (if alive) is unaffected and stays authoritative for them. The
restored installation must use a different `external_origin`. It holds a new
node CA and a new execution signing key, so it can neither mint certificates
that chain to the original's CA nor sign grants the original's nodes accept,
and a leak of the target's keys (often a drill host) does not reach the
original. Grants the original has in flight stay valid there.

To make a fenced installation primary after the original is decommissioned,
**re-enroll** each host: confirm the original control plane is stopped and its
database credentials revoked, then use a fresh one-use enrollment ticket from
the restored installation (new node identity). The fresh install writes the
restored installation's `node-ca.pem` and runtime trust (its execution public
key: `shapebox execution-key-public` on the target key). Workloads that were running on
the original's nodes are not adopted; treat them as ambiguous runtimes and
follow the fencing rule in plan §13 (no relaunch elsewhere without trusted
evidence of power-off/termination). Remote publications listed in the backup
are restorable through the restored installation onto re-enrolled nodes.
Local disk snapshots and local checkpoints of revoked nodes are unavailable.

**Takeover** — only when trusted out-of-band evidence shows the original is
fenced (powered off, credentials revoked or network isolated) **and** it
accepted no writes after the backup snapshot (for example, the backup was
taken after its control plane stopped). The operator supplies a protected
attestation:

```json
{"version":1,"backup_manifest_sha256":"<sha256 of manifest.json>",
 "original_external_origin":"https://cp.example",
 "original_fenced_by":"<evidence: who, how, ticket>",
 "original_fenced_at":"2026-11-17T12:00:00Z","no_writes_after_backup":true}
```

The tool refuses an attestation for another backup or origin, without
evidence text, dated in the future, or with `no_writes_after_backup` false.
Takeover keeps node identities so nodes reconnect after the endpoint/DNS is
moved; sessions, OIDC flows and unconsumed tickets are still revoked, and the
same origin may be served. If writes after the backup are possible, nodes may
hold newer state than the restored metadata: use fenced mode and re-enrollment.

Takeover installs the authority keys recorded in the backup
and writes a v1 receipt. Keep the original site fenced. If the source
control plane or its execution key may be compromised, use fenced recovery
and re-enroll the nodes. Use `--source-execution-key compromised` when
the backup includes an execution key. Never
retain a suspected key for verification. The
[manual execution signer procedure](resilience-drills.md#m7-execution-key-rotation--cp-execution-signing-key-rotation)
cannot replace the execution signer pinned by a recovery receipt.

## Recovery objectives (stated separately)

Plan §13 requires objectives for different state classes. This tool recovers
only what the control plane owns; the table states what each class can and
cannot achieve with it. Product targets are a D-05/D-06 decision.

| State class | Recovered by this path | RPO | RTO contributors |
|---|---|---|---|
| Control-plane metadata (users, projects, nodes, machines, operations, publications) | Yes | Time from the last successful backup's `snapshot_at` to the failure. Worst case ≈ backup interval + backup duration | Detection and decision, target provisioning, artifact verification (linear in referenced logical bytes), `pg_restore`, verification/fencing, startup |
| Remotely durable snapshots (verified/released publications) | Yes, if referenced by the backup and verified | Publications completed after `snapshot_at` are not referenced by the restored metadata (objects may exist but are not restorable through it) | As above plus node re-enrollment before any restore onto a host |
| Locally suspended checkpoints and local disk snapshots | Metadata only; bytes live on the node | Not recoverable off-host. Unavailable after fenced restore (node revoked); lost with the host | — |
| Running machines | No (RAM is never backed up) | Running state is not recoverable by a control-plane restore | Ambiguous runtimes need trusted fencing before relaunch |

## Measuring RPO and RTO

Record every value from tool output or a UTC clock; never estimate.

- **Recovery point.** `snapshot_at` in `manifest.json` (database clock at the
  exported snapshot) is the recovery point of that backup. The achieved RPO of
  a recovery is `failure_time − snapshot_at` of the backup used. To observe
  it, write a marker row after the backup (the drill inserts a project) and
  confirm after restore that it is absent and everything older is present
  (the inventory comparison proves the latter).
- **Recovery time.** `RTO = t_serving − t0`, broken into: target provisioning,
  `restore` total and its per-stage `duration_ms` (receipt `stages`), and
  control-plane start to serving. Report detection/decision time and node
  re-enrollment separately; the local drill does not include them.
- Repeat at least three times and report every run, not only the best.
- Record the commit, tool versions (`pg_dump_version` in the manifest),
  inventory size (tables, rows, dump bytes), referenced artifact count and
  logical MiB, and the environment.

The drill harness `scripts/lab/control_plane_dr_drill.sh drill WORKDIR`
automates this locally with owned containers only (source and target
PostgreSQL 16 servers, SeaweedFS 4.53 S3 fixture, a runner): the source is
seeded through the product admission/snapshot/publication flows, the CLI
exports keys and takes the backup, a marker row is written, the source schema
and server are destroyed, and the CLI restores into the separate target server,
after which the real control plane is started and the startup gate is probed
with impersonating origin, wrong execution key, the source's keys, tampered
receipt, missing receipt and a whitespace-only change to a pinned receipt. The key bundle is checked with
`verify-key-bundle` on the custody side and is not given to the restore. `... test WORKDIR` runs the integration test with negative cases.
Set `SHAPEBOX_DR_GO` to the pinned Go 1.27.3 binary.

Use `scripts/lab/control_plane_dr_drill.sh drill-managed WORKDIR` for the
managed-role variation. The disposable target role may create its database.
The harness checks login privileges, database ownership and preservation
of the pre-backup project. Record `managed_restore_role_verified` and
`pre_backup_project_rows` with the restore receipt. A default drill cannot
establish the managed-role check.

## Remaining gates

- Installed lab drill on the reviewed release with a realistic metadata volume
  and the lab object store, recorded with the measurement template above
  ([installed drill procedure](control-plane-dr-drill.md)).
- Verify [beta key custody](../decisions-brief.md#keys-and-custody) (D-04).
  Authority keys remain in files on the control plane. The owner holds the
  wrapped bundle and audit public key off-host and destroys old bundles
  with their key. The production plan calls for a separate signer.
- Exercise installed node CA replacement, execution signer rotation and
  compromise recovery. [Rolling CA rotation](../operator/nodes.md#node-ca-rotation)
  requires compatible agents. The [interim replacement procedure](node-ca-replacement.md)
  covers older agents. Execution signer rotation still requires manual
  action. Restore generates fresh fenced target keys internally.
- Object-store durability and the product's stated objectives (D-05/D-06),
  and off-site copies of backup directories. Scheduling, a restore check and
  local retention are now the [scheduled backup job](control-plane-backup-schedule.md)
  (source only); its off-site step is an operator hook with no destination.
- A restore as the [managed role](#managed-postgresql-role) on an actual
  managed PostgreSQL service (tested on PostgreSQL 16.16 only).
- Measure full artifact verification at installed scale with the recovery
  backend and the intended `--artifact-concurrency`. The default verifies
  four publications in parallel. Sampling is unsupported.

## Managed PostgreSQL role

Restore, `verify-restore` and the scheduled restore check need **no
superuser** (OPS-09, OPS-18; evidence:
[non-superuser restore report](../reports/ops-09-nonsuperuser-restore-2026-11-27.md)).
A backup archive holds one schema's tables, rows, `plpgsql` functions,
ordinary table triggers, constraints, indexes and views. It holds no
extension, event trigger, large object, grant, role or
`session_replication_role` setting. `pg_restore --no-owner --no-privileges`
makes the restoring role the owner of every restored object and gives no
other role any grant.

On the target server, as an administrator (on a managed service, the
service's administrative role):

```sql
CREATE ROLE shapebox_cp LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '<generated>';
CREATE DATABASE shapebox_restored TEMPLATE template0 ENCODING 'UTF8'
  LC_COLLATE '<backup collation>' LC_CTYPE '<backup ctype>' OWNER shapebox_cp;
```

That is the whole model: the role owns the target database and nothing
else. Owning the database gives it `CREATE` on the database (for `CREATE
SCHEMA <name>`) and, on PostgreSQL 15 and later, ownership of its `public`
schema through `pg_database_owner` (for a `public`-schema backup). `USAGE` on
language `plpgsql` is granted to `PUBLIC` by default. Without the SEC-07
database role split, the restored installation then runs as the same role,
which owns its schema; no `GRANT` is needed.

**With the role split** ([audit log](../operator/audit.md#database-role-split)),
this role is the target's **owner (migration) role**, and the target's
`server.json` also sets `database_runtime_role` and
`migration_database_url_file`. The restore then reads the owner role's URL
from `migration_database_url_file` (run it as the account that owns that
file), and every privilege check below applies to the owner role. Create the
target's runtime role beside it, as in the audit-log set-up (it owns nothing
and is not a member of the owner). The archive carries no grant
(`--no-privileges`), so the restored runtime role can do nothing yet: after
the restore, run `shapebox db migrate --config <target server.json>` as the same
account, then start the control plane. Until then its start is refused with
`database runtime role refused: … lacks …; run shapebox db migrate`. The archive
carries no database-level privilege either, so that run also revokes
`TEMPORARY` on the restored database from `PUBLIC`
([SEC-91](../security/findings-register.md#sec-91)); the owner role must own
the target database for that. Key files
the restore writes belong to the account that ran it; `chown` them to the
control-plane account before the start, as for `shapebox execution-key-init`.
A backup reads through `database_url_file`, so with the split it runs as the
runtime role, which may read every table. The restore check
(`verify-restore`) is unchanged.

Before it writes anything, the restore checks these privileges as the
role in `database_url_file` (with the role split, `migration_database_url_file`). A missing one is refused with a typed
`PrivilegeError` (wrapping the usual refusal). The error names the role,
the privilege and the statement to run:

| Missing | Refusal names | Fix |
| --- | --- | --- |
| `CREATE` on the target database (named schema) | `CREATE on database "<db>"` | `ALTER DATABASE "<db>" OWNER TO "<role>"` |
| Ownership of `public` (`public`-schema backup) | `OWNER on schema "public"` | the same `ALTER DATABASE … OWNER TO` (or `ALTER SCHEMA public OWNER TO` if `public` is not owned by `pg_database_owner`) |
| `USAGE` on `plpgsql` | `USAGE on language plpgsql` | `GRANT USAGE ON LANGUAGE plpgsql TO "<role>"` |

The restore check's role needs `CREATEDB` and nothing else. It is refused
with `CREATEDB on role` before any scratch database is created; see the
[backup-schedule runbook](control-plane-backup-schedule.md#1-scratch-server-role).

A `public`-schema backup (an installation whose URL sets no `search_path`)
used to fail for every role, the superuser included, at `CREATE SCHEMA
public`, because every database already has `public` (OPS-38). The restore
now skips that one table-of-contents entry (`pg_restore --use-list`) and
keeps every other entry, including `COMMENT ON SCHEMA public`. Named-schema
restores run exactly the `pg_restore` arguments they always did. A superuser
restore is unchanged.

Limits:

- Tested with PostgreSQL 16.16 server and client tools on the lab host
  (`TestManagedRoleRestore`). The test requires the managed-role restore to
  equal the superuser restore: catalog definitions, per-table row digests
  and sequences, for both a named-schema and a `public` backup. No actual
  managed service (RDS, Cloud SQL, Azure) was used. Such a service may
  revoke `PUBLIC`'s `plpgsql` usage or `CREATE` on `public`; the pre-flight
  then names what is missing.
- Ownership of `public` through `pg_database_owner` exists from PostgreSQL
  15. On 14 and older, `public` belongs to the bootstrap superuser, so a
  `public`-schema backup needs `ALTER SCHEMA public OWNER TO` the role first
  (the refusal names that statement). The tool restores into the backed-up
  schema name and cannot rename it.
- Original object owners and grants are not reproduced (`--no-owner
  --no-privileges`, as before). A superuser restore drops them too.

## Interrupted restore

**If restore exits unsuccessfully or its result is unknown, keep the target
offline.** An output error after the restore has committed can cause a
nonzero exit even with a complete receipt. No additional fencing runs
in that case. A takeover target may retain active node identities.
Keep the source fenced and never rerun the restore against this target.

On a restore error after `pg_restore` starts but before receipt commit, the tool attempts
full node fencing, even during takeover, and tries to write an incomplete
receipt. The [interruption test](../reports/s32-interrupted-restore-2026-12-14.md)
covers loss of the database tool's success signal and a failure to create
the final receipt. An occupied receipt path is never overwritten. The startup
gate rejects missing and incomplete receipts.

Use a protected directory on a local filesystem supporting hard links and
directory sync. Keep it under one operator's control throughout restore.
The writer syncs a private staging file and its directory, creates the
configured receipt name as a second link, syncs the directory again, then
removes the staging name to commit. Startup requires a single link, so a
failure before commit leaves the configured receipt absent or blocked.
Existing single-link receipts still work.

**Preserve every `.restore-pending-*` file with the failed installation.**
Never point startup at one, copy it into place or remove a link to force
startup. Removing the second link can make a failed receipt appear complete.

If the final directory sync after commit fails, the CLI warns on standard
error. The committed receipt is usable, but a reboot may bring back the
staging link and block startup. Recheck startup after reboot. If blocked,
preserve both names and retry in a fresh installation.

A process or host failure can prevent cleanup. Treat an unknown outcome as
uncertain even if startup checks pass. Retain the failed installation for
inspection, including any keys already written. Retry with a fresh database,
installation directory, key paths and receipt path. Keep takeover fencing in
place throughout.

## Fencing counts in the startup receipt

The receipt must record all eight fencing counts, including explicit
zeros. Early v1 receipts may omit `expired_bootstrap_tokens`, which was
added later. Missing required counts, nulls and negative values prevent
startup even with a matching receipt hash. A completed takeover preserves
node identities, so it must report zero revoked nodes and zero retired
certificates. It can still revoke sessions and expire temporary
credentials. Only a takeover may carry an attestation digest.

After startup validates the takeover receipt and loaded keys, review the
[authority rotation warning](alerts.md#shapeboxauthorityrotationdue).
Keep the source fenced and preserve the receipt across restarts.

## Account changes after the backup

A fenced restore revokes sessions but restores account rows as of the
backup. A removed user can reappear while a new account using that email
is absent. Both the restore receipt and the [signed audit review](../operator/audit.md#review-the-restored-source)
can pass in this state. Account removal or address reuse after the backup
is a write and rules out the takeover attestation for that backup.

1. Keep user access closed. Compare the backup snapshot time with independent
   records of account removals, reassigned addresses and access changes.
   Use an authorized account reviewer for this comparison. Leave the audit
   reader's database grants unchanged.
2. Compare stable account IDs, project memberships and administrator roles
   with the restored records. Never transfer access or relabel historical
   events because email addresses match. Record the backup manifest digest,
   affected counts, unresolved discrepancies and reviewer outcome in the
   protected recovery record. Keep addresses and credentials out of logs.
3. If records are missing or disagree, keep the target isolated and
   escalate to the identity and privacy owners for reconciliation under
   the deployment's recovery process. Shapebox does not automatically
   reapply account removals. This comparison grants no authority to alter
   the restored database or delete data.

The [400-day decision](../design/audit-log.md#44-personal-data-and-gdpr-style-deletion)
covers pseudonymous audit events from their original occurrence only.
Review account data and backup retention separately. The audit review
leaves holds unknown and deletion unauthorized.

### Compare account inventories offline

The optional [account comparison script](../../scripts/lab/recovery_account_compare.py)
reads two local files and prints counts. It does not connect to a
database or modify either inventory. Run it while access stays closed.

Use a complete, independently retained view of the intended access state
(`retained`) and a separate view of the fenced target (`restored`). Have the
authorized reviewer prepare each view from one consistent snapshot. Record
its time, source, scope and backup manifest association separately in
protected custody. Verify completeness independently. Two copies of the
backup or two partial listings can agree even when current access differs.

Prepare two UTF-8 JSON files with exactly the fields below. The example
uses synthetic values. Set `kind` to `restored` in the target inventory.
Both files must identify the same original installation with the same
independently assigned 64-character lowercase hexadecimal `source_id`.

```json
{
  "schema": "shapebox-recovery-accounts/v1",
  "kind": "retained",
  "source_id": "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
  "accounts": [
    {"id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "disabled": false, "platform_admin": true}
  ],
  "projects": ["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"],
  "memberships": [
    {"user_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "project_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "role": "owner"}
  ]
}
```

Include every `auth_users.id`, with `disabled` set from `disabled_at IS NOT NULL`
and the actual `platform_admin` boolean. Include every `projects.id` and
every `project_memberships` pair with its role (`owner`, `admin`, `operator`
or `viewer`). Include disabled accounts and projects with no members.
Use only 32-character lowercase hexadecimal account and project IDs.
Omit all names, addresses, credentials and other fields. Do not feed in
raw API listings. The tool rejects empty account lists, duplicate IDs
or pairs, unknown references and more than 65,536 entries per array.

Keep each file in private storage, owned by the reviewer, with mode
`0600`, one link and a maximum size of 16 MiB. Obtain the expected SHA-256
of each file's exact bytes independently from the custodian.

```sh
python3 -I -B scripts/lab/recovery_account_compare.py \
  /protected/retained.json "${retained_sha256:?}" \
  /protected/restored.json "${restored_sha256:?}"
```

- Exit 0 means the supplied fields match, regardless of row order.
- Exit 1 means differences. Counts ending in `_only_restored` describe
  entries present only on the target. For flags they count shared accounts
  where the flag is true only on the target. `_only_retained` reverses
  the comparison. `changed_project_roles` counts shared membership pairs
  whose roles differ. The categories overlap. Do not sum them as users.
- Exit 2 means invalid arguments or evidence. No report is issued.

Follow the [account review](#account-changes-after-the-backup) for discrepancies
or missing evidence. A match cannot establish freshness, identity-provider
links, email ownership, active sessions or holds. It grants no permission
to reopen access, perform a takeover or delete data.

### Collect one consistent account inventory

Where authorized, a custodian can use the [PostgreSQL inventory query](../../scripts/lab/recovery_account_inventory.sql)
on a trusted Shapebox database with the standard public schema. Collect the
retained view independently before a disaster and the restored view with
access still closed. Verify the selected connection and original installation
identity separately. The query accepts the supplied label and source ID
without attesting to them.

Use a separate non-owner reviewer without superuser or row security bypass.
The query needs schema usage and read access only to the following columns.

- `auth_users` uses `id`, `disabled_at` and `platform_admin`.
- `projects` uses `id`.
- `project_memberships` uses `user_id`, `project_id` and `role`.

Do not broaden audit reader privileges. Use a preconfigured PostgreSQL
service with credentials outside the command line. Choose a private directory
with a fresh output name and run the following from the repository root.
Set `kind` to `retained` or `restored` and provide the original source ID.

```sh
(
  set -euC
  umask 077
  case "${kind:?}" in retained|restored) ;; *) exit 2 ;; esac
  PGSERVICE="${review_service:?}" psql -X -qAt \
    -v kind="${kind:?}" -v source_id="${source_id:?}" \
    -f scripts/lab/recovery_account_inventory.sql >"${private_dir:?}/$kind.json"
)
```

The read-only transaction uses one repeatable snapshot and refuses row
security filtering. A failed command can leave a partial file. Discard
that output and use a new name. On success, preserve the digest, snapshot
time bounds and provenance in protected custody for the
[offline comparison](#compare-account-inventories-offline).

## Fenced origin comparison

Check existing fenced configurations before upgrading. Restore preflight
and startup compare source and target by scheme, normalized host and
effective port. DNS case, a trailing dot, internationalized name encoding,
IPv6 spelling and an explicit default port cannot establish separation.
Fenced mode refuses ambiguous numeric hosts, scoped IPv6 addresses and
names that fail IDNA conversion. Keep the configured target exactly as
recorded in the receipt. The comparison performs no DNS lookup. Independently
confirm the routing and isolation of the target. Takeover remains separate.

## Source isolation in the disposable drill

The restore shell receives only the target login and drill role from the
fixture environment file. Reject source database or test bucket variables
even when empty. Only the psql subprocesses inherit the target password.
The recovery tool uses private files for the database and publication backend.

After removing the source database server, move the source installation
directory aside on the same private temporary filesystem. Check that the
original path is absent before recovery and again after the HTTPS check,
state queries and service shutdown. Return the directory for the refusal
test with the original keys. These two observations cover a shared runner.
Independent custody and recovery on another host still require a separate drill.

## Verification keys during rotation

For a takeover during rotation, supply the matching public CA certificate
in `node_ca_verify_cert_files` and the recorded retired execution keys in
`execution_retired_public_keys`. The latter is a JSON array in configuration.
The public identity stores these keys sorted and separated by commas.
Restore rejects added or missing members before installing the active keys.
An active-only legacy backup cannot prove an overlap. Take a new backup
and export while the source is available. Use a reader that supports v2
overlap bundles for restore and rollback. A takeover receipt that records
two CAs pins both across restart, including when their roles switch.

A fenced target must exclude both source CAs, even after re-signing.
The retained disposition adds only the immediate source execution signer.
Review any older verification history separately before configuring it
within the four-key limit. Never add a compromised key.

New backups also carry the public key fingerprints of previously excluded
execution signers. A takeover keeps those exclusions. A fenced restore
inherits them even when its immediate source signer is retained. The
`excluded_execution_spki_sha256` field uses a sorted comma-separated list
of SHA-256 digests of canonical public key encodings. Each exclusion also
applies if the same key appears in a CA certificate. Export a fresh v2
bundle and custody identity after each change. At 256 exclusions a restore
or receipt change requiring another exclusion stops for review. Preserve
the history. Older backups cannot establish exclusions added later or
omitted by an older writer. Consult the independent incident record before
selecting a recovery point.

## Suspected source signer after fenced restore

Use this procedure only for a completed fenced v2 restore that retained
the original execution signer. The command prepares a new receipt with
`source_execution_key` changed from `retained` to `compromised`. It cannot
reverse that decision, rotate an active signer or repair a lost receipt.

1. Keep the installation offline. Preserve its configuration, protected
   receipt and original independently verified SHA-256 pin. Stop if that
   evidence is missing. Identify work that still relies on grants signed by
   the source. Those grants will fail verification after the change.
2. Use a protected copy of the installation configuration for review.
   If the source public key is explicitly listed in
   `execution_retired_public_keys`, remove only that entry from the copy.
   The original receipt still adds it until the replacement takes effect.
3. On the stopped target, choose a new protected output path and run

   ```sh
   control-plane-recovery prepare-source-key-compromise \
     --config /REVIEW/server.json --output /REVIEW/compromised.json
   ```

4. Have a separate reviewer check the source execution key ID against the
   incident record, compare the two receipt hashes with the command output
   and check that only the disposition changed in the decoded receipts.
   Preparation checks local keys and receipt data. It leaves the database,
   installed configuration and original receipt untouched. If output fails,
   preserve any new file and investigate before proceeding.
5. After approval, install the reviewed configuration with the new
   `recovery_receipt_file` and matching `recovery_receipt_sha256` together.
   Keep the source out of the configured retired keys. Verify normal startup,
   migration history, readiness and a new backup with refreshed custody
   evidence before reopening access. On failure stay offline. Preserve
   both receipts and never restore trust in the suspect signer.
