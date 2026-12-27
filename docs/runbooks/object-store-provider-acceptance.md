# Object-store provider acceptance (LW9, LW10 object-store drill; SNP-02, H-OBJ)

Status: **NOT DRILLED.** Reviewed source and plan only. No provider has been
qualified, and this page credits no register row. It is the "installed
provider acceptance runbook" that the [lab evidence plan](../lab-evidence-plan.md)
lists for **LW9**, not drilled (`docs/lab-evidence-plan.md:174`). It also
covers the object-store outage drill of **LW10** (`docs/lab-evidence-plan.md:175`).

Policies, versioning and object lock follow
[publication bucket protection](../operator/bucket-protection.md). Retention
and collection commands follow [snapshot publications](../operator/publications.md).

## Rows

| Row | What closes it here | What stays open |
| --- | --- | --- |
| SNP-02 provider qualification (listing, versioning, object lock, real CA) | P1–P4 on the chosen provider | a second provider (brief: Hetzner later); the >1M-chunk sweep bound |
| SEC-04 remainder | P2, P3 (`GetBucketVersioning` and `GetObjectLockConfiguration` qualified; `require_bucket_versioning` on) | narrowed credentials need the collector record (a product change); no periodic scrub |
| SNP-28, SNP-30, SNP-31, SNP-32 | A1–A4 on installed nodes against the provider | — |
| SNP-29 (mid-drain and import OOM) | not here: LW7 helper side first, then a separate LW9 case | — |
| SNP-27 (collection after source-node loss) | A5 | needs lab03 (H-VM2) |
| OPS-20 part (object-store outage drill) | O1 (LW10) | the other drills of LW10 |
| M4 exit gate: detect corruption, survive interrupted upload, survive concurrent delete/restore (installed part) | A6, A7, A8 | the second-host restore without the source (M4-02, LW18); a store off the source host (D-05) |

## Human inputs (H-OBJ and its parts)

The delegate records each answer verbatim and stops if one is missing.

| ID | Decision | Brief recommendation | Form |
| --- | --- | --- | --- |
| OBJ-1 | Provider and version | MinIO in a VM now; Hetzner Object Storage later (`docs/decisions-brief.md:244`) | product, exact release, VM name, and that the VM is on the same LAN parent (so this is **not** off-host durability) |
| OBJ-2 | TLS: server certificate and CA for the provider endpoint | a lab CA whose certificate the node pins with `ca_file` | the public CA PEM's SHA-256 |
| OBJ-3 | Versioning required, object lock for the publication bucket, noncurrent-version retention | versioning required; object lock only for the audit-anchor bucket | yes/no for each; retention days |
| OBJ-4 | Credentials | three roles plus a separate test administrator, never shown in chat or Git | entered through the secret prompt into root-only files |
| H-VM2 | lab03 node | for A5 only | as in the plan |

## Why the node and the contract suite need different setups

- **Node destinations** must be HTTPS unless they are loopback HTTP with
  `allow_loopback_http`, and only `scope: "local"` may use loopback HTTP
  (`internal/publicationconfig/config.go:71`; the endpoint rule is
  `internal/snapshotstore/s3.go:112-117`). A provider VM is therefore
  `scope: "independent_unqualified"` over HTTPS. Its CA goes in `ca_file`,
  which replaces the system roots (`internal/publicationconfig/config.go:37-55`).
- **The contract tests** take their endpoint from `loadContractSettings`
  (`internal/snapshotstore/contract_integration_test.go:36` and
  `internal/snapshotstore/protection_integration_test.go:33`;
  `internal/snapshotstore/contract_env_test.go:134-141`). By default only an
  `http://127.0.0.1:` endpoint is accepted (`:144-147`). Since
  [#769](https://github.com/Shapehost/shapebox/pull/769) a TLS mode
  (`SHAPEBOX_TEST_S3_TLS=1`) takes a bare `https://` endpoint, a region,
  an owner-only credentials file and an optional
  `SHAPEBOX_TEST_S3_CA_FILE` (`:160-195`), and refuses a retention bucket
  without the `shapebox-test-` marker (`:165-167`) or one that holds
  anything outside the contract namespace
  ([S3 contract suite](../testing/s3-contract-suite.md#tls-mode-shapebox_test_s3_tls1)).
  P1 below is still written for the plaintext loopback path on the provider
  VM itself. A TLS run of P1 needs marked test buckets in place of
  `lw9-test-plain` and `lw9-test-ver`; until this runbook is changed for
  that, the report says that TLS was not part of the contract run.
- The protection tests **create and delete their own buckets**, including
  object-lock buckets, and delete versions with `BypassGovernanceRetention`
  (`internal/snapshotstore/protection_integration_test.go:55`, `:66`, `:72`).
  They need the test-administrator credential, never a node credential. The
  bucket-policy guard (below) must not cover the test buckets.

## Prerequisites

| Item | Requirement |
| --- | --- |
| Windows | LW1 passed; LW7 passed (the plan's LW9 prerequisite); H-OBJ answered |
| Provider VM | Installed and owned for this run, with its data on its own disk, its listener reachable from lab02 only, and its own systemd unit (the outage drill stops that unit) |
| Buckets | `PUB` (the publication bucket, versioning per OBJ-3; `PUB` stands for its real name, and S3 bucket names are lowercase) and two empty test buckets, `lw9-test-plain` (no versioning) and `lw9-test-ver` (versioning on), all created by the test administrator |
| Toolchain | Go test binaries built in a network-less container from release N's commit, as for the release |

## P1: contract suite on the provider

The suite (all `-tags integration`):

| Test | Checks |
| --- | --- |
| `TestContractCollectionRetainsSharedChunksOnRealS3` (`internal/snapshotstore/contract_integration_test.go:130`) | collection deletes only unreferenced chunks, manifest last |
| `TestContractMultipartCleanupOwnedOnlyOnRealS3` (`internal/snapshotstore/contract_integration_test.go:194`) | the stale multipart sweep aborts only owned keys under the prefix, and how the provider lists multipart uploads ([provider behaviour table](../operator/bucket-protection.md#stale-multipart-sweep)) |
| `TestContractMultipartConcurrentIDsOnRealS3` (`internal/snapshotstore/contract_integration_test.go:313`) | distinct uploads under one key expire independently of the committed object |
| `TestContractSweepCollectsCanceledUploadDebtOnRealS3` (`internal/snapshotstore/contract_integration_test.go:260`) | sweep collection of a canceled upload's chunks (SNP-28) |
| `TestContractBucketProtectionReportsProvider` (`internal/snapshotstore/protection_integration_test.go:88`) | versioning and object-lock reads, including unknown |
| `TestContractBucketWriterOnVersionedBucket` (`internal/snapshotstore/protection_integration_test.go:126`) | tamper and rollback refused on pinned reads; delete-marker removal recovers the pinned publication |

Build once, then run on the provider VM against its plaintext loopback
listener (interim; see above):

```bash
# Mac, release-N checkout, network-less container (module cache fetched first, as for the release):
CGO_ENABLED=0 GOOS=linux GOARCH=<the provider VM's uname -m as a Go arch> go test -c -tags integration -o /out/snapshotstore.test ./internal/snapshotstore
# Provider VM, as an unprivileged account; the test-admin credential is in $CRED, a 0600 file that account owns (line 1 key ID, line 2 secret), never typed on the command line:
SHAPEBOX_TEST_S3_ENDPOINT=http://127.0.0.1:<port> SHAPEBOX_TEST_S3_BUCKET=lw9-test-plain \
SHAPEBOX_TEST_S3_ACCESS_KEY_ID="$(sed -n 1p "$CRED")" SHAPEBOX_TEST_S3_SECRET_ACCESS_KEY="$(sed -n 2p "$CRED")" \
  ./snapshotstore.test -test.run '^TestContract' -test.v -test.count=1
```

Run it twice, with `lw9-test-plain` and then `lw9-test-ver`. Pass: every listed test
reports `PASS` (a `SKIP` is a failure of this step). The tests' own cleanup
reports nothing left under their prefixes. Record which multipart-listing
behaviour the provider shows. If the provider cannot serve plaintext on its
loopback next to its TLS listener, P1 waits until this step is written for
the TLS mode (above).

## P2: versioning and object-lock check on the node

1. Enable versioning on `PUB` per OBJ-3. Object lock, if chosen, needs a
   **default retention rule**: object lock without one counts as absent
   ([bucket-protection check](../operator/bucket-protection.md#bucket-protection-check)).
2. In release N's node configuration set `"publication_bucket_check": true`
   (`internal/nodeclient/client.go:62`). Both settings require
   `publication_reconciliation` (`internal/nodeclient/client.go:293`). This is
   a reviewed config change and node restart, done before the window.
3. Read `shapebox_node_publication_bucket_protection{control="versioning"}`
   and `{control="object_lock"}` from the node metrics on lab02. Pass: 1 for
   versioning, and 1 or 0 for object lock matching OBJ-3, never -1.
4. Negative: the test administrator suspends versioning on `PUB`. The node
   re-checks only once an hour (`cmd/node-agent/bucket_protection.go:23`), so
   keep versioning suspended until the gauge reads 0 (at most about 65
   minutes; if it has not changed by then, stop and report). Pass: the gauge
   reads 0, the input of `ShapeboxNodePublicationBucketVersioningNotEnabled`
   holds for its 15 minutes (`packaging/prometheus/node-agent-alerts.yml:187-188`;
   the gauge stays 0 until the next hourly check after re-enabling), and the
   node keeps publishing. While versioning is suspended, a delete removes the
   object outright instead of adding a delete marker. So run no
   `publication-delete`, cancel or collection during this step. Re-enable
   versioning, and record the suspend time, the time the gauge went to 0 and
   the re-enable time.
5. Then set `"require_bucket_versioning": true`
   (`internal/nodeclient/client.go:67`) and restart the node once. Pass: `run`
   starts. The refusal path (versioning off at start) is source-tested. Do not
   provoke it on install A's only node.

## P3: least-privilege credentials

Translate the three role policies and the bucket-policy guard from
[least privilege](../operator/bucket-protection.md#least-privilege-proposal)
into the provider's policy dialect. The JSON there is AWS IAM syntax; record
the provider's exact documents in the report. Then, with each role's
credential, issue the calls below from lab02. Use the provider's own S3 CLI;
the repository has no such client.

| Role | Must succeed | Must be denied |
| --- | --- | --- |
| Publisher/restorer (every node) | `PutObject`, `GetObject` under the prefix; `ListBucket`; `ListBucketMultipartUploads`; `AbortMultipartUpload`; optional `GetBucketVersioning`, `GetBucketObjectLockConfiguration`; `GetObject` of a **missing** key answers 404, not 403 | `DeleteObject`, `DeleteObjectVersion`, `PutBucketVersioning`, `PutLifecycleConfiguration`, any key outside the prefix |
| Collector (designated nodes) | the above plus `DeleteObject` (on `PUB` it adds a delete marker) | `DeleteObjectVersion`, `BypassGovernanceRetention` |
| Verifier (`control-plane-recovery`) | `GetObject`, `ListBucket`, 404 for a missing key | every write and delete |
| Any principal but break-glass (bucket guard) | — | `DeleteObjectVersion`, `PutBucketVersioning`, `PutBucketObjectLockConfiguration`, `PutLifecycleConfiguration`, `PutBucketPolicy`, `DeleteBucketPolicy` on `PUB` |

The deployed install keeps one credential per node until the collector record
exists ([least privilege, product change](../operator/bucket-protection.md#least-privilege-proposal)).
So P3 qualifies the policies, not a deployment.

## A1–A5: product acceptance on the provider (LW9)

On install A, with the node's backend pointed at `PUB`
([optional publication credentials](../runtime-installation.md#optional-publication-credentials)).
Use fresh fixture machines and the `shapebox user` publication commands of
[snapshot publications](../operator/publications.md).

| ID | Row | Steps | Pass |
| --- | --- | --- | --- |
| A1 | SNP-32 | publish a v2 (compressed) snapshot; interrupt cleanup by restarting the node agent mid-collection; then publish and abort a restore with `publication-restore-abort` | migration 0026 present; restore of the v2 publication verifies; the aborted restore keeps the publication and its charge |
| A2 | SNP-30 | `publication-delete`; watch `publication-retention` through grace and collection | tombstone, then a collection receipt; the object listing (test admin, `ListObjectVersions`) shows delete markers, not removed versions; charges released |
| A3 | SNP-28 | `publication-cancel` during upload; wait for the sweep | sweep receipt; no orphan chunk under the prefix; charge released |
| A4 | SNP-31 | the listings before and after A2 and A3 | every deleted key was unreferenced; shared chunks remain |
| A5 | SNP-27 (H-VM2) | revoke the source node; `publication-collection-reassign --to-node <lab03> --source-disposition source_revoked` | collection completes on lab03; the reassignment is audited |

## A6–A8: installed integrity, interruption and deletion cases (LW9)

These cases add installed-node evidence for three clauses of the M4 exit gate
(`docs/implementation-tracker.md:481`). Until now these clauses had only
contract, local-container or older-source evidence (the
[M0/M2/M4 exit-gate audit](../reports/m0-m2-m4-exit-gate-audit-2026-11-30.md#m4-b-single-host-work-to-start-now),
M4 (b)): detect corruption (A6), survive an interrupted upload (A7) and
survive a concurrent delete and restore (A8). They run on install A against
the provider, after A1–A4 and before A5, with release N. They close no row on
their own. They are single-host evidence, and the provider VM shares the LAN
parent with lab02.

Drivers, committed and pinned ([Pins of the LW9 drivers](#pins-of-the-lw9-drivers),
[`scripts/lab/lw9_lab02`](../../scripts/lab/lw9_lab02/README.md)), with unit
tests on a fake tree only; none has run on any host:

| Driver | Where | Does |
| --- | --- | --- |
| `lw9-store.sh` `MODE=observe` | lab02, QGA | read-only listing of every object version and delete marker under the project prefix; the target manifest's state, pin check and referenced chunks; with `NODE_STATE`, the pin the node journal holds |
| `lw9-store.sh` `MODE=verify` | lab02, QGA | signed GETs of the pinned manifest and both disks’ referenced objects |
| `lw9-store.sh` `MODE=tamper` / `repair` | lab02, QGA | A6: overwrite one chunk with one byte inverted, then put the saved original back. Only `PUT`; never a delete |
| `lw9-upload-kill.sh` | lab02, QGA | A7: one `SIGKILL` of the node agent while one upload is mid-way, judged with the node cgroup frozen |
| `lw9_restore_race.py` | the Mac | A8: restore, delete, second restore and the tombstone checks, all through `shapebox user` |
| `lw9-store-partition.sh` `MODE=drop` / `remove` | lab02, QGA | A8b (F-6): one owned `inet agents_cloud_drill` table that resets the node unit's UID's TCP to the store's addresses and port, until `MODE=remove` or its dead-man timer |

### What the source predicts

- **A6.** Restore admission is a control-plane transaction that never reads
  the store. It inserts a `pending` machine, its reservation and the restore
  reference (`internal/machines/publication_restore.go:253-274`). The node
  then authenticates the manifest pin before it creates scratch files, and
  checks every chunk digest while it writes scratch, before the helper seals
  the import (`internal/nodeclient/publication_restore.go:245-291`). A digest
  mismatch is `snapshot publication integrity mismatch`
  (`internal/snapshotexport/stream.go:12`). It is not a terminal state: the
  restore worker records the failure and retries
  (`internal/nodeclient/publication_restore.go:457-473`). So "refused before a
  machine is admitted" holds here only as "no import is sealed and no VMM is
  launched". On a node and control plane with SNP-56 (a) (owner answer to
  Q4) the restore then fails on its own: see the fourth consequence below.
  Before (a), the machine stays `pending` until `publication-restore-abort`.
  See owner question Q4 and [SNP-56](../security/findings-register.md#snp-56).
  Four consequences shape A6 and A8b. Each names the node agent's behaviour
  since [#932](https://github.com/Shapehost/shapebox/pull/932) (SNP-56 (b)
  and (c)) or since SNP-56 (a); a node built before it behaves as the
  "Before" note says:
  - The cause is logged once, typed and without error text. Each failed pass
    still prints `Publication restore incomplete; retaining exact import
    identity and reservations` and counts a `worker="publication_restore"`
    error. The first failure of an operation with a given class also prints
    `Publication restore failed: operation=<operation ID>
    class=integrity_mismatch attempt=1 retry_after=15s`
    (`cmd/node-agent/publication_restore_report.go:17-27`,
    `internal/nodeclient/publication_restore_failure.go:20-35`). The line
    holds no key, digest, backend setting or error text. Before: only the
    `Publication restore incomplete` line, and the cause was shown by the A6
    control (step 9) alone.
  - Each import retry reads the publication again from its first chunk, root
    disk first (`internal/snapshotexport/pipeline.go:282-310`), but a failed
    import of one operation is retried only after a backoff of 15 s that
    doubles up to 10 min (`internal/nodeclient/publication_restore_failure.go:85-95`).
    So in A6 step 6's 10 minutes the line repeats about six times, not every
    2 s. Before: every 2 s. `lw9-store.sh` tampers the first stored chunk of
    the root disk, so a retry stops at its first chunk read.
  - The worker handles the node's restores in operation-ID order, runs at
    most one import per pass, and goes on past a failing restore
    (`internal/nodeclient/publication_restore.go:366-453`). A held `M6` (A6)
    or A8b R1 no longer stops a later-sorted restore on lab02; an abort of the
    held restore is handled at the next pass, inside its backoff. Before: the
    worker returned at the first failure, so start no other publication
    restore on lab02 until the held one is aborted.
  - SNP-56 (a): the node reports every failed import, with its class, to the
    control plane (`/v1/nodes/publication-restores/failure`). The control
    plane counts the classes `integrity_mismatch` and `store_missing`; other
    classes neither count nor reset the count. At the fifth counted failure
    it requests the ordinary publication restore abort itself
    (`internal/machines/publication_restore_failure.go`), and the node drains
    and removes the import at its next pass, as for an operator's abort. With
    the import backoff the fifth import runs about 4 minutes after the first
    (0, 15, 45, 105, 225 s). The node prints `Publication restore failed
    terminally; releasing through abort: operation=… class=integrity_mismatch
    … counted=5` once; the restore operation ends `failed` with
    `failure.class` `integrity_mismatch`, the machine `deleted`, and the
    reservation, staging and publication reference are released. The control
    plane's `shapebox_publication_restore_failures_terminal_recent`
    rises and `ShapeboxPublicationRestoreFailedTerminally` fires.
    If the fifth reply is lost, check for the same terminal line on
    acknowledgement of the retry, even after release. Match the original
    import class and operation. An abort error may have its own cause
    line. The pending report lives only in memory while the command
    remains available. Record a missing line and any agent restart.
    Before:
    `pending` until an operator abort.
- **A7.** Chunks are created with `If-None-Match: *`
  (`internal/snapshotstore/s3.go:280`). The publication journal is written by
  temp file and rename, and a leftover `.pending-*` file is removed on read
  (`internal/nodeclient/publication_journal.go:95-154`). A restarted agent
  resumes the same publication ID. The command inbox is the one record family
  that is created empty first (`internal/nodeclient/journal_write.go:139-175`), so
  the kill is judged with the node cgroup frozen, as in the
  [LW4 create-kill tool](lw4-create-kill-tool.md).
- **A8.** A tombstone refuses new restores (`publicationNotTombstoned`,
  `internal/machines/publication_retention.go:149-158`, 409 `conflict`). A
  restore admitted before the tombstone keeps its reference until its runtime
  starts (`internal/machines/observations.go:250-254`), or until the machine
  is deleted or the restore aborted. `deferred_reason` is computed only when a
  due tombstone is handed out after grace
  (`internal/machines/publication_retention.go:462-487`). A restore that
  completes in seconds has therefore released its reference long before
  grace ends. To see `deferred_reason=restore_reference`, the restore must be
  held past grace. A8b holds it with a failure class that never counts
  toward SNP-56 (a) (owner decision 2026-12-06): the node agent alone cannot
  reach the store, so the restore stays `pending` for as long as that lasts.
  The A6 tamper no longer can: it makes the restore terminal after about
  4 minutes.

### Prerequisites of A6–A8

| ID | Prerequisite |
| --- | --- |
| Q-1 | Grace: `publication_retention_grace_seconds` for this window (owner question Q1). A2 needs the same answer |
| Q-2 | The test-administrator credential may `PUT` under `PUB`'s product prefix for A6 (owner question Q2) |
| F-1 | Four fresh fixture projects, `P6`, `P7`, `P8a` and `P8b`, each with one publication only. Chunks are shared within a project, so the A6 tamper refuses a project with any other manifest, and A7 needs an empty project |
| F-2 | A fixture snapshot per project whose data disk holds at least 256 MiB of incompressible data (about 32 chunks), written by guest exec, e.g. `dd if=/dev/urandom of=/data/lw9-fill bs=1M count=256` and `sync`. It lengthens the upload for A7 and the restore for A8a |
| F-3 | On lab02, root-owned: the OBJ-2 CA PEM (`CA_FILE`) and the test-administrator credential file (`CRED_FILE`: mode `0600`, line 1 key ID, line 2 secret), entered through the secret prompt, never shown |
| F-4 | `ENDPOINT`, `REGION`, `BUCKET`, `PREFIX` copied from the node's publication backend configuration; `NODE_STATE` from LW4 gap G3 |
| F-5 | Each case uses its own run ID, `RUN=lw9-<DAY>-a6`, `…-a7`, `…-a8a`, `…-a8b`. A driver records its claim per `RUN`, and a second claim is refused |
| F-6 | For A8b: the store-partition driver `scripts/lab/lw9_lab02/lw9-store-partition.sh`, built like [N1](m3-fault-drivers-p1-s1-v1-n1.md#n1-nodecp-partition) but aimed at the store (N1 itself cannot serve: its hold stops at 300 s and it accepts only the CP's address). One owned table `inet agents_cloud_drill`, chain `node_to_store` on the output hook (policy accept), one rule per address family: `meta skuid <NODE_UID> ip\|ip6 daddr <STORE_ADDRS> tcp dport <port> counter reject with tcp reset`, commented with the `RUN`. Only the node unit's UID (61002) and only the store's addresses and port match: the control plane path, SSH, the helper, `lw9-store.sh` (root) and every other host keep their traffic. It refuses unless the node unit is active, every process with that UID runs in it, `ENDPOINT` equals the running node's publication destination endpoint (read from its credential directory; never a credential), `STORE_ADDRS` are canonical unicast addresses (no wildcard) and exactly what the endpoint's host resolves to, none of them with the port is the control plane's (`server_url`), the table does not exist (another driver's rule) and no other `agents-cloud-drill-*` unit is loaded. It arms the dead-man timer `agents-cloud-drill-f6-<RUN>.timer` (`HOLD_S`, at most 10,800 s) before it adds the table, and returns once the table is listed back. `MODE=remove` deletes only this `RUN`'s table, verifies it absent, then disarms the timer. Drop is idempotent per `RUN` (`already_held`), remove is repeatable (`already_removed`), a lifted `RUN` is never applied again; `DRY_RUN=1` checks and prints the plan only. Receipts: the payload's JSON and `/run/agents-cloud-lab/lw9/<RUN>/f6-{drop,held,remove}.json` (start, rule handles, targets, timer due time, lift time and how). Pinned in the table at the end of this runbook. Unit tests on fakes; in the review of #965 the driver's own ruleset and ownership check also ran against real nftables 1.0.9 (Ubuntu 24.04) and 1.1.3 (Debian trixie) in a throwaway container network namespace: `nft -c` and `nft -f` accept it, the real JSON listing is accepted as owned, a second `create table` and an existing foreign table are refused, and uid 61002 gets a reset (new and established, IPv4 and IPv6) only to the listed addresses and port, root and uid 61003 do not. Never run on lab02 |

Shell set-up on the Mac (values only, no secret):

```bash
STORE=(ENDPOINT=https://<provider>:<port> REGION=<region> BUCKET=<PUB> PREFIX=<prefix> CA_FILE=<lab02 CA path> CRED_FILE=<lab02 credential path>)
X="$K/scripts/lab/lw9_lab02"
obs() { compose "$E/$1.sh" "$X/lw9-store.sh" BOOT_ID=$BOOT RUN=$2 MODE=observe "${STORE[@]}" PROJECT=$3 PUBLICATION=$4 MANIFEST_SHA256=${5:-none} NODE_STATE=$NODE_STATE; send "$E/$1" "$E/$1.sh"; }
# pass for every observe: qga exit 0, "observation":"complete"
```

### Verify stored objects

Within an approved LW9 window, use the same project, publication, run
and boot pins as the observation. Set `MODE=verify`, `NODE_STATE=none`
and `MANIFEST_SHA256` to the verified control plane digest. Omit
`LAB_CONFIRM`. Budget for up to 512 stored chunks of 8 MiB each per scan
and two manifest reads of at most 1 MiB each. The 600 second check
requires at least one stored object per disk and at most 512 total
extents. Each shared key is read once and credited to both disks.

For A6 run this check after step 2 and after repair in step 8. Require
exit 0, `observation=verified`, the original pin and equal positive
`referenced` and `verified` counts under each of `target.disks.root` and
`target.disks.data`. During the fault at step 4 require exit 3 with
`target.fault_count=1` and the exact approved key in `target.faults`.
For corruption require HTTP 200 and `integrity_mismatch`. A separately
approved missing-object case requires HTTP 404 and `store_missing`.
The signed GET must return one direct `NoSuchKey` code in the S3 error
document. Any key or bucket in that response must match the request.
An empty 404, a missing bucket or duplicate framing headers cannot prove
object absence. The upload interruption driver also confirms a HEAD 404
with a signed GET. Its four-second verification timer covers the frozen
checks. If verification times out, require thaw and investigate the fault
before proceeding.
Any other failure, missing target, timeout or changed manifest leaves
the scan inconclusive. Keep the approved repair and cleanup procedure
in effect even if verification fails.

This checks stored lengths and hashes using the test administrator.
It cannot establish node access, decompressed disk contents, an atomic
store view, source power state or guest boot. Keep the restore tests.

### A6: a tampered chunk is refused before any import

1. In `P6`, publish the fixture snapshot (`shapebox user snapshot-publish
   --project $P6 --snapshot $S6 --request a6-pub`). Wait for `verified`.
2. `obs a6-observe-0 $RUN6 $P6 $PUB6`. Read the pin from
   `node_journal.decision_manifest_sha256`. It must equal
   `node_journal.result_manifest_sha256` and `target.manifest_sha256`, and
   `target.referenced_current` must equal `target.referenced_chunks`. Set
   `PIN6` to it.
3. Tamper:

   ```bash
   compose "$E/a6-tamper.sh" "$X/lw9-store.sh" BOOT_ID=$BOOT RUN=$RUN6 MODE=tamper "${STORE[@]}" PROJECT=$P6 PUBLICATION=$PUB6 \
     MANIFEST_SHA256=$PIN6 NODE_STATE=none LAB_CONFIRM=--lab-confirm=a6:$PUB6:$RUN6
   send "$E/a6-tamper" "$E/a6-tamper.sh"   # pass: exit 0, "verdict":"tampered"
   ```

   Record `tamper.key`, both version IDs and both digests.
4. `obs a6-observe-1 …` with `PIN6`. Expected: `target.pin` `match`, since
   the manifest is untouched; `chunks.noncurrent_versions` one higher.
5. Restore: `shapebox user publication-restore --project $P6 --publication $PUB6
   --request a6-r1`. Record the machine `M6`, which is `pending`.
6. For 10 minutes, every minute: `shapebox user machines --project $P6`. Read
   the node and helper journals once at the end, as the M3 fresh cycle reads
   them. On a node and control plane with SNP-56 (a) the pass is different:
   `M6` is `pending` for about 4 minutes and then `deleted`; the restore
   operation (`shapebox user operation …`) is `failed` with `failure.class`
   `integrity_mismatch` and `failure.attempts` 5; the node journal shows the
   terminal line once; the step 7 release checks hold without step 7, whose
   abort is then refused with `conflict` (record it and go on to step 8).
   Every other check of this step stays. Before (a): pass when `M6` stays
   `pending`. The node journal repeats `Publication
   restore incomplete; retaining exact import identity and reservations`
   (at the import backoff, see above). A node with SNP-56 (b) also prints
   `Publication restore failed: operation=<M6's restore operation>
   class=integrity_mismatch attempt=1 …` exactly once; the integrity error
   text itself is never logged. And
   `shapebox_node_worker_errors_total{worker="publication_restore"}`
   rises. The node's `shapebox_node_helper_call_duration_seconds` shows no
   new `publication_restore_seal` call, and the helper journal no runtime start
   for `M6`'s operation. Run the LW4 read set
   ([LW4 §B](lw4-create-family-kills.md#b-names-and-reads)): no VMM, no
   namespace and no cgroup leaf exist for it.
7. Abort: `shapebox user publication-restore-abort --project $P6 --machine $M6
   --request a6-abort`. Pass: the abort completes. The machine's compute and
   the restore staging are released: `shapebox_capacity_reserved` and
   `shapebox_storage_holds{kind="restore_staging"}` return to their values
   from before step 5. The publication stays `verified` with its remote
   charge (A1's rule).
8. Repair (`MODE=repair`, same values and confirmation). Pass: exit 0,
   `"verdict":"repaired"`. Then `obs a6-observe-2 …`: `target.pin` `match`,
   all referenced chunks current.
9. Control: `publication-restore` again (`--request a6-r2`). It must reach
   `running`, which shows the refusal in step 6 came from the tamper. Delete
   that machine.

Stop: `M6` reaches `running`, or the helper seals an import while the chunk is
tampered (a finding: corrupt bytes accepted). A pending `M6` without the
repeated `Publication restore incomplete` line and a rising
`worker="publication_restore"` error count is not a pass. Record it and stop.
If the control in step 9 does not reach `running`, the hold in step 6 is not
attributed to the tamper: record it and stop.

### A7: node-agent kill in the middle of an upload on release N

1. `obs a7-observe-0 $RUN7 $P7 00000000000000000000000000000000` (a placeholder
   publication ID; the listing covers the whole project). Expected: no key
   under the project, and `target.manifest` `absent`.
2. Start the upload: `shapebox user snapshot-publish --project $P7 --snapshot
   $S7 --request a7-pub`. Record `PUB7`. At once, send the trigger:

   ```bash
   compose "$E/a7-kill.sh" "$X/lw9-upload-kill.sh" BOOT_ID=$BOOT RUN=$RUN7 "${STORE[@]}" PROJECT=$P7 PUBLICATION=$PUB7 \
     NODE_STATE=$NODE_STATE WAIT_S=600 LAB_CONFIRM=--lab-confirm=a7:$PUB7:$RUN7
   send "$E/a7-kill" "$E/a7-kill.sh"
   ```

   Pass: exit 0, `"verdict":"killed"`, `kill_proof` with `ExecMainCode` 2
   and `ExecMainStatus` 9, `unit_after` active with a new `MainPID`,
   `chunks_before_freeze` ≥ 1 and `after.manifest_present` false.
   `missed:passed` means the upload finished first. Use a larger F-2 disk,
   a fresh project and a new `RUN` suffix. Any other `missed:*` changed
   nothing: rerun once with a new `RUN`.
3. Wait for `PUB7` to be `verified` (`shapebox user publication --project $P7
   --publication $PUB7`, at most 30 minutes). Pass: the same publication ID
   is verified exactly once, and no new publication appears for the snapshot.
4. `obs a7-observe-1 $RUN7 $P7 $PUB7 <pin from node_journal>`. Pass: the
   manifest has one version and no delete marker (written once, last);
   `target.pin` `match`; every referenced chunk current;
   `chunks.noncurrent_versions` and `chunks.delete_markers` 0 (no chunk
   rewritten after the restart).
5. Restore `PUB7` (`--request a7-r1`), wait for `running`, then delete the
   machine.

Stop: a second manifest version; a verified publication with a referenced
chunk missing; a second publication ID; the node agent not active again
within 60 s, or refusing its command inbox (the journal shows `invalid
persisted command`). The [worker-crash run](../reports/m4-publication-worker-crash-2026-11-13.md)
of 13 Nov is the older-source counterpart.

### A8: a delete during an admitted restore

Mac environment for the driver (no secret; shapebox reads its own session):

```bash
A8=(VMCTL=<release N shapebox> VMCTL_STATE=<shapebox state dir> EVIDENCE=$E)
```

The Mac driver writes a version 2 receipt. It records action, request, exit
status, classified errors, inventory counts, R1 state, restore and deletion
operation IDs, retention timestamps and the abort state. Keep the receipt
private and inspect it before sharing.
Raw command replies, diagnostics, unrelated machine IDs and nested abort
commands are excluded. Version 1 receipts may contain these and must stay
private. The original driver and test are preserved at `99efeece1`.

Keep the fixture project idle except for this drill. The driver calls
`shapebox user machines --view all` without `--limit` or `--after` so the
client reads all pages, including deleted machines. Each page is a separate
read. An unexpected cursor, duplicate ID or foreign project stops the drill.
Require `inventory_unchanged=true` across R2. Equal counts alone cannot
prove the same machines remained.

Keep the private `a8-start-$RUN.json` in the evidence directory for both
variants. Before any after-grace call, the driver requires a successful
start for the same run, variant, project and publication. The delete reply
and final start observation must agree on the deletion operation and
nanosecond grace deadline. The live tombstone must still match both.
Missing or mismatched start evidence cannot qualify a later collection.

Check the Mac clock against the control plane before starting. The driver
compares the recorded `grace_until` with the Mac clock at nanosecond precision
for both after-grace and release. A missing deadline, a revoked tombstone or a
future deadline cannot pass. Collection must start at or after the grace
deadline and must finish at or after its recorded start. Polls use a monotonic
deadline. A reply received after `WAIT_S` cannot establish success, even if
the request began in time.

**A8a, the restore keeps its authority** (`P8a`, a verified `PUB8a` from F-2):

1. `obs a8a-observe-0 $RUN8A $P8a $PUB8a <pin>`.
2. `env "${A8[@]}" RUN=$RUN8A PROJECT=$P8a PUBLICATION=$PUB8a VARIANT=complete
   PHASE=start WAIT_S=900 LAB_CONFIRM=--lab-confirm=a8:$PUB8a:$RUN8A
   /usr/bin/python3 -I "$X/lw9_restore_race.py"`. Pass: exit 0. In the
   receipt: R1 `pending` after the delete returned, R2 refused with
   `conflict` and no machine added, R1 `running` within `WAIT_S`, and the
   tombstone not started. Every inventory observation of R1 must name
   its original operation as both owner and current operation.
   `missed:restore_finished` means the restore
   finished before the delete. The tombstone then stands: leave it, and
   repeat with a new project, a larger disk and a new `RUN` suffix.
3. After `grace_until`: the same command with `PHASE=after-grace WAIT_S=3600`.
   Require `collected_at` to be set. Once observed, the collection start
   and completion times must remain present and represent the same
   instants on every subsequent poll. Then `obs a8a-observe-1 …`. The manifest and
   every chunk show a delete marker as current. Every version listed in
   step 1 is still listed: delete markers, not removed versions (A2's rule).
4. R1's machine still runs from its private disks. Delete it at teardown.

**A8b, a held restore defers collection** (`P8b`, a verified `PUB8b`):

The hold is a store partition of the node agent alone (owner decision
2026-12-06, F-6), not a tamper. Every import of R1 then fails with
`store_unreadable`, `backend_unavailable` or `timeout`. SNP-56 (a) counts
none of these, so R1 never becomes terminal. `PUB8b` is not tampered with.
`lw9-store.sh` runs as root, not as the node unit's UID, so its observations
still reach the store. The node agent is also the collector, so nothing on
lab02 may need the store during the hold. Run A8b after A8a step 3 has passed,
and start no other publication, restore or collection on lab02 until step 5
removes the partition.

1. `obs a8b-observe-0 $RUN8B $P8b $PUB8b <pin>`.
2. Partition with the F-6 driver. `STORE_ADDRS` is every address the
   `ENDPOINT` host resolves to on lab02, comma-separated (`getent ahosts
   <host>`; the driver refuses any other set), and `<port>` is `ENDPOINT`'s:

   ```bash
   F6=(BOOT_ID=$BOOT RUN=$RUN8B NODE_UID=61002 ENDPOINT=https://<provider>:<port> STORE_ADDRS=<addresses> \
     LAB_CONFIRM=--lab-confirm=f6:61002:<addresses>:<port>:$RUN8B)
   compose "$E/a8b-f6-dry.sh" "$X/lw9-store-partition.sh" "${F6[@]}" MODE=drop HOLD_S=7200 DRY_RUN=1
   send "$E/a8b-f6-dry" "$E/a8b-f6-dry.sh"     # pass: exit 0, "verdict":"dry_run"; nothing written
   compose "$E/a8b-f6-drop.sh" "$X/lw9-store-partition.sh" "${F6[@]}" MODE=drop HOLD_S=7200
   send "$E/a8b-f6-drop" "$E/a8b-f6-drop.sh"   # pass: exit 0, "verdict":"held"
   ```

   Pass: `rule_handles` set, `table_listed_after` true and
   `store_connections_after` 0: the node agent holds no established
   connection to the store's addresses and port. Record `deadman.due_utc`:
   step 5 must finish before it. A repeat of the same command answers
   `already_held` and changes nothing. A refusal changed nothing.
3. `… VARIANT=held PHASE=start WAIT_S=300 …`. Pass: R1 is admitted and
   stays `pending`. R2 is refused with `conflict`. Record `r1_machine`. Then
   `shapebox user snapshot-recovery --project $P8b --json`: R1's restore has
   `failure.last_class` one of the three classes above,
   `failure.terminal_failures` 0 and `failure.terminal` false. The node
   journal shows `Publication restore failed: … class=<that class>
   attempt=1 …` once, and no `failed terminally` line.
4. After `grace_until`, and once a collection pass has run (the collector
   polls; allow 15 minutes): `… PHASE=after-grace WAIT_S=60 …`. Pass:
   `deferred_reason` `restore_reference` and no `collection_started_at`.
   The driver checks the live recovery view for the original R1 machine,
   restore operation and publication, still pending with its reference held.
   If the result is `missed:not_deferred_yet`, preserve that receipt and wait
   15 minutes. Retry in a fresh private evidence directory with a mode 0600
   copy of the exact start receipt, keeping the original run ID. Confirm
   matching SHA-256 digests before retrying. `obs a8b-observe-1 …` must show
   nothing deleted. The recovery view still shows `failure.terminal_failures` 0.
5. Release in this order. The abort does not read the store, but
   collection does.
   1. Start `… PHASE=release MACHINE=<r1_machine> WAIT_S=3600 …` in the
      original evidence directory. Keep the private `a8-start-$RUN8B.json`
      receipt there. Release checks that the held start passed for this run,
      machine, project, publication, deletion operation and grace deadline.
      Earlier receipts without operation IDs cannot authorize release.
      It then verifies that the admitted R1 operation is the unique pending
      restore for this machine with its reference held and abort eligible in
      `snapshot-recovery --json`. A mismatch stops the driver before abort.
      The reply must match that restore operation, machine, project and
      publication. On refusal or failure, inspect the live state and follow
      the F-6 cleanup procedure before the dead-man deadline.
   2. From a second shell, wait until `shapebox user machines --project $P8b`
      shows R1's machine `deleted`. The abort has then released it.
   3. Remove the partition: `compose "$E/a8b-f6-remove.sh"
      "$X/lw9-store-partition.sh" "${F6[@]}" MODE=remove`, then `send`. Pass:
      exit 0, `"verdict":"removed"`, `removed` `verified` and
      `deadman_after_disarm` `inactive`. `removed` `already_absent` with
      `deadman_ran_utc` set means the dead-man timer ended the hold: compare
      it with the time R1's machine read `deleted` (see Stop below).

   Pass: the abort is accepted and the tombstone is collected. R1's restore
   operation is `canceled`: an operator abort, not a terminal failure.
   `obs a8b-observe-2 …`: delete markers as current, no version removed.

Stop: R2 admitted (a finding: a tombstone did not fence a new restore);
collection started while R1's reference was held (a finding); R1 `running`
in A8b; any version removed by a product credential. A
`failure.terminal_failures` above 0, a `failed terminally` line or a `failed`
restore operation in A8b is a finding: the hold class counted against
SNP-56 (a)'s rule. If the partition ended before R1's machine read `deleted`
(the dead-man timer fired, or the table was removed early), R1 can import and
start. Record that as missed, not as a finding: abort R1 if it is still
`pending`, and repeat with a new project and a new `RUN` suffix (the driver
never applies a lifted `RUN` again). An F-6 exit 4 (the timer could not be
armed, the table was not exactly this `RUN`'s after the add, a removal failed,
or `deadman_MISSING`: a held table without its timer) is a stop: run
`MODE=remove` until it answers `removed` or `already_removed`; a removal that
keeps failing leaves the timer armed, which deletes the table at
`deadman.due_utc`.

### Owner questions for A6–A8

The drivers and steps above work for any answer. Each answer is recorded
verbatim in the report.

- **Q1 (grace).** A2 and A8 wait for collection, and the default grace is
  7 days. Lower `publication_retention_grace_seconds` to its minimum,
  3,600 s, on install A's control plane for LW9? That is a reviewed
  configuration change and a CP restart before the window, restored after it.
- **Q2 (H-OBJ, OBJ-4).** A6 writes a chunk object under `PUB`'s product
  prefix with the test-administrator credential. If the P3 bucket guard
  denies `PutObject` there to everyone but break-glass, A6 needs either the
  break-glass principal or an exemption for the test administrator. Which?
- **Q3 (H-OBJ, OBJ-3).** With versioning, A6 leaves the tampered
  bytes as a noncurrent version. With object lock they cannot be removed
  before retention ends. The repair puts the original bytes back as a new
  version, and never uses `DeleteObjectVersion`. Acceptable?
- **Q4 (product). Answered 2026-12-05** (decisions brief batch C, S8): a
  typed terminal failure only for `integrity_mismatch` and `store_missing`,
  after about 5 attempts, with automatic release through the abort path.
  Built as SNP-56 (a) (see A6 above and register row
  [SNP-56](../security/findings-register.md#snp-56)). The question was: an
  integrity mismatch on restore has no terminal state; the machine stays
  `pending`, the node retries with a backoff, and only
  `publication-restore-abort` releases it. Is "never sealed, never launched,
  released by abort" enough for the gate's "detect corruption", or should a
  restore fail on its own with a typed reason?

Not covered here: the same-node restore regression of `c61e0da5391d` with
the source machine and local snapshot deleted, which the audit also lists.

## O1: object-store outage during publication (LW10)

Drill `m7-object-store-outage` (`internal/resiliencedrill/catalog.go:185`;
procedure in [resilience drills](resilience-drills.md#m7-object-store-outage--object-store-outage-during-publication)).

1. `go run ./cmd/lab-resilience-drill template m7-object-store-outage > O1.json`
   (usage: `cmd/lab-resilience-drill/main.go:16`).
2. Start a publication of a stopped machine's multi-chunk snapshot. When the
   test-admin listing shows at least one chunk and no manifest, stop the
   provider's own unit on its VM. Record `fault_injected_at`.
3. Keep it down for at least three publication worker passes. Record the
   listing (when it comes back), the CP publication state and the node
   journal.
4. Start the unit again (`fault_cleared_at`). Pass, per the drill: the same
   publication identity resumes, reuses the stored chunks and completes
   exactly once, and the manifest is written last.
5. Variants, each a new publication: down before the first PUT; down at the
   manifest write.
6. Fill and run `go run ./cmd/lab-resilience-drill validate O1.json`.
   Source-level twin: `TestPublicationObjectStoreOutageNeverMarksDurableAndResumes`
   (`internal/nodeclient/publication_outage_test.go:96`).

## Stop conditions

- A contract or protection test `FAIL` or `SKIP`.
- A role credential succeeds at a call that must be denied. Stop, rotate
  that credential, and report.
- A publication marked verified while the provider is down, or a manifest
  object present before every chunk.
- Any deletion of an object version by a product credential.
- The stop conditions of A6, A7 and A8 above, and any driver exit 4.
- The general M3 stop conditions for every lab02 step.

## Teardown

First, for A6–A8: run the A6 repair if A6 ended before step 8; run the
A8b store partition's `MODE=remove` (F-6 driver, A8b's `RUN`; it is
repeatable) unless step 5 already answered `removed`; abort any restore still `pending`; delete the machines A6–A8 created. Then check that
no A6–A8 machine, restore staging or reservation is left (A1's rules). Remove
`/run/agents-cloud-lab/lw9/` on lab02 after the evidence is copied: it
holds a copy of one chunk.

Delete every fixture publication through the typed path. The test
administrator removes `lw9-test-plain`, `lw9-test-ver` and any bucket the protection
tests left (names `sec04-…`), and checks that `PUB`'s listing under the test
prefixes is empty. Keep the provider, `PUB` and the node's backend for LW10
and LW11 unless the window is the last one. Remove the test-administrator
credential file from lab02 and the provider VM.

## Evidence and report

`docs/reports/lw9-object-store-<DAY>.md`, one PR against integration: OBJ-1
to OBJ-4 verbatim (with no secret values); provider version and TLS CA hash;
P1 output per bucket and the multipart behaviour found; P2 gauge values and
times; the P3 call matrix with each answer; the A1–A5 receipts and
listings; the A6–A8 driver receipts (each payload's JSON, the A8 receipts
from `$E`, version 2 only), every `lw9-store.sh` observation, the reviewed
restore outcomes and machine states, and the answers to Q1–Q4; the validated O1 record. It states that the provider VM shares the
LAN parent with lab02, so nothing here is off-host durability, and that
TLS was not part of P1 unless P1 ran in the contract suite's TLS mode.

## Pins of the LW9 drivers

Checked by `scripts/lab/test_lw9_lab02_pins.py`: each row equals the SHA-256
of the file in this checkout. A changed file needs review and a new row before
it is sent or run.

| File | SHA-256 |
| --- | --- |
| `scripts/lab/lw9_lab02/lw9-store.sh` (observe and verify read-only, tamper and repair mutating) | `317da8eb76643560388d60677cb356f75ebe55cde8a9ea109cc4652d24499b7d` |
| `scripts/lab/lw9_lab02/lw9-upload-kill.sh` (mutating) | `33b58ce4910dbbf80327f165608f73f2d4f1b6d1311f454db617b2814e499ef8` |
| `scripts/lab/lw9_lab02/lw9_restore_race.py` (control-plane calls) | `af4bbc9d367b24a6f73316accbb76b790b638437f6ed735d9febc4abfad39d7a` |
| `scripts/lab/test_lw9_lab02.py` (tests) | `9e52549ac7515afcbe3cff376f25f962cb91c0b487508ada9a373cb587312cf7` |
| `scripts/lab/lw9_lab02/lw9-store-partition.sh` (F-6, mutating) | `5e389c9dc08cc804fefacca25899031b960cc983cf933b5761a7fa83819ae43d` |
| `scripts/lab/test_lw9_lab02_store_partition.py` (tests) | `b9e5a3762d896beaac209e3ac5e5e19e9ba7e17fcc775f596d68e758333709d9` |
