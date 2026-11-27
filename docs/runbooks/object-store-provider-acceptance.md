# Object-store provider acceptance (LW9, LW10 object-store drill; SNP-02, H-OBJ)

Status: **NOT DRILLED.** Reviewed source and plan only. No provider has been
qualified, and this page credits no register row. It is the "installed
provider acceptance runbook" that the [lab evidence plan](../lab-evidence-plan.md)
lists as missing for **LW9** (`docs/lab-evidence-plan.md:103`). It also
covers the object-store outage drill of **LW10** (`docs/lab-evidence-plan.md:104`).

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

## Human inputs (H-OBJ and its parts)

The delegate records each answer verbatim and stops if one is missing.

| ID | Decision | Brief recommendation | Form |
| --- | --- | --- | --- |
| OBJ-1 | Provider and version | MinIO in a VM now; Hetzner Object Storage later (`docs/decisions-brief.md:31`) | product, exact release, VM name, and that the VM is on the same LAN parent (so this is **not** off-host durability) |
| OBJ-2 | TLS: server certificate and CA for the provider endpoint | a lab CA whose certificate the node pins with `ca_file` | the public CA PEM's SHA-256 |
| OBJ-3 | Versioning required, object lock for the publication bucket, noncurrent-version retention | versioning required; object lock only for the audit-anchor bucket | yes/no for each; retention days |
| OBJ-4 | Credentials | three roles plus a separate test administrator, never shown in chat or Git | entered through the secret prompt into root-only files |
| H-VM2 | lab03 node | for A5 only | as in the plan |

## Why the node and the contract suite need different setups

- **Node destinations** must be HTTPS unless they are loopback HTTP with
  `allow_loopback_http`, and only `scope: "local"` may use loopback HTTP
  (`internal/publicationconfig/config.go:61`; the endpoint rule is
  `internal/snapshotstore/s3.go:95-100`). A provider VM is therefore
  `scope: "independent_unqualified"` over HTTPS. Its CA goes in `ca_file`,
  which replaces the system roots (`internal/publicationconfig/config.go:37-45`).
- **The contract tests** accept only an `http://127.0.0.1:` endpoint
  (`internal/snapshotstore/contract_integration_test.go:35-41` and
  `internal/snapshotstore/protection_integration_test.go:34-39`). They cannot
  test the provider's TLS endpoint as it stands. **MISSING:** a small,
  reviewed source change that lets both helpers take an `https://` endpoint
  with an `AGENTS_CLOUD_TEST_S3_CA_FILE`, still refusing any non-test bucket
  name. Until it merges, P1 runs over a plaintext loopback path on the
  provider VM itself (below), and the report says that TLS was not part of
  the contract run.
- The protection tests **create and delete their own buckets**, including
  object-lock buckets, and delete versions with `BypassGovernanceRetention`
  (`internal/snapshotstore/protection_integration_test.go:56`, `:63`, `:69`).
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
| `TestContractCollectionRetainsSharedChunksOnRealS3` (`internal/snapshotstore/contract_integration_test.go:120`) | collection deletes only unreferenced chunks, manifest last |
| `TestContractMultipartCleanupOwnedOnlyOnRealS3` (`internal/snapshotstore/contract_integration_test.go:184`) | the stale multipart sweep aborts only owned keys under the prefix, and how the provider lists multipart uploads ([provider behaviour table](../operator/bucket-protection.md#stale-multipart-sweep)) |
| `TestContractSweepCollectsCanceledUploadDebtOnRealS3` (`internal/snapshotstore/contract_integration_test.go:250`) | sweep collection of a canceled upload's chunks (SNP-28) |
| `TestContractBucketProtectionReportsProvider` (`internal/snapshotstore/protection_integration_test.go:85`) | versioning and object-lock reads, including unknown |
| `TestContractBucketWriterOnVersionedBucket` (`internal/snapshotstore/protection_integration_test.go:123`) | tamper and rollback refused on pinned reads; delete-marker removal recovers the pinned publication |

Build once, then run on the provider VM against its plaintext loopback
listener (interim; see above):

```bash
# Mac, release-N checkout, network-less container (module cache fetched first, as for the release):
CGO_ENABLED=0 GOOS=linux GOARCH=<the provider VM's uname -m as a Go arch> go test -c -tags integration -o /out/snapshotstore.test ./internal/snapshotstore
# Provider VM, as an unprivileged account; the test-admin credential is in $CRED, a 0600 file that account owns (line 1 key ID, line 2 secret), never typed on the command line:
AGENTS_CLOUD_TEST_S3_ENDPOINT=http://127.0.0.1:<port> AGENTS_CLOUD_TEST_S3_BUCKET=lw9-test-plain \
AGENTS_CLOUD_TEST_S3_ACCESS_KEY_ID="$(sed -n 1p "$CRED")" AGENTS_CLOUD_TEST_S3_SECRET_ACCESS_KEY="$(sed -n 2p "$CRED")" \
  ./snapshotstore.test -test.run '^TestContract' -test.v -test.count=1
```

Run it twice, with `lw9-test-plain` and then `lw9-test-ver`. Pass: every listed test
reports `PASS` (a `SKIP` is a failure of this step). The tests' own cleanup
reports nothing left under their prefixes. Record which multipart-listing
behaviour the provider shows. If the provider cannot serve plaintext on its
loopback next to its TLS listener, P1 waits for the source change.

## P2: versioning and object-lock check on the node

1. Enable versioning on `PUB` per OBJ-3. Object lock, if chosen, needs a
   **default retention rule**: object lock without one counts as absent
   ([bucket-protection check](../operator/bucket-protection.md#bucket-protection-check)).
2. In release N's node configuration set `"publication_bucket_check": true`
   (`internal/nodeclient/client.go:62`). Both settings require
   `publication_reconciliation` (`internal/nodeclient/client.go:264`). This is
   a reviewed config change and node restart, done before the window.
3. Read `agents_cloud_node_publication_bucket_protection{control="versioning"}`
   and `{control="object_lock"}` from the node metrics on lab02. Pass: 1 for
   versioning, and 1 or 0 for object lock matching OBJ-3, never -1.
4. Negative: the test administrator suspends versioning on `PUB`. The node
   re-checks only once an hour (`cmd/node-agent/bucket_protection.go:23`), so
   keep versioning suspended until the gauge reads 0 (at most about 65
   minutes; if it has not changed by then, stop and report). Pass: the gauge
   reads 0, the input of `AgentsCloudNodePublicationBucketVersioningNotEnabled`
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
Use fresh fixture machines and the `vmctl user` publication commands of
[snapshot publications](../operator/publications.md).

| ID | Row | Steps | Pass |
| --- | --- | --- | --- |
| A1 | SNP-32 | publish a v2 (compressed) snapshot; interrupt cleanup by restarting the node agent mid-collection; then publish and abort a restore with `publication-restore-abort` | migration 0026 present; restore of the v2 publication verifies; the aborted restore keeps the publication and its charge |
| A2 | SNP-30 | `publication-delete`; watch `publication-retention` through grace and collection | tombstone, then a collection receipt; the object listing (test admin, `ListObjectVersions`) shows delete markers, not removed versions; charges released |
| A3 | SNP-28 | `publication-cancel` during upload; wait for the sweep | sweep receipt; no orphan chunk under the prefix; charge released |
| A4 | SNP-31 | the listings before and after A2 and A3 | every deleted key was unreferenced; shared chunks remain |
| A5 | SNP-27 (H-VM2) | revoke the source node; `publication-collection-reassign --to-node <lab03> --source-disposition source_revoked` | collection completes on lab03; the reassignment is audited |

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
- The general M3 stop conditions for every lab02 step.

## Teardown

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
listings; the validated O1 record. It states that the provider VM shares the
LAN parent with lab02, so nothing here is off-host durability, and that
without the contract-suite source change TLS was not part of P1.
