# Publication bucket protection (SEC-04)

> **Status: source and local-test evidence only.** Nothing on this page has
> been checked against a real object-store provider. Which provider to use, and
> whether versioning or object lock is required, is a human decision (D-05 in
> the [findings register](../security/findings-register.md#human-only-decisions-blocking-closure)).
> The policies below are proposals. No deployment, installer or credential
> layout was changed.

This page covers four things:

- who can write to and delete from the publication bucket;
- what a writer holding those credentials (a compromised node, or anyone with
  a node's credentials) can do, and what readers detect;
- the optional bucket-protection check;
- a least-privilege split of the credentials.

## Who holds bucket credentials

| Component | Credential | Calls it makes | Where |
| --- | --- | --- | --- |
| Every node with `publication_reconciliation` | One access key per destination, in the protected backend file (`credentials_file`). The installer gives every node the same path. | `PutObject` with `If-None-Match: *`, `GetObject`; except for named publishers, at most every 6 h whenever the control plane has no collection for it, `ListMultipartUploads` and `AbortMultipartUpload` for uploads older than 24 h (stale multipart sweep, `internal/nodeclient/publication_collection.go:21-24`, `:87`); as collector also `DeleteObject` and `ListObjectsV2`. With `publication_bucket_check`: `GetBucketVersioning`, `GetObjectLockConfiguration` | `internal/publicationconfig/config.go:218` (`Load`), `internal/serviceinstall/publication_config.go:104`, `internal/serviceinstall/apply.go:344`, `cmd/node-agent/main.go:288` |
| `control-plane-recovery` (artifact verification) | The same backend files, given with `--publication-backend` | `GetObject` only | `cmd/control-plane-recovery/main.go:225-230`, `internal/cprecovery/artifacts.go:297` |
| The control plane service | None. It records manifest digests and hands out collection plans, but never contacts the bucket. | — | — |

The control plane can make **any** node with the destination configured the
collector. It does not record which nodes hold which credentials
([known gaps](known-gaps.md#snapshot-publications)). So today every node's
credential must be allowed to delete.

## Every write and delete

| Call | Object | Where |
| --- | --- | --- |
| `PutObject` with `If-None-Match: *` (never overwrites) | chunk, then manifest last | `internal/snapshotstore/s3.go:280`; callers `internal/snapshotpublication/engine.go:97`, `:118`, `versioned.go:63`, `:82` |
| `DeleteObject` (one exact key, absence is success) | unreferenced chunks, then the target manifest last | `internal/snapshotstore/maintenance.go:96`; callers `internal/snapshotpublication/collect.go:299`, `:320`, `sweep.go:306`, `:342` |
| `AbortMultipartUpload` (owned keys, older than 24 h) | stale multipart uploads; collectors and nodes without a named role, at most every 6 h on idle polls with no collection | `internal/snapshotstore/maintenance.go:338`; caller `internal/nodeclient/publication_collection.go:283-286`, cadence and age `:21-24`, `:257` |

The product itself never overwrites an object. The only deletions are
collections, which the control plane plans and pins.

## What a bucket writer can do

The control plane records each publication's manifest SHA-256 and its source
disk sizes and digests. A manifest lists every chunk by SHA-256, and chunk keys
are their content digests.

| Action by a writer | Detected? | Where |
| --- | --- | --- |
| Overwrite a chunk | Yes, refused on every read: chunk hash and full disk hash (`ErrIntegrity`) | `internal/snapshotexport/stream.go:148` (`Reconstruct`), `compressed.go:401` |
| Overwrite a manifest, even with another canonical manifest bound to the same source | Yes, refused before any output write: the digest differs from the control-plane pin (`ErrConflict`) | `internal/snapshotpublication/versioned.go:217`, `internal/nodeclient/publication_restore.go:251`, `:286`, `internal/cprecovery/artifacts.go:297` |
| Roll an object back to an older version (versioned bucket: delete the newest version) | Same as overwrite: the older bytes are refused | as above |
| Delete a chunk or manifest | Reported missing (`ErrNotFound`) **only when read**: at restore, at control-plane recovery verification, or at collection. Without versioning, the data cannot be recovered. | as above |
| Roll back a manifest that collection reads | Collection stops before its first deletion (`ErrRetained`), so a rollback cannot turn into deletion of chunks other publications still need. Not pinned, because the control plane has no digest for them yet: a protector still being published, and a foreign manifest. Those are checked only for canonical form and source binding, so a replacement is used as found; the publish step then verifies every byte it references before the control plane records it | `internal/snapshotpublication/collect.go:232`, `:252`, `sweep.go:357` |
| Delete or overwrite during a first publish | A conflicting existing object fails readback verification, so the publication is not completed | `internal/nodeclient/publication.go:248-256` |

Tests: `TestBucketWriterTamperAndRollbackRefusedOnPinnedRead` and
`TestBucketWriterRollbackRetainsCollection` (`internal/snapshotstore`), run
against a versioned S3 fake over HTTP. In them a second writer overwrites,
rolls back and deletes objects. They also show that removing a delete marker
recovers the exact pinned publication.
The opt-in integration tests `TestContractBucketProtectionReportsProvider` and
`TestContractBucketWriterOnVersionedBucket` (`-tags integration`, the
`SHAPEBOX_TEST_S3_*` loopback endpoint) passed on a local MinIO
RELEASE.2025-09-07. That is not qualification of the chosen provider.

**What this does not protect against:** deletion. Integrity checks turn every
alteration into a refusal, but a deleted publication is lost unless the bucket
keeps versions. Nothing scans the bucket between reads, so a deletion is found
only when that publication is restored, verified or collected.

## Bucket-protection check

Two optional `node.json` settings, both off by default. Each requires
`publication_reconciliation`.

| Setting | Effect |
| --- | --- |
| `"publication_bucket_check": true` | At `run` start, and then hourly, the node reads the destination bucket's versioning and object-lock configuration. It exports the result as `shapebox_node_publication_bucket_protection{control="versioning"\|"object_lock"}`: 1 enabled, 0 not enabled, -1 unknown. It never changes the bucket. |
| `"require_bucket_versioning": true` | Turns the check on, and `run` refuses to start unless the provider confirms `Status=Enabled`. Unknown (no permission, unsupported operation, outage) also refuses. Startup is refused before any publication worker or control-plane request. If versioning is turned off while the node is running, the node reports it but keeps working, so in-flight publications are not stranded. |

The versioning check requires a single bucket-wide S3 configuration. A
provider can report `Enabled` while excluding publication keys from
versioning. MinIO prefix exclusions, purge-on-delete extensions, duplicate
status fields and other unrecognized versioning elements return `unknown`
even if the response also says `Enabled`. Use a bucket with standard
bucket-wide versioning. The object-lock check runs independently.

Object lock requires a positive GOVERNANCE or COMPLIANCE default in days
or years. Publication PUTs carry no individual retention. Duplicate fields,
both period units, filters or unknown extensions return `unknown` for
object lock. Versioning is still evaluated independently.

The default is off on purpose. Requiring versioning or object lock is a
provider decision (D-05), and the check needs two extra read permissions.

Alerts (`packaging/prometheus/node-agent-alerts.yml`, runbook
[ShapeboxNodePublicationBucketProtection](../runbooks/alerts.md#shapeboxnodepublicationbucketprotection)):

- `ShapeboxNodePublicationBucketVersioningNotEnabled`: versioning not
  enabled for 15 minutes;
- `ShapeboxNodePublicationBucketObjectLockAbsent`: no object lock default
  retention for 15 minutes;
- `ShapeboxNodePublicationBucketProtectionUnknown`: configuration
  unreadable for 2 hours.

## Least privilege (proposal)

Today one credential per node can put, get, list, delete and abort, on every
node. The narrowed layout below has three parts.

1. **Publisher/restorer** (every node): `s3:PutObject` and `s3:GetObject`
   under the installation prefix, `s3:ListBucket` on the bucket, and
   `s3:ListBucketMultipartUploads` plus `s3:AbortMultipartUpload` for the
   stale multipart sweep (at most every 6 h, uploads older than 24 h) that every node runs when it has no
   collection. The product never uses multipart uploads, so aborting one
   cannot remove a stored object.
2. **Collector** (designated nodes only): additionally `s3:DeleteObject`. On
   a versioned bucket `s3:DeleteObject` without a version ID only adds a
   delete marker, and the product never sends a version ID, so even a
   compromised collector cannot destroy data. Keep `s3:DeleteObjectVersion`
   out of every node credential. Let a lifecycle rule expire noncurrent
   versions after a retention period the operator chooses (D-05/D-06).
3. **Verifier** (`control-plane-recovery`): `s3:GetObject` and
   `s3:ListBucket`.

Optionally, `s3:GetBucketVersioning` and `s3:GetBucketObjectLockConfiguration`
for nodes that use `publication_bucket_check`.

`s3:ListBucket` is required by every role, not only by the sweeping
collector. Without it, AWS answers `GetObject` for a missing key with 403
instead of 404. The store maps 403 to unavailable, not to not-found. A
publisher would then never start a new publication: it publishes only after
the manifest reads as not found. A collector could never confirm a deleted
manifest is absent, and `control-plane-recovery` would report a missing
object as unavailable. AWS does not document whether a `s3:ListBucket` grant
limited by `s3:prefix` is enough for the 404 answer, so the policies grant it
without a condition. That reveals only key names (publication IDs and chunk
digests) that the same credential can already read. Qualify this on the
chosen provider.

`s3:ListBucketMultipartUploads` does not support the `s3:prefix` condition key
(AWS service authorization reference), so it is granted on the bucket without
one. The sweep lists by the destination prefix and, on a provider whose prefix
listing comes back empty, once without a prefix (see
[stale multipart sweep](#stale-multipart-sweep)). Either way it aborts only
uploads whose keys have the publication shape under the destination prefix.
The grant already allowed an unprefixed listing, so the fallback needs no
extra permission. It can show the sweeping node the key names of other
prefixes' in-flight uploads in the same bucket.

**Deploy it in this order.** The control plane hands collections only to
nodes recorded as holding the collector credential once
`publication_collector_holders` is `"enforce"`
([credential holders](publications.md#credential-holders),
[enforcement](publications.md#enforcement)):

1. Upgrade the control plane, `control-plane-recovery` and every node agent.
2. In each collector node's backend file set `"role": "collector"`, and in
   every other node's `"role": "publisher"`. A publisher then skips the stale
   multipart sweep, so its credential may omit the multipart permissions.
3. Grant the holder rows
   (`shapebox user publication-holder grant --node NODE --role collector|publisher`)
   and wait until `shapebox user publication-holder list` shows each live row
   `consistent`.
4. Set `"publication_collector_holders": "enforce"` and restart the control
   plane. Check `shapebox_publication_tombstones_stranded`: a holder reason
   names a node to fix. Tombstones that existed before the switch keep their
   collector (their source node): reassign those whose source is a publisher.
   New tombstones of a publisher source get an eligible collector holder as
   their first collector.
5. Only then narrow the credentials to the policies below.

If a node without delete permission is still given a collection (with
`"off"`, or a wrong holder row), it fails safely: collection stops with the
tombstone retained (`ErrRetained`/`ErrUnavailable`, never a partial unpinned
deletion). The failure shows up as
`shapebox_node_worker_errors_total{worker="publication"}` and eventually
`ShapeboxPublicationTombstonesStranded`. Going back to `"off"` needs the
full credential on every node that may be handed a collection.

The examples below use AWS IAM syntax with placeholders `BUCKET`, `PREFIX`
(the destination `prefix`) and `ACCOUNT`. Other providers differ; qualifying
them is part of D-05.

Publisher/restorer (every node):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "PublishAndRestoreImmutableObjects",
      "Effect": "Allow",
      "Action": ["s3:PutObject", "s3:GetObject", "s3:AbortMultipartUpload"],
      "Resource": "arn:aws:s3:::BUCKET/PREFIX/projects/*"
    },
    {
      "Sid": "MissingObjectsAnswer404AndStaleMultipartListing",
      "Effect": "Allow",
      "Action": ["s3:ListBucket", "s3:ListBucketMultipartUploads"],
      "Resource": "arn:aws:s3:::BUCKET"
    },
    {
      "Sid": "OptionalBucketProtectionCheck",
      "Effect": "Allow",
      "Action": ["s3:GetBucketVersioning", "s3:GetBucketObjectLockConfiguration"],
      "Resource": "arn:aws:s3:::BUCKET"
    }
  ]
}
```

Collector (designated nodes, in addition to the above):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CollectUnreferencedObjects",
      "Effect": "Allow",
      "Action": "s3:DeleteObject",
      "Resource": "arn:aws:s3:::BUCKET/PREFIX/projects/*"
    }
  ]
}
```

Verifier (`control-plane-recovery`):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "VerifyPinnedPublications",
      "Effect": "Allow",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::BUCKET/PREFIX/projects/*"
    },
    {
      "Sid": "MissingObjectsAnswer404",
      "Effect": "Allow",
      "Action": "s3:ListBucket",
      "Resource": "arn:aws:s3:::BUCKET"
    }
  ]
}
```

Bucket policy guard. This denies every principal except a break-glass role the
actions that would defeat versioning or object lock. None of them is a call
the product makes: collection deletes without a version ID (`s3:DeleteObject`),
and lifecycle expiration is performed by the provider, not by a principal.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ProtectVersionsAndConfiguration",
      "Effect": "Deny",
      "Principal": "*",
      "Action": [
        "s3:DeleteObjectVersion",
        "s3:PutBucketVersioning",
        "s3:PutBucketObjectLockConfiguration",
        "s3:BypassGovernanceRetention",
        "s3:PutLifecycleConfiguration",
        "s3:PutBucketPolicy",
        "s3:DeleteBucketPolicy"
      ],
      "Resource": ["arn:aws:s3:::BUCKET", "arn:aws:s3:::BUCKET/*"],
      "Condition": {"ArnNotEquals": {"aws:PrincipalArn": "arn:aws:iam::ACCOUNT:role/BREAK_GLASS_ROLE"}}
    }
  ]
}
```

## Stale multipart sweep

When all probed uploads are waiting for byte retries, the node may
request one collection plan under the existing control-plane lease.
A project with a dispatched or canceling publication remains fenced.
This poll cannot admit another upload or start a multipart sweep.
It allows 15 seconds for collection work and keeps the existing one-minute
report reserve. Pending uploads and cancellations can wait while the
worker holds its lock. A large plan may need a later idle poll.

At most every 6 h, on an idle poll with no collection, a collector or a node with no named role aborts multipart uploads older than 24 hours whose keys are under
the destination prefix and have the publication shape
(`internal/snapshotstore/maintenance.go:156`; cadence and age `internal/nodeclient/publication_collection.go:21-24`, `:246-250`; the store itself refuses an age under one hour). The product never makes
multipart uploads itself, so this only reclaims space left by interrupted
third-party tooling. A key under a look-alike prefix (`PREFIXd/...`, `PREFIX`
without its slash, a sibling installation) is never aborted.

The sweep first lists by the destination prefix, as S3 specifies. If that
listing completes with no uploads, it lists once without a prefix. That
listing starts at the prefix (`key-marker`) and stops when a key-ordered
listing passes it, inspects at most 10,000 uploads, and filters every key by
the same ownership rule (SNP-55). Keys are compared byte for byte as listed:
the sweep never asks for URL-encoded keys and does not decode them, so a
provider that encodes them anyway gets nothing aborted. The sweep reports only
counts and logs no key names.

Before sending any abort, the collector checks the bounded window for
duplicate owned key and upload ID pairs and for zero initiation times.
Either condition stops the pass. A missing initiation time leaves that
upload untouched. Distinct uploads can share a key with each other and
with a [committed object](../testing/s3-contract-suite.md#multipart-cleanup-with-conflicting-ages).

If a listing reaches the page or inspection limit with more work pending,
the node records a publication worker error and logs the generic
`Publication incomplete` warning. After a page limit with no successful abort, the
S3 collector keeps the provider’s in-prefix key and upload markers in
memory for the next eligible idle sweep. This lets it pass an unchanged
range of recent or foreign uploads. Ownership and age checks still apply
to every result. An abort, completed pass, listing error, backend change,
role change or process restart clears that progress. Earlier keys are
revisited on a fresh pass.

The cursor remembers whether any window of the prefixed listing returned
an upload. An empty final window triggers the fallback only if all earlier
windows were empty too. A backward key marker stops the window before
any abort. Upload IDs are opaque and can decrease for the same key.

Providers that ignore pagination or return no usable marker can still
leave later uploads unseen. Monitor repeated warnings and check
provider-side expiry. No markers are written to the sweep report.

Provider behaviour differs:

| Provider | Multipart listing | Effect on the sweep |
|---|---|---|
| AWS S3, SeaweedFS | Prefix listing works | The prefix listing finds owned uploads. The fallback runs only when there are none and reads one page past the prefix |
| MinIO (checked on RELEASE.2025-09-07) | A non-empty prefix is one exact object name. No prefix returns the answering node's in-memory cache of uploads started since its last restart, in one response | The fallback finds uploads started since the last restart on the answering node. Older ones are left to MinIO's own cleanup, `api stale_uploads_expiry` (default 24 h, checked every `stale_uploads_cleanup_interval`, default 6 h). Keep that enabled |

On any other provider, check during qualification (D-05) which of these it
does, using `TestContractMultipartCleanupOwnedOnlyOnRealS3`.

## Remaining (SEC-04)

- Choose the provider and decide whether versioning and object lock are
  required, and with what retention (D-05). Then enable them on the bucket and
  turn on `require_bucket_versioning`.
- Qualify `GetBucketVersioning` and `GetObjectLockConfiguration` on that
  provider. SeaweedFS and other S3-compatible stores may not implement them;
  they then show as unknown.
- Before deploying the narrowed credentials, record which nodes may collect,
  so collections go only to nodes that hold delete permission.
- Nothing yet detects deletion between reads (no periodic scrub).
