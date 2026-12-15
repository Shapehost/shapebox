# G2 A2 snapshot and storage dispositions, 15 December 2026

This review covers all 32 A2 snapshot and security disposition rows at
`d11f934e6`. The [register](../security/findings-register.md) retains its
statuses. The [owner brief](../decisions-brief.md#storage-and-retention)
supplies decisions S1, S2 and S7. The evidence below comes from existing
source and reports. No new tests, provider checks or installed runs took
place during this review.

## Storage trust and independent recovery

| Finding | Evidence and remaining acceptance |
| --- | --- |
| SEC-03 | S1 accepts the [disk publication trust model](../operator/snapshot-storage-trust-statement.md) for beta. Client-side disk encryption remains required before GA. This exception excludes guest memory. Keep remote suspend disabled pending external key management and encrypt before any real memory upload. |
| SEC-04 | S1 already calls for bucket versioning. Object lock applies to the audit anchor. The [optional check](../operator/bucket-protection.md) refused [prefix exclusions on MinIO](s23-minio-bucket-protection-2026-12-14.md). Verify enforcement on the installed destination, recovery of prior versions and narrower writer and collector rights. |
| SNP-02 | The provider choice is recorded in S1. [Local contracts](local-storage-recovery-2026-12-13.md) do not qualify independent storage. Run retention, versioning, multipart cleanup and collection contracts on the target provider and retain installed receipts. |
| SNP-04 | [Process interruption](m4-restore-process-exit-2026-12-14.md) exercised two loopback stores. A qualified second physical host must restore from independent storage with the source unavailable and verify both disks in the guest. |
| SNP-10 | The [Linux queue fixture](m4-fork-queue-2026-12-14.md) and [Android driver checks](s31-android-fork-write-2026-12-14.md) distinguish copied application data from shared writes. Verify identity reset, independent writes and source preservation on installed cross-host forks. |
| SNP-14 | [SeaweedFS storage-full recovery](s39-linux-storage-full-2026-12-14.md) adds evidence beyond the original [container report](snp14-object-store-full-2026-12-05.md). Qualify ambiguous provider errors, control-plane visibility and recovery on the selected destination. |
| SNP-18 | [Service credential delivery](m1-publication-service-credentials-2026-11-14.md) and a [holder rotation mark](s23-holder-confirmation-2026-12-14.md) cannot revoke a provider key. Demonstrate operator rotation, loss of old access and continuity for authorized operations. |
| SNP-26 | [Preview root rotation](s21-preview-root-rotation-2026-12-14.md) used loopback trust. Verify installed dashboard and isolated public preview origins with normal browser trust and the intended certificate chain. |

## Publication, compression and resource bounds

| Finding | Evidence and remaining acceptance |
| --- | --- |
| SNP-06 | The missing-holder description predates [paged records](s24-holder-inventory-2026-12-14.md). S2 resolves Q6. Verify installed holder enforcement and collector selection before making enforcement the default. A reported identity alone cannot establish provider authority. |
| SNP-13 | [Holder changes](s23-holder-confirmation-2026-12-14.md) are recorded. S2 resolves Q3 and Q6. The operator rotates within 24 hours after revocation and the due indicator only alerts. Verify withdrawal, alerting and actual rotation together. A lost-source declaration remains separate. |
| SNP-07 | The [worker fixture](s23-compressed-worker-recovery-2026-12-14.md) exercises damaged gzip and recovery of the original pin. Synthetic dispatch cannot qualify managed rollout. Keep fresh v2 work disabled until resource and compatibility gates pass. |
| SNP-08 | [Cross-project contention](s22-publication-slot-2026-12-14.md) confirms a single staging slot and capacity refusal. Measure fairness, retry backoff and starvation under sustained installed load across projects. |
| SNP-12 | [72 process measurements](s23-engine-memory-2026-12-14.md) exercise the local S3 engine. Verify enforced process memory bounds, node allocation and compatibility before enabling compressed admission. |
| SNP-15 | [Admission tests](s23-compressed-admission-2026-12-15.md) confirm refusal of fresh v2 work and limited historical completion. An independent scope label does not qualify a provider. Require managed compressed restore, resource evidence and independent storage. |
| SNP-16 | The [generation measurements](m4-generation-measurement-2026-11-14.md) recorded 2.70 TiB of logical validation reads. [Paired disk benchmarks](profile-disk-verification-2026-12-15.md) do not establish per-chunk export and import throughput. Measure installed work while preserving fresh validation. |
| SNP-29 | [Service path updates](m4-publication-service-paths-2026-12-14.md) and engine measurements do not establish node sizing. Record memory peaks and behavior during installed drain and import OOM, including hold preservation, recovery and admission ceilings. |
| SNP-32 | [Migration 0026](../../migrations/0026_publication_format.sql) and [database compatibility tests](s23-compressed-admission-2026-12-15.md) exist. The historical lab migration note needs a current installed schema receipt. Managed v2 completion, interrupted cleanup and abort remain unqualified. |

## Retention and collection

| Finding | Evidence and remaining acceptance |
| --- | --- |
| SNP-17 | Two [natural guest file spool intervals](natural-spool-retention-2026-12-14.md) verified release and space reuse after reopening. [Session pruning](session-prune-overlap-2026-12-14.md) is another local boundary. Measure physical cleanup and charges across installed retention paths. |
| SNP-27 | The source-only description is stale. [Administrator reassignment](../../internal/machines/publication_collection_reassign.go) exists. Demonstrate a replacement collector on an installed qualified node after source loss, with correct identity and accounting. |
| SNP-28 | The claim that cancellation debt is never collected predates [resumable sweeps](s24-canceled-sweep-reassignment-2026-12-14.md). [Local MinIO](s24-minio-interrupted-collection-2026-12-14.md) covers changed protectors. Verify partial-upload reclamation, retained shared chunks and release on the installed provider. |
| SNP-30 | The missing-product claim is stale. [Retention and collection retries](s24-collection-confirmation-2026-12-14.md) exercise explicit deletion, grace and progress. Verify installed tombstone, restore holds, remote deletion and charge release after confirmed completion. |
| SNP-31 | [Reassignment reads](s24-holder-reassignment-2026-12-14.md) and [sweep consistency checks](s24-sweep-consistency-2026-12-14.md) cover separate boundaries. Demonstrate collection, reassignment, interruption and sweep recovery together on installed nodes. |
| SNP-33 | S7 accepts lifetime limits of 512 snapshot identities and 1,024 publication identities. The [queue fixture](s22-snapshot-queue-limit-2026-12-14.md) reaches the snapshot cap. [Journal pruning](../publication-journal-retention.md) does not generally reclaim admission identities. Keep these limits visible. |
| SNP-35 | The [reassignment reason](../../internal/machines/publication_collection_reassign.go) records an administrator assertion. The brief accepts this for beta despite older proposed wording. A verified product node-loss state remains future work. |
| SNP-36 | The [allocation limit](../../internal/hostruntime/publication_import_allocation_linux.go) is 16. The [recovery report](m4-import-allocation-recovery-2026-11-14.md) documents retained reservations on exhaustion. This is the accepted limit, with no automatic release. |
| SNP-37 | [Credential replay](m1-publication-service-credentials-2026-11-14.md) cannot detect in-place secret changes. The accepted limitation concerns replay only. Provider credential replacement remains a separate operational check under SNP-18. |

## Local capture and restore

| Finding | Evidence and remaining acceptance |
| --- | --- |
| SNP-11 | [Backing and replay checks](s22-snapshot-backing-2026-12-14.md) distinguish complete copies from partial disks that remain held. Exercise interrupted installed capture and restore through repair or explicit settlement and verify quota release. |
| SNP-20 | The [December restore drill](r8-fresh-install-drill-2026-12-13.md#restore-profile) read both disks following an orderly stop. Test broader interruption and durability boundaries within stopped-pair scope. S7 excludes live consistency. |
| SNP-25 | S7 explicitly allows cleanly stopped paired disks on the source host. The [operator statement](../operator/snapshot-storage-trust-statement.md#beta-snapshot-scope) excludes RAM, running sessions, live capture and application consistency. These exclusions are intentional beta scope. |
| SNP-34 | [Fork semantics](../fork-semantics.md) disclose that application data and credentials can survive identity reset. S7 accepts this with tenant notice. A successful fork does not establish application credential scrubbing. |
| SNP-59 | [Queue coverage](s22-snapshot-queue-limit-2026-12-14.md) now checks progress past 511 unusable captures on a synthetic node. Reproduce independent delivery on two installed sources with interrupted replies, exact retries and retained reservations in L02 and L09. |
| SNP-60 | The original generic capacity response now has a [specific restore prerequisite](../../internal/machines/snapshot_recovery.go). [Publication recovery](s23-publication-restore-recovery-2026-12-14.md) covers the related remote case. Verify the local missing-initramfs reason and absence of new references during installed L02. |
