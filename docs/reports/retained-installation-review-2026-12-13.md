# Lab01 retained installation review · 13 December 2026

**Keep lab01 off. Leave L16 held and LAB-24, LAB-25 and REL-09 open.**
The [owner's December decision](../decisions-brief.md) scheduled LAB-24 for
a lab window. The [current hold](../plans/completion/README.md#lab-sequence-and-external-dependencies)
still applies. [L16](../plans/completion/delegation.md#l16) requires an explicit
change to that instruction and independent review of S40 and S33. Its four to
six hours are a planning estimate.

This [S40](../plans/completion/delegation.md#s40) assessment uses tracked files
at `e9e1518aed8e2b66bece3cd9c7391266170189bb`. No lab host, private archive,
credential, live database or container was accessed. All installation states
below are historical observations.

## What the evidence establishes

| Question | Finding |
| --- | --- |
| Which workload failed? | [Run 13345](network-741-terminal-failure-2026-11-16.md) failed at `resume_1`, with zero completed cycles and unverified cleanup. The report remains a failure. The later route diagnostic did not isolate a sole cause. |
| Did the installed node recover its certificate? | **Yes, on 16 November.** [Preparation, refusal and exact retry](retained-13345-certificate-preparation-2026-11-16.md) culminated in successful redemption on the original node. The [database check](evidence/retained-13345-certificate-preparation/final-verification.txt) showed schema 49, a consumed ticket, the replacement fingerprint, unchanged generation and cleared qualification at epoch 2. That leaf expired at 07:40:02 UTC the same day. |
| What did recovery release? | [Installed retirement](retained-13345-retirement-2026-11-16.md) canceled the failed attempt, released source compute and left ownership at version 2, revision 3, `resume_retryable`. [Exact-copy disposal](evidence/retained-13345-retirement/disposal-verification.txt) released 4,160 MiB and preserved 15 source files. The checkpoint still held 8,320 MiB, the source disk 6,144 MiB and the peer disk 6,144 MiB. Peer compute also remained held. |
| Was the workload still running? | [Witness rotation](witness741-rotation-2026-11-16.md) recorded same-boot containment, masked execution paths, absent runtime processes and unchanged holds. The [peer’s stored running state](evidence/retained-13345-retirement/terminal-backup.txt) cannot establish liveness. [Later observation](m5-lab02-w2pp-2026-11-27.md) found lab01 shut off. The stop time and current runtime state are unknown. |
| Can the last dump restore the installation? | The [earlier dump](retained-13345-backup-restore-2026-11-16.md) passed an isolated node and machine row check. Only the table of contents was checked for the [post-disposal dump](evidence/retained-13345-retirement/terminal-backup.txt). Neither result proves recovery of the complete payload and authority state. The [final parent comparison](retained-13345-retirement-2026-11-16.md#final-parent-observation-limitation) also recorded service, container and firewall differences. |

The [LAB-25 summary](../security/findings-register.md#lab-25) cites synthetic
selectors. Later installed evidence goes further. The [separate d03 recovery](retained-d03-recovery-preparation-2026-11-17.md#installed-certificate-recovery-verified)
also verified replacement and subsequently repeated it. Ask the owner to assess
the 13345 receipts against the intended release and acceptance criteria before
requesting another installation run. Keep the two node histories separate.

## Why a warm retry remains blocked

The [accepted generation audit](retained-13345-transition-gate-2026-11-16.md)
found no historical resource envelope. The [same-boot transition validator](../../internal/hostruntime/checkpoint_transition.go)
requires complete source and target root and qualification generations, their
protected binding and provenance. A new qualification cannot supply the missing
historical field. The [historical helper](../../internal/localhelper/historical_recovery.go)
permits transition receipt lookup and selected terminal operations. Its route
list excludes transition preparation and launch. A retryable journal alone
therefore gives no authority to launch, replay the retired attempt or release
the remaining holds.

I checked the sizes and SHA-256 digests of all 26 files in the
[retirement index](evidence/retained-13345-retirement/index.json) and both the
audit and generation fixture digests in the [transition index](evidence/retained-13345-transition-gate/index.json).
All matched. In a clean archive of the reviewed commit,
`TestCheckpointTransitionRetainedLegacyEvidenceFailsClosed` in
[hostruntime](../../internal/hostruntime/checkpoint_transition_legacy_evidence_test.go)
passed, including both missing-envelope cases. This verifies the refusal on
the tracked fixture. It supplies no installed recovery result.

## Options for the owner

1. **Preserve and review offline.** Recommended. Reconcile the historical
   certificate evidence with [S33](../plans/completion/delegation.md#s33).
   [Redemption](../../internal/enrollment/certificate_recovery.go) clears
   qualification. Consumed-ticket replay requires a current active unexpired
   replacement. Any new authorized recovery would need the original trust and
   signer, exact node state, a fresh bound request and protected ticket under
   the [certificate procedure](../node-certificate-recovery.md).
2. **Qualify a fresh supported fixture separately.** Capture complete generation
   evidence before suspend, then verify warm continuity, terminal receipts and
   zero holds. This can test the supported lifecycle while preserving 13345.
   It leaves [LAB-24](../security/findings-register.md#lab-24) open unless the
   owner explicitly changes the original-workload requirement.
3. **Consider a separately authorized retained cleanup.** Require a reviewed
   path for changed boot and quarantined execution paths, verified backups
   including a restore rehearsal, schema compatibility, source and peer
   ownership, and an independent parent baseline. The [transient recovery
   runbook](../runbooks/retained-node-transient-recovery.md) depends on exact
   identity and state mappings. Stop on any mismatch or ambiguous receipt.
   Require matched helper and control-plane results and zero remaining holds
   before claiming cleanup. Cleanup alone cannot demonstrate warm continuity.

For [REL-09](../security/findings-register.md#rel-09), the [kernel record](../supported-versions.md)
lists the unproven `no-kvmapf` parameter. Matrix sign-off still requires its
justification or a separately approved run without it. This review authorizes
no boot, configuration change or release of the preserved installation.
