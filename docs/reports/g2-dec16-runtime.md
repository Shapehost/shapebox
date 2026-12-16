# G2 runtime findings review, 16 December 2026

Between `fbaa0087b` and `3e5872737`, 13 INS, LNX and OPS rows changed in
the [register](../security/findings-register.md). Three gained evidence.
The other ten compare equal after removing citation line numbers. All
13 retain their status, including the three existing fixes. The
[completion ledger](../plans/completion/findings.csv) also changed two
other IDs, listed separately below. This desk review ran no tests or lab
work and grants no exception or release approval.

## Installed evidence added to the register

The [sixth Paris drill](r8-fresh-install-drill-2026-12-15-sixth.md)
used `9545c0926`. Steps 6–10 and the timing observations apply to that
installation. They do not qualify the later review revision.

| Finding | Evidence and remaining proof |
| --- | --- |
| [INS-17](../security/findings-register.md#ins-17) | The replacement identity reached Ready and the old one was revoked. The machine was already deleted and the old agent offline. LW14 still needs machine rediscovery, live revocation and clean agent shutdown. |
| [LNX-24](../security/findings-register.md#lnx-24) | The terminal recorded `guest_shutdown_observed`, both watches completed and deletion released resources. The [earlier stop review](g2-lnx24-2026-12-15.md#evidence-and-decision) still requires interruption during post-exit verification. Preserve disks, journals and reservations until a single matching terminal and safe recovery can be demonstrated. |
| [LNX-25](../security/findings-register.md#lnx-25) | Creation reached Running and qualification renewed under load. Overlapping timings cannot isolate the [earlier launch delay](g2-lnx25-2026-12-15.md#evidence-and-decision). Interrupt a start and verify bounded cancellation, cleanup and reservation release. |

## Citation changes only

Line references below use `3e5872737`. In particular, the updated
register citations for OPS-04, OPS-10 and OPS-14 still point partly or
entirely to adjacent items in [Remaining work](../observability.md#remaining-work).

| Finding | Source check and limits |
| --- | --- |
| [INS-40](../security/findings-register.md#ins-40) | [Runtime lookup](../../internal/nodeclient/runtime_reports.go#L265-L274) reports the typed exit and retains the failure. [Local warning checks](../ins-04-oom-capacity.md#exit-report-presentation-on-14-december-2026) leave installed observation and reservation accounting to verify. |
| [INS-42](../security/findings-register.md#ins-42) | Fixed. [Preflight](../../internal/installer/preflight.go#L525-L544) requires the root-owned 0700 data boundary when the node unit permits `openat2`. Preserve the [unit and boundary tests](../../internal/serviceinstall/unit_openat2_systemd_linux_test.go) when changing the sandbox. |
| [INS-45](../security/findings-register.md#ins-45) | Fixed. The [systemd probes](../../internal/serviceinstall/unit_run_readonly_systemd_linux_test.go) compare node and packaged control-plane units against writable controls. Preserve read-only `/run`, socket access and required backup writes when modifying units. |
| [OPS-01](../security/findings-register.md#ops-01) | The [soak procedure](../runbooks/soak.md#multi-day-soak-procedure-lab-hosts) defines canaries and before/after inventories. The multi-day run under storage pressure and checkpoint load remains a blocker. |
| [OPS-02](../security/findings-register.md#ops-02) | [Threshold fixtures](s34-filesystem-alerts-2026-12-14.md) leave supported capacity unresolved. Obtain reference-host p99 latency, memory growth and GC pauses under measured load per [the runbook](../runbooks/soak.md#L790-L793). |
| [OPS-04](../security/findings-register.md#ops-04) | [Observability lines 725–729 and 739–743](../observability.md#L725-L743) separate log context from tracing. Backend selection, installed rule evaluation, owner delivery and representative dashboard costs remain open. |
| [OPS-10](../security/findings-register.md#ops-10) | [Local exit classification](node-exit-observations-2026-12-14.md) covers the counter. [Lines 730–738](../observability.md#L730-L738) still require real helper and exit observations, guest readiness stages, per-session relay counts and measured thresholds. |
| [OPS-14](../security/findings-register.md#ops-14) | Migration 0080 indexes reads. [Lines 746–749](../observability.md#L746-L749) still describe unbounded history and a full index count. The [local aggregate](operation-step-cutoff-2026-12-14.md) leaves D-06 retention policy and installed costs open. |
| [OPS-15](../security/findings-register.md#ops-15) | Fixed. [Backup preflight](../../internal/cprecovery/backup.go#L184-L185) refuses empty authority keys. [Restore](../../internal/cprecovery/restore.go#L416-L427) rejects legacy keyless manifests before attestation or target configuration. Those backups remain unusable. |
| [OPS-18](../security/findings-register.md#ops-18) | [Chunk verification](../../internal/snapshotexport/compressed.go#L438-L445) reuses buffers and checks raw and gzip inputs differently. The [measured logical-byte cost](ops18-artifact-verification-cost-2026-12-05.md) remains relevant after non-superuser restore. Set scheduled artifact verification coverage and measure the recovery deadline against the intended store. |

## Additional ledger updates

These two rows changed only in the completion ledger. Neither increases
the register count.

- [INS-02](../security/findings-register.md#ins-02) remains open.
  `9ef971478` tightened [OIDC claim matching](../../internal/oidclogin/provider.go)
  for authentication strength and authorized party. Verify the selected
  provider's claims and MFA policy in L03.
- [OPS-03](../security/findings-register.md#ops-03) remains open.
  `df023a750` and `c00396c57` added [protection and identity rechecks](../../internal/cprecovery/schedule.go)
  before retention deletes. The [sealed copy](scheduled-copy-2026-12-14.md)
  was restored locally. Step 4 of the [sixth Paris drill](r8-fresh-install-drill-2026-12-15-sixth.md)
  recorded one successful scheduled backup with a local hook. Verify repeated
  scheduled retention and recovery on an independent host.
