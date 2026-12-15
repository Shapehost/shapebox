# G2 node and release dispositions, 15 December 2026

At `d11f934e6`, A4 has 12 non-fixed findings and A5 has 18. This comparison
of the [register](../security/findings-register.md), source and evidence
preserves existing dispositions. The six accepted risks below rely on
the recorded owner decisions. This review grants no new exceptions.

## A4 node trust and operations

- CKP-17 and INS-17 remain outstanding. [TLS rotation across a restart](s12-node-rotation-2026-12-14.md)
  exercised an enrolled client. A stopped node can still outlive its leaf.
  [Rerun nine](m3-lab02-step3-rerun9-2026-11-19.md) demonstrated rediscovery
  and revocation on an older release. Repeat with a live machine and verify
  the revoked process stops cleanly on the candidate.
- OPS-05 and OPS-36 need installed rotation. The [rotation design](../design/authority-key-rotation.md)
  records fresh authority on fenced restore, expiry detection and staged
  trust. Claims of shared restored keys and no detection are stale.
  Verify fleet cutover, old issuer rejection and recovery for offline nodes.
- SEC-27 and OPS-21 need a separate installed execution signer drill.
  Replace and remove trust, reject new actions under the retired signer
  and check historical grants still resolve to their original signer.
  [Node CA trust](../../internal/nodepki/nodetrust.go) covers a different key.
- INS-46 remains open. The [final paired check](teardown-final-refresh-2026-12-14.md)
  used synthetic authority. Verify the installed issuer, retained pairs
  and all inventory owners before teardown. An empty active list is insufficient.
- Accepted risks INS-19 and INS-20 assume exclusive network management
  and a trusted node process. [Forwarding checks](m1-managed-ipv4-forwarding-2026-11-13.md)
  cannot serialize a competing administrator. Qualification lacks independent
  root attestation.
- Accepted INS-21 applies to development Compose outbound access only.
  Accepted INS-22 requires re-enrollment after revocation. For accepted
  CKP-104 retain the [pre-revocation gate](../security/findings-register.md#ckp-104)
  and resolve checkpoint holds first. Re-enrollment cannot release old holds.

## A5 installation and release

- INS-01 remains a blocker. The [upgrade journal regression](upgrade-journal-witness-window-2026-12-15.md)
  covers a witness boundary. Require an installed upgrade, interruption
  recovery and rollback before declaring service replacement supported.
  INS-07 still needs repeatable control-plane unit and account provisioning.
  The [service plan](../../internal/serviceinstall/plan.go) assumes an existing
  account and installs the node and helper.
- INS-03, INS-06 and INS-18 need independent hosts and comparable measurements.
  The [updated baseline](m0-baseline-2026-12-14.md) includes bare-metal
  boots and 100 nested cycles. It lacks a qualified pair and dedicated
  display and terminal latency. For INS-15 record exact browser, object
  store and cloud image versions alongside the measured combination.
  INS-11 retains the per-area proceed or revise decision after measurement.
- INS-09 needs cross-boot forwarding recovery. Require a reboot and
  an attributable rollback without overwriting another manager's change.
  INS-16 still depends on [fresh observation](m1-resource-envelope-2026-11-14.md)
  for resource drift. Measure the intervening control-plane exposure.
- INS-10 needs independent kernel provenance and VMM compatibility proof.
  REL-09 remains a [recorded host deviation](../supported-versions.md)
  until the boot parameter is justified or the affected measurements repeated.
  INS-12 retains the emulation failures despite [native success](s10-amd64-compose-2026-12-14.md).
- REL-02 remains a blocker pending owner custody and sealed backup.
  REL-05 has [epoch reporting](../design/release-anti-rollback.md)
  and [release verification facts](../../internal/release/anti_rollback_facts_test.go).
  Demonstrate enforced refusal of stale releases across restarts and restores.
  Accepted REL-13 still requires protected staging with no concurrent writer.
- REL-11 and REL-12 have [binary checks](../../internal/release/sbom.go)
  and [PostgreSQL inventory](rel12-compose-postgres-2026-12-14.md).
  The subsequent [guest and runtime inventories](desktop-rebuild-2026-12-15.md)
  narrow the omissions. Require signed coverage bound to the exact delivery.
- SNP-23 still needs installed provider verification with the selected CA.
  [Local staging](s24-managed-ca-2026-12-14.md) used generated credentials
  and loopback TLS.
