# Installed upgrade reporting and retry on 2 January 2027

A fresh installation of test-signed ci.4 upgraded to ci.5 with both
services running and zero restarts. On heartbeat 8 the control plane
stored the exact 2,268-byte completion receipt and recorded one
`node.upgrade.reported` event. On heartbeat 9 it matched the same
receipt. The report time and audit event stayed unchanged.

This closes the missing control-plane observation from the
[31 December forward rehearsal](upgrade-installed-forward-inventory-2026-12-31.md)
for this test fixture. It uses the same signed release pair with a
separate test-signed control plane and an installed supervisor built at
`71be5e428369eced893deb20d59fb8eda064d870`.

## What the two guests verified

The operator and installed supervisor independently approved the same
upgrade. The source passed Linux microVM qualification. A read-only
inventory and an authenticated maintenance plan showed a cordoned,
drained node with no tenant workloads. All eight grant checks passed
in 11,823 ms.

| Heartbeat | Observation |
| --- | --- |
| 6 | The source was Ready under maintenance. Its qualification epoch was 1. |
| 7 | The replacement reported a pending upgrade. The source authorization was voided for `generation_changed`. The control plane accepted the new qualification at epoch 2. |
| 8 | The replacement advertised the four-field `completed` report. The live inspection and database commit succeeded. The authorization remained voided. |
| 9 | The control plane read back the retained outcome. A second read-only query found the identical receipt, event sequence and event details, with one report event in total. |

The journal completed at 09:51:33.637653302 UTC. The control plane
accepted heartbeat 8 at 09:51:55.701597 UTC and stored its receipt at
09:52:00.113320 UTC. The elapsed time from heartbeat acceptance to
recording was 4.412 seconds. Heartbeat 9 arrived at 09:52:25.696769 UTC.

The first comparison ran inside the authenticated heartbeat request.
The supervisor supplied the original authorization and receipt over
a separate inherited socket while holding the installer, DATA and fleet
locks. It checked the signed history, running service identities,
installed files and independently held intent before and after the
commit. The control plane checked the enrolled leaf, generation, exact
report, sequence and issuer head. It committed the outcome and audit
event together. A subsequent heartbeat could only read an existing
outcome. No HTTP route or database migration was added.

Both generations passed the Linux microVM block and restricted network
checks. The target stayed cordoned. The operator logged out, its session
was revoked and both guests exited successfully.

## Independent readback

With both guests stopped, the reader verified the operator intent,
authorization signature, original installation and all 13 journal links.
It matched the four installed files by content, device, inode, owner
and mode. The service marker matched its original 278 bytes. The
database receipt matched the disk bytes, including JSON field order.

The Go comparator accepted the two inventory records, two maintenance
responses, issuer, runtime record, terminal marker and completion
receipt. The original pending-only comparison rejected this set.
The comparator alone makes no claim about the live installation.

| Evidence | SHA-256 |
| --- | --- |
| Test executable | `f3ee32f838ab5acf8d6886ccdb4ccf5b21dff5db1a847b4c76913760123eeca6` |
| Lab control plane | `e7193063e2f5830c45f7ff4ff791f2010e29f4d6b9b1745589e00ab6c0bb93b0` |
| Completion receipt | `5dff8bf4511e89eac27ef8d9e492e4bbd6f8087a096104cfb728109d1743ab3c` |
| Terminal marker | `bb7130d73b010fb42d7284827b99f2d34d58e35a94b6372c1793dbc944301ece` |
| First report and retry | `609fc5dad2dde09b702b6368191047978a18eda21edd66432839ec44adc1d88b` |
| Independent verification | `0a99fd747cd9ceacf25abb617a6281fd9c543b5419910a0d455ffe547073133c` |
| Selected records | `39c76f971f2a171039c012d1ed6bfa6d54430c3130f5554a5d078545105d912e` |

## Bounds and remaining work

The first-report listener requires the isolated Linux fixture and the
`integration ins01vm ins01cycle ins01eligible ins01launch ins01fleet ins01report`
build tags. Standard binaries leave first acceptance disabled. The signed
ci.5 service does not consume an explicit settlement acknowledgement.
Its marker remained in place. The receipt says `ready=not_claimed`.
Qualification is checked separately.

The [reboot rollback](upgrade-installed-reboot-recovery-2027-01-02.md)
occurs before the pending heartbeat. Its local `rolled_back` receipt
is outside this completion protocol. [INS-01](../security/findings-register.md#ins-01)
remains open for supported operator commands, general recovery and startup
protection. A [separate run](upgrade-installed-marker-retirement-2027-01-02.md) verified
supervised marker retirement on a fresh installation.
