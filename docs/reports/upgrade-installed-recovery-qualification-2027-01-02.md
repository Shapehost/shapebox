# Control-plane evidence for an installed rollback on 2 January 2027

**The restored node's accepted qualification matched its local rollback
receipt.** The [administrator maintenance plan](../operator/upgrade.md#maintenance-plan)
provided the generation, epoch, heartbeat sequence and qualification digest.
An independent database read and the [ordinary verifier](../operator/upgrade.md#verify-an-installed-rollback-after-reboot)
agreed with that evidence.

## Why the first test stopped

At `a663e47fa` the maintenance plan omitted the current qualification
before an upgrade attempt. The enrolled agent sends its systemd invocation
ID on the first heartbeat after startup. Requiring that ID on every
heartbeat hid valid evidence on an already running node.

The [qualification reader](../../internal/machines/upgrade_qualification.go)
now accepts a later marker-free heartbeat with no invocation ID. It never
copies the previous invocation into the response. A malformed invocation,
pending report or stale qualification still prevents a match. Validating
a restart still requires its original heartbeat and invocation.

## Fresh installed test

Revision `6567a41d7f15dfc01c3354c2fcd295a7d68e033b` ran with test-signed
ci.4 and ci.5 releases in an isolated Linux guest. The first boot used
the administrator CLI over HTTPS. On the second boot the fixture called
the control plane's maintenance-plan reader on the recovered PostgreSQL
database. It did not reuse the previous login.

| Observation | Result |
| --- | --- |
| Before the interruption | At heartbeat 6, epoch 1, the API generation and accepted digest matched the database. The heartbeat carried no invocation ID. |
| Interruption | After `swapped`, the installer exited on signal 9. The witness retained the 34,509-byte checkpoint. The guest reset with XFS mounted and PostgreSQL running. |
| Second boot | The boot ID changed. Both filesystems and PostgreSQL recovered. All 18 original file identities matched. Neither disabled service had started. |
| Restart | The recovery fixture restored both source services with zero restarts. At heartbeat 7, epoch 2, the control-plane reader matched the new generation, node invocation and accepted qualification. |
| Independent checks | The untagged CLI rejected four wrong pins. At heartbeats 7 and 8 it printed identical JSON despite an agent state update during the second check. All 20 protected files stayed unchanged. |
| Shutdown | The second boot completed in 50.64 seconds. Offline readback matched eight journal links through `rollback_intent` and the 2,660-byte `rolled_back` receipt. The Go parser accepted those bytes and rejected seven modified copies. |

| Evidence | SHA-256 |
| --- | --- |
| Checkpoint | `919db276f3acae995dd19c27f435435f73b285ddf5b1240b55e21aa61cdf2dfe` |
| Accepted qualification | `3d58061a069bd1c038d7c8a52f22313f9477dc85186b02159be441ddb572340e` |
| Rollback receipt | `864a498c8406713f860f8f828c17bc259f240aed8202ac174369430bd40cedbf` |

The [abrupt reset procedure](upgrade-installed-abrupt-reset-2027-01-02.md)
used a separate installed test supervisor to carry out recovery. The
maintenance plan reads existing records. It cannot authorize a restart,
clear the reservation or establish readiness. This interruption preceded
the reporting stage, so no terminal report was expected.
