# Installed recovery with the ordinary CLI on 2 January 2027

**The ordinary CLI restored the previous release after an abrupt guest
reset.** The installed helper and node each started once, with zero
restarts. The verifier returned the same result at two successive
heartbeats. An offline reader independently checked the journal and
the 2,660-byte `rolled_back` receipt.

## Test boundary

Revision `6d1adac59a0458a157fbe8cd52f32e52cae623fc` ran in an
isolated Linux amd64 installation with test-signed ci.4 and ci.5 archives.
The control plane and CLI were built without build tags. The first boot
used an instrumented installer to interrupt the first class II upgrade
at `swapped`. A separate operator guest retained the intent commitment.
The test supervisor verified the witness and launched the two ordinary
executables on the new boot. The [operator procedure](../operator/upgrade.md#recover-a-witnessed-swap-after-reboot)
describes the inputs and the [design](../design/node-service-upgrade.md#restore-a-witnessed-swap-on-the-recovery-boot)
describes the checks.

An earlier installation at `f6b02b8e0` refused after stopping the node.
Two offline reads found only the plan, intent and staged records. There
was no receipt, swap or reboot. The installer reported only `child-stage`.
The rehearsal now reports a fixed reason for the first failed service
stop check. The original failure did not recur, so its specific cause
remains unknown. Neither the stop command nor the interrupted installation
was retried. The 30-second limit and all service and identity checks remain
in force.

## Fresh run

| Step | Evidence |
| --- | --- |
| First boot | Both signed releases passed review. The guest refused a stale startup link before reserving any attempt. The clean configuration passed twice. |
| Before the swap | The administrator maintenance plan matched the active qualification and source generation at heartbeat 6, epoch 1. Independent reviews agreed on the proposal. |
| Interruption | The installer stopped at the seventh stage, `swapped`. The supervisor retained a 34,507-byte checkpoint. Neither service was running and no receipt or pending marker existed. The guest reset with XFS mounted and PostgreSQL running. |
| Second boot | The boot ID changed. Both filesystems and PostgreSQL replayed their journals. All 18 original file records matched. Neither disabled unit had run. |
| Recovery | A fresh decision bound the checkpoint and operator commitment to both boot IDs. The control plane checked the grant. The CLI restored the source release, started both services, and checked a new qualification at heartbeat 7, epoch 2, before and after writing the receipt. |
| Verification | Four incorrect digests were rejected without changing any protected file. The ordinary verifier returned identical output at heartbeats 7 and 8. An agent state write occurred during the second read. All 20 protected files remained unchanged. |
| Shutdown | The second boot completed in 50.02 seconds. The stopped disks matched all eight journal links through `rollback_intent`. The Go parser accepted the exact receipt and rejected seven altered copies. |

| Evidence | SHA-256 |
| --- | --- |
| Recovery CLI | `40882029c138d9922b4dcb932440fefedd23bb8181daf099b4a323a7e2503524` |
| Control plane | `dd008807104da254f35c13590799938d4f2175187e649468e6f7e95b0e5e44aa` |
| Checkpoint | `5c2c6b879fbb6e6a3c2abeff08be53becfdadb6c0cd909c49e1c44316d8851cb` |
| Restored qualification | `7893d5e17561a20df331551f3b5a2173cc4f6627d85e437cde330006d20d3fbd` |
| Rollback receipt | `026642884fd2e15fc6a2db38d97e6605661b69af00646b544ba6e8fcf8b78462` |

## Limits

The interruption preceded the reporting stage. No terminal report or
marker retirement was expected. The rollback left admission closed.
This test covers a guest reset with the same disks and a retained
checkpoint. Physical host power loss, enabled startup, other stages,
independent checkpoint creation outside the fixture and general forward
upgrades remain open under [INS-01](../security/findings-register.md#ins-01).
