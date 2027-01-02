# Installed rollback verification on 2 January 2027

**The ordinary Linux CLI verified the same `rolled_back` receipt twice.**
The second check overlapped an agent state update. Both checks returned
identical JSON. The restored helper and node kept their invocation IDs
with zero restarts. The [operator procedure](../operator/upgrade.md#verify-an-installed-rollback-after-reboot)
is limited to the recovery boot of a witnessed first class II swap.

## What failed and what changed

At `d5c90c302`, the first check passed and the second refused
at journal continuity. The stopped disks still held an intact eight-stage
chain and receipt. That run remains a failed verification.

The journal scan includes the directory in which the agent replaces
`identity.json` after a heartbeat. Its size or change time can move while
all journal entries stay identical. When only those fields change on the
same device and inode, the [verifier](../../internal/serviceinstall/upgrade_verify_reboot_linux.go)
can repeat the live observation once. It keeps the original locks,
deadline, receipt and file pins. Success requires two identical scans
around a complete health check. Changing the directory identity, replacing
a receipt even with identical bytes or continuing to change state refuses
the check.

## Fresh installed run

Source revision `212a2982d7793031c7f67c8b642f29cbad6a205a` supplied the
untagged `shapebox` binary and the separate installed test executables.
The guest checked both test-signed releases and the executable signatures.
The isolated operator and installer agreed on a fresh ci.4 to ci.5 plan.
The lab repeated the [abrupt guest reset](upgrade-installed-abrupt-reset-2027-01-02.md)
after the seventh journal stage, `swapped`. The reset occurred with XFS
mounted and PostgreSQL running.

| Check | Observed result |
| --- | --- |
| Boot and storage | The new boot used the original disks. The root filesystem, XFS and PostgreSQL 16 showed recovery. All 18 pre-reset file identities and hashes matched. Neither disabled service had run. |
| Recovery | The separate observer checked the 34,511-byte checkpoint and archived operator commitment. The source returned with two new service invocations and zero restarts. Heartbeat 6 advanced to 7 and qualification epoch 1 advanced to 2. |
| Control plane | A separate read-only query matched the active generation, accepted qualification and one matching node audit event. There was no pending upgrade report. |
| Wrong inputs | Four calls independently changed the checkpoint, operator intent, receipt or qualification digest. All four failed with empty standard output. |
| Correct inputs | At heartbeats 7 and 8, `node upgrade-verify` returned the same receipt, eight stages and the original recovery sequence 7. Both results reported `ready=not_claimed`. |
| Concurrent persistence | The agent directory retained its device and inode. Its metadata changed during the second check. The identity file's change time advanced between observations. |
| File stability | All 20 protected files retained their device, inode, mode, size, timestamps and digest. They covered two installation records, ten upgrade records, three checkpoint and owner records, the restored preflight and units, and both release executables. |
| Exit | The second boot and both verifications finished with status 0 in 50.03 seconds. |

After shutdown an independent reader checked the signed authorization,
the operator commitment, the interrupted and restored file identities,
all eight journal links through `rollback_intent` and the exact
2,661-byte receipt. A separate Go test accepted the original bytes and
refused seven altered copies. The failed run and passing run each retain
their own review records. Disposable overlays were retired after readback.

## SHA-256 evidence

| Item | Digest |
| --- | --- |
| Standard CLI | `79b73e77e8cc736fbec6494dcb0d667ad855936cfa9a4c3c31295e56cc0bd464` |
| Upgrade plan | `81e15006c89d2f4ec17c094d3e7f1c195a4614749d954bcf50674ac72834ab07` |
| Witnessed checkpoint | `0f95b2827b7668065fb2e5aa43c7c7ed7b714c7c283c3c1a6bd7b100f6f1c54b` |
| Operator commitment | `4f577150586c7a93a674842e6b022700fed7541ad861d60a97a36fc6c4962589` |
| Accepted qualification | `10115a1a79e852cea0a1b8f0b4d7b9f3ff4832b8dffbe836828e35cb4226d82e` |
| Rollback intent | `687087f5d2731bacf89569fbf291c6b6b747b9d3c4643f79403a6aa95a00b77b` |
| Rolled-back receipt | `33faa23dd422a7fc24410d4e070616215dde81fb46f29b01c6bde0bb8427432c` |
| Both CLI responses including newline | `adcd4e996dce8e35474188027cdbd100e6ccdf2c4cf5e2cfb51c28356837006c` |
| Independent verification | `727f776e8e80782ab135fe86e838850ade2a06eeb7b31c244c47c4b7c720d222` |
| Selected records and metadata | `9e40047d80a3e40099d0170bdc78d99c837cca443f1eaeea37dd7592fbe1d035` |

## Limits

The lab supervisor performed recovery. Only the read-only verification
used the ordinary CLI. The local verifier relies on externally trusted
digests and does not contact the control plane. It does not reopen
admission, authorize a new attempt or validate general upgrade chains.
[INS-01](../security/findings-register.md#ins-01) remains open.
