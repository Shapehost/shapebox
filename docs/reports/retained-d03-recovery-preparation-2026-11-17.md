# Retained d03 recovery preparation

The original d03 reliability attempt remains failed after 12 completed cycles. This report records verified backup/restore, staged artifacts and actual restricted recovery service startup. The first certificate preparation failed before execution because the staged executable has a root-only ancestor. A reviewed namespace-only delivery correction subsequently enabled preparation and redemption, preserving the node identity/trust/history with a new key. The original node unit is restored and stopped. Later sections record, in order, terminal recovery of the failed resume (not resume acceptance), failed-copy disposal, full source cleanup and peer stop/deletion, which together released all CP accounting holds; earlier sections describe the state at their own verification point. The original failed resume operation, failed report and witness are unchanged. Installation teardown and witness retirement remain open.

## Database prerequisite

Read-only QGA19478 verified Python3.12.3, PostgreSQL16.15 tools at `/usr/lib/postgresql/16/bin`, 276 schema objects, no other active database sessions and approximately20.36GB available. The original application role has neither CREATEDB nor superuser. The reviewed backup tool therefore uses its explicit local-peer maintenance option only for a separate validation database's lifecycle.

The first installed attempt used reviewed source `f27a39b3932527cc00f5c0c1f8d79637a82b680e`, script SHA256 `99758527c8e8141a6ba3581e2856389cd8862445dd6345fb9060dae968565485`, at `/opt/agents-cloud-lab/recovery-backup-f27a39b3-20261117/retained_schema_backup.py`. QGA19529 exited1 at `original_inventory`; the protected `attempt-1/receipt.json` records `validated=false`. No dump or validation database was created. Follow-up QGA19557 independently found no `ac_restore_*` database. QGA19572 established that the inventory SQL succeeded but the supported-kind gate refused the schema's two normal views: 76 tables,2 views,198 indexes. A view-definition verification correction was required before the subsequent uniquely named attempt. Do not reuse or remove the failed attempt.

## Pinned staged binaries

Built clean source `a043251663103f4ce93e35ae0507bff9c8a294dc` with CGO disabled, Linux/amd64 and `-trimpath`. All four outputs are static ELF binaries. The compressed package SHA256 is `2deb829341c25ee044cf6c7c19f2a9f1fafac4bf554edee4155dc83aee7f3e9f` (40,294,196 bytes). It was transferred through UUID-checked QGA to a new directory `/opt/agents-cloud-lab/recovery-a0432516-20261117`; QGA19607 independently verified every binary hash, byte count, root ownership, single link and mode0555 before any execution.

| Binary | SHA256 |
| --- | --- |
| node-agent | `3193d51cfb645ba2ce66cb07f900b6d3fb108e9f40fecae18ef811fdb35c691c` |
| control-plane | `6a500c2cda797cb1804c2634d5d57ab1c28013cb8a65d07f200ec60d55d7cea0` |
| vmctl | `6afd6a7f1e61006a4e7d0132bb704836ce84a83ef83f64f50c727cefa6f51b0c` |
| failed-network-terminal | `1c9e9c26793dfca2529a1bc451d4d0634946d04d0593eec55413a994828a03b0` |

## Prepared helper inputs

QGA19620 verified the original helper/profile file hashes and workspace/fleet inode bindings. The retained base-profile record is version1 with canonical digest `a489e1b06560519a5e805fb980364722f3368017737e31aec1202ba3ed1fb3fd`. A separate private configuration adds only the historical binding and ordinary recovery policy, pinned to the new node-agent digest. Its SHA256 is `2fd0d38255e1d7d24bb572a1a5d7ee74ba1a058e24a78a05da0946a53dc7030f`.

The proposed unit SHA256 is `845caf6f041c5865d1875018e5b58eca51163a30c4f2b7c70d31acfaa4d93a1d`. QGA19631 confirmed its diff changes only ExecStart to the staged `helper-recovery --config` command and Restart to `no`. Original bytes remain preserved. The reviewed proposal was subsequently installed as recorded below. Protected capture/accepted files for challenge `a7b30cfd3c45f4b2edbfed8b7d42de2f` remain root0600, single-link. File hashes are `8b32b41a76ea65ffd03bcec16609a02e8544c4ff5e68dc5ad3971a2ad2ca49b2` and `529f59d5cedbc7ce62c6dbc86ea59975d4ad6fae131d6dcd64f90506612bceb7`; these are file-integrity pins, not canonical typed proof digests or a new qualification.

Historical helper/VMM PIDs4462/17967 were absent. The network prerequisite remains active/exited with its original successful PID4439 and start08:15:51 UTC. The node certificate expired10:01:09 UTC; supported identity-preserving certificate recovery is still required. Original operator session and server certificate validity must be rechecked at use.

Raw protected operator evidence is under `/Users/cristian/.local/share/agents-cloud-network-run-d03ddde7/`; build manifest and package are under `/Users/cristian/.local/share/agents-cloud-tools/retained-d03-recovery-a0432516-20261117/`. The backup/isolated restore and subsequent service startup are recorded below. The retained payloads and endpoint journal remain preserved. At this preparation point, typed recovery/cleanup, final teardown and full M0–M7 acceptance remained open; see the later sections for current status.


## Corrected installed backup verified

PR312 source `41da46d4788982d13b8b8a865391312a07aae92c` adds exact view-definition, output-column and sorted-option comparison without evaluating volatile view rows. Reviewed script SHA256 `896a7a4791e9dd4ae861ba98782d4135757beb659079f45369543238a870d2a4` was staged beside the original script; neither the failed attempt nor original script was overwritten.

QGA19649 ran the corrected tool into new protected `attempt-2`. It produced a 958,391-byte dump, SHA256 `c3136301395ae547524c52a1a8bd51af064da6fe8c10bc79df13d5b0155eeb1e`, and restored it into isolated database `ac_restore_abd536b29912457e996dedf7284d37d1`, OID34917, owned by the original application role. Catalog, view definitions and table-content inventory matched digest `8f9b0e0d4d3d99d580e7d075c296db951d416e8498ef4351b44f6f68427fddfa`. The receipt records restore verified, restore removed and validated, all true.

Independent QGA19702 then rehashed the root0600, single-link dump, verified no `ac_restore_*` databases remain, rechecked that the original application role still has neither CREATEDB nor superuser, and recomputed the unchanged original inventory. The failed `attempt-1` remains preserved. At this backup verification point, helper and node were inactive with MainPID0. The verified dump is retained at `/opt/agents-cloud-lab/recovery-backup-f27a39b3-20261117/attempt-2/schema.dump`; keep it protected for reviewed rollback. This is local schema recovery proof, not an off-host backup or broader disaster-recovery acceptance.

## Restricted recovery services running

After the verified backup, QGA19727 atomically installed only the reviewed helper unit and requested startup once. QGA19799 verified helper PID19789, start ticks2000812, root:GID61002, exact staged executable SHA3193d51… and active/running readiness at13:17:23 UTC. Restart is disabled. The ordinary node remained stopped; the network prerequisite retained its original PID4439/start08:15:51 UTC without rerun. This readiness does not prove the full protected historical source chain: typed preparation must still verify signatures, original validity interval, capture and smoke-journal linkage.

QGA19815 started the owned transient unit `ac-d03-recovery-cp-a0432516.service` once, using the pinned control plane, original server configuration/schema/signers and `--historical-recovery`. QGA19859 independently verified PID19833, exact binary hash and restricted flag, active/running state, HTTPS health200 and the existing operator session. Ordinary heartbeat and machine creation routes both returned403. QGA20052 read the original migration ledger; all57 ordered versions, names and SQL hashes match the frozen a043 source.

## Certificate delivery failed before execution

QGA19881 invoked the supported stopped-unit certificate preparation through the reviewed wrapper. Systemd returned203/EXEC. The wrapper preserved output/receipt evidence, removed its owned override, restored original unit properties and left the node stopped (MainPID0, failed state, no drop-ins). QGA20028 verified `restored_stopped` and empty CLI output. QGA20039 established the cause: `/opt/agents-cloud-lab` is root0700, so UID61002 cannot traverse to the otherwise root0555 executable. The journal reports permission denied before the CLI ran. No ticket was issued or certificate redeemed.

Keep the failed attempt at `private/certificate-prepare-delivery` and its configuration. Do not weaken the shared lab directory permissions or rerun this delivery. A separately reviewed adapter change must expose only the pinned executable within the service namespace, retain credential/state bindings and use a fresh attempt. At that point, helper PID19789 and restricted control plane PID19833 remained running while the correction was prepared.

Fresh parent observations before/after startup matched running container identities, running service names, normalized IPv4/IPv6 firewall hash and quarantined lab01 UUID. This scoped comparison does not claim full application functional testing.

## Installed certificate recovery verified

PR316 was reviewed at `0e02b3a802be1d16793f39b8fdcbf86cd34aab13`, composed without runtime changes at `dff96a2fa0acefffe1dff67513f39a260e5690ba`, and normally merged as `aaea0bb3d2b5989b30bfd36dc3b20eda1dd0fab2`. The corrected wrapper privately overmounts existing `/run/lock` in the one-shot service namespace and binds only the pinned executable read-only. It preserves original credential/state bindings, checks effective namespace properties and restores the original stopped unit. Nineteen adapter tests and nine actual-systemd methods passed, including the reproduced203, UID61002 execution of the exact binary inode, interruptions and foreign-target refusal. No host mountpoint residue is left.

QGA20122 staged76 unchanged, hash-verified a043 dependencies into a new root0700 directory `private/delivery-0e02b3a8`. Only the wrapper changed, SHA256 `2d7a5aaf0d78f7cb11508a6066f13ca4949a76f8330ad959264238bd3cd37e46`; QGA20136 verified it before execution. No running helper/control-plane binary or original script was replaced, and the shared lab ancestor remains root0700.

QGA20153 ran fresh `certificate-prepare-delivery-2` successfully. QGA20304 verified its restored-stopped receipt and CSR digest `e94b04607cf4b3885f7b1f5725ee6b085d23ff777356fb05dc3401eb013c36ff`, bound to original node `3b9ec0b588b958292a344dc3a44491f6` and expired fingerprint `bdd911ec536173dddafb067743f60cbad1cc45a703e4cf5ccac0e709ee25919e`. The failed first attempt remains intact.

QGA20318 issued a300-second administrator recovery ticket and redeemed it through `certificate-redeem-delivery-1`. Ticket material stayed in protected files and was never printed. Independent QGA20475 verified the original node ID, unchanged non-certificate identity fields/trust/history, a different private-key digest, root-CA signature and client usage, and UID/GID61002 mode0600 single-link identity storage. Replacement certificate fingerprint is `7298e1e336ec7a447cc72d40d832dbe8e9defe47de5c99dfe904180c86fea9d0`, valid13:36:13–14:37:13 UTC on2026-11-17.

The ordinary node is inactive with MainPID0 and no drop-ins; the namespace target is absent on the host. Helper19789 and restricted CP19833 remain active. Certificate recovery is separate from protected source-provenance validation and selected failed-resume recovery. At this certificate-verification point no recovery admission, payload cleanup or accounting release was credited.

## Selected recovery admitted

Read-only QGA20497 confirmed the actual original command is version5, its nested resume exactly equals the protected retained intent, the original completion receipt is absent, and the current checkpoint still selects failed resume `b06461c93e1c8b27d5e69da2dc46b7c3`. Admission uses exported version5 command digest `711c7178b930fdf873b34190972745057fa3c4447ed648e8e06b7adb693fb097`; the nested `machine_command_sha256` is a distinct outer preimage binding. A proposed substitution of the preimage digest was rejected during review before submission; both local drafts remain preserved.

Authenticated QGA20516 admitted recovery operation `2df316a3a3df59b937029ba46de2294e` for checkpoint `2e508772ddd7aca23775e6485bb725ac`, issued13:40:46.430548 UTC with the issuer's exact35-second drain boundary13:41:21.430548 UTC. QGA20533 independently matched the returned command against the stored immutable command/hash `fe73daed7b8a7d7ad052aa65e210f48ff4ce68cea1019b50edcd9bc1885bab8e`, confirmed checkpoint state `resume_recovering`, and found neither an original completion receipt nor recovery terminal result. This admission fences future original execution; it is not process-death, protected source-proof, cleanup or reservation-release evidence.

## Selected recovery terminal accepted; holds preserved

QGA20548 delivered only recovery operation `2df316a3a3df59b937029ba46de2294e` after its issuer-generated drain boundary. The supported node CLI completed successfully and the wrapper restored the ordinary node stopped. The helper's actual typed preparation/execution passed its protected historical source, signed acceptance, original interval, capture/smoke linkage and current executor/resource checks; no requalification or synthetic source history was used.

Independent QGA20757 read the accepted CP result at13:41:40.897210968 UTC, verified recovery operation status `succeeded`, retained absence of the original resume completion, and exact equality with the completed durable node checkpoint journal. QGA20776 checked the result's executor-absence, resources-drained and payload-preserved flags. It independently verified all pre-disposal reservations remain: primary and peer each1vCPU/1536MiB/6144MiB, current checkpoint and predecessor each12480MiB.

This is terminal recovery of the failed launched resume, not successful resume acceptance. Failed-copy disposal, full source/checkpoint cleanup, peer reconciliation/deletion, installation teardown and witness archival remain separate gates. No disk payload or reservation release is credited by this terminal recovery.

## Failed-copy disposal verified

QGA20799 admitted disposal `ef4bb69c9f7737e0d5a416d9fd87f43f` (command `d557f03d0dcd81cd5d4e4125404a9c968af1ae7249fb69d53dac4f44c24ee00d`) for recovery `2df316a3…` with helper pin `3193d51c…` and a 4,160 MiB copy budget. QGA20820 delivered it through the stopped-unit wrapper (exit 0). Independent QGA21046 verified status `succeeded`, completion 13:47:07.290158812 UTC, equality with the completed node journal, `released_copy_disk_mib` 4160, and the current checkpoint `2e508772…` hold reduced from 12,480 to 8,320 MiB. The predecessor and both machine holds were unchanged. The failed copy directory was removed; both retained source disks and checkpoint payloads remained. The first verifier, QGA21018, used an incorrect directory filter; it is retained as a verifier error, not a product failure.

## Full source cleanup rejected after its grant expired

QGA21067 admitted cleanup `b712121121c63c64adc965268ac2124e` (command `c9325204c2104a4f8524232fbfdf4527165dd46bd404fe3dbefe775b0e470df8`) for 13 checkpoints, 12 source copies and original owner `57a8ea4e…`. QGA21088 exited 1 with `helper probe rejected`; the wrapper restored the node stopped. Preparation took about 32 seconds. The CP then issued its single 30-second execution grant, 13:51:07.222999–13:51:37.222999 UTC, for execution `367fe1502a77906867ce7dda03271542ce9958e2e4476379bfb14433f3d0911f`. The helper removed all planned payloads, stamped completion at 13:51:37.198242013 UTC (24.8 ms before expiry) and durably published its protected `completed.json` at about 13:51:37.52. Its post-publication deadline boundary and post-execution grant re-verification against the current time then returned 409. QGA21706, QGA21725 and QGA21744 confirmed a pending CP operation with one grant, a node journal execution intent without result, a valid protected helper receipt, empty payload directories and unchanged holds. This is a fail-closed lost response, not a deletion failure.

## Certificate recovery repeated; cleanup reconciled

The 13:36 replacement certificate expired at 14:37:13 UTC. Read-only gate QGA22313 verified the boot, pinned helper/CP/wrapper/vmctl, restricted historical routing (ordinary routes 403), a stopped node, no workspace lock holder, a current CP signing key ID `ccebda70…` equal to the cleanup grant's key ID, a pending CP cleanup with exactly one matching grant, agreement between the node journal and helper receipt, the machine still bound to failed resume `b06461c9…`, unreleased primary/checkpoint holds, and no stops, open transfers, terminals, restore references or cleanup repairs.

QGA22335 prepared fresh certificate recovery in `certificate-prepare-delivery-3` (prior `7298e1e3…`, CSR `85e6b762…`). QGA22502 issued 300-second ticket ID `1f451207fa1b24fc2be0b5260df8e83d` (a non-secret identifier; the bearer token stayed in a protected file) and redeemed it in `certificate-redeem-delivery-2`. Independent QGA22659 verified the same node ID, preserved non-certificate identity fields, a new key, a CA-verified client certificate `32c4a87ed48393bdb8f3803bb104ae7c66f3b4314b2dbc9625691bfea0c2353e` valid 15:16:06–16:17:06 UTC, and the node stopped.

QGA22698 redelivered only the existing cleanup selector in new work directory `ordinary-cleanup-delivery-2` (exit 0). The node recovered the protected receipt by lookup and acknowledged it; no new grant, preparation or helper execution record was created. An earlier attempt, QGA22675, failed in its own precondition script before invoking the wrapper; QGA22687 confirmed no delivery. Independent QGA22879 verified CP status `succeeded` at 15:18:05.832 UTC and field-by-field equality between the CP result and helper receipt: execution `367fe150…`, completion 13:51:37.198242013 UTC, removed amounts, plan/chain digests, flags, preparation and command. It also verified one grant, no repairs, a completed node journal with the same result, all 13 checkpoints retired, release of both checkpoint holds (8,320 and 12,480 MiB) and of primary machine `0a509735…`'s 1 vCPU/1,536 MiB/6,144 MiB reservation, and the primary machine marked deleted.

Remaining: peer `ac4d3f74…` still holds 1 vCPU/1,536 MiB/6,144 MiB and requires exact stop reconciliation and typed deletion. Failed resume operation `b06461c9…` remains `pending`. Network/forwarding state for `0a509735…`, retained helper checkpoint-network records and both consumed recovery-ticket files remain for teardown. Helper PID19789 and restricted CP PID19833 remain running; the ordinary node is stopped. Installation teardown and witness archival remain open.

Source follow-up, not required for this reconciliation: executors check their deadline after durable receipt publication, and helper handlers re-verify grants against the current time; the fixed 30-second cleanup execution grant is marginal for multi-gigabyte deletion. Operator evidence: `agents-cloud-network-run-d03ddde7/ordinary-{disposal,cleanup}-*-20261117-*` and `labop-*-20261117-*`.

## Peer reconciliation and deletion completed

Peer stop reconciliation (`cefba441…`) and typed deletion (`e5d11ca4…`) completed at 15:53–15:54 UTC. Independent checks then found zero CP machine and checkpoint holds and the restricted CP stopped. Installation teardown and witness retirement remain open. See the [peer cleanup report](retained-d03-peer-cleanup-2026-11-17.md).
