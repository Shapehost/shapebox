# Retained d03 recovery preparation

The original d03 reliability attempt remains failed after 12 completed cycles. This report records recovery prerequisites and staged artifacts only; no recovery helper/control plane has been started, no certificate redeemed, and no payload or accounting hold released.

## Database prerequisite

Read-only QGA19478 verified Python3.12.3, PostgreSQL16.15 tools at `/usr/lib/postgresql/16/bin`, 276 schema objects, no other active database sessions and approximately20.36GB available. The original application role has neither CREATEDB nor superuser. The reviewed backup tool therefore uses its explicit local-peer maintenance option only for a separate validation database's lifecycle.

The first installed attempt used reviewed source `f27a39b3932527cc00f5c0c1f8d79637a82b680e`, script SHA256 `99758527c8e8141a6ba3581e2856389cd8862445dd6345fb9060dae968565485`, at `/opt/agents-cloud-lab/recovery-backup-f27a39b3-20261117/retained_schema_backup.py`. QGA19529 exited1 at `original_inventory`; the protected `attempt-1/receipt.json` records `validated=false`. No dump or validation database was created. Follow-up QGA19557 independently found no `ac_restore_*` database. QGA19572 established that the inventory SQL succeeded but the supported-kind gate refused the schema's two normal views: 76 tables,2 views,198 indexes. A view-definition verification correction is required before a new uniquely named attempt. Do not reuse or remove the failed attempt.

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

The proposed unit SHA256 is `845caf6f041c5865d1875018e5b58eca51163a30c4f2b7c70d31acfaa4d93a1d`. QGA19631 confirmed its diff changes only ExecStart to the staged `helper-recovery --config` command and Restart to `no`. Original bytes remain preserved; the proposal has not replaced the installed unit. Protected capture/accepted files for challenge `a7b30cfd3c45f4b2edbfed8b7d42de2f` remain root0600, single-link. File hashes are `8b32b41a76ea65ffd03bcec16609a02e8544c4ff5e68dc5ad3971a2ad2ca49b2` and `529f59d5cedbc7ce62c6dbc86ea59975d4ad6fae131d6dcd64f90506612bceb7`; these are file-integrity pins, not canonical typed proof digests or a new qualification.

Historical helper/VMM PIDs4462/17967 were absent. The network prerequisite remains active/exited with its original successful PID4439 and start08:15:51 UTC. The node certificate expired10:01:09 UTC; supported identity-preserving certificate recovery is still required. Original operator session and server certificate validity must be rechecked at use.

Raw protected operator evidence is under `/Users/cristian/.local/share/agents-cloud-network-run-d03ddde7/`; build manifest and package are under `/Users/cristian/.local/share/agents-cloud-tools/retained-d03-recovery-a0432516-20261117/`. The original schema, installed service definitions, retained payloads and endpoint journal remain unchanged by this preparation. Backup/isolated restore is verified below. Actual service startup, typed recovery/cleanup, final teardown and full M0–M7 acceptance remain open.


## Corrected installed backup verified

PR312 source `41da46d4788982d13b8b8a865391312a07aae92c` adds exact view-definition, output-column and sorted-option comparison without evaluating volatile view rows. Reviewed script SHA256 `896a7a4791e9dd4ae861ba98782d4135757beb659079f45369543238a870d2a4` was staged beside the original script; neither the failed attempt nor original script was overwritten.

QGA19649 ran the corrected tool into new protected `attempt-2`. It produced a 958,391-byte dump, SHA256 `c3136301395ae547524c52a1a8bd51af064da6fe8c10bc79df13d5b0155eeb1e`, and restored it into isolated database `ac_restore_abd536b29912457e996dedf7284d37d1`, OID34917, owned by the original application role. Catalog, view definitions and table-content inventory matched digest `8f9b0e0d4d3d99d580e7d075c296db951d416e8498ef4351b44f6f68427fddfa`. The receipt records restore verified, restore removed and validated, all true.

Independent QGA19702 then rehashed the root0600, single-link dump, verified no `ac_restore_*` databases remain, rechecked that the original application role still has neither CREATEDB nor superuser, and recomputed the unchanged original inventory. The failed `attempt-1` remains preserved. Ordinary helper and node remain inactive with MainPID0. The verified dump is retained at `/opt/agents-cloud-lab/recovery-backup-f27a39b3-20261117/attempt-2/schema.dump`; keep it protected for reviewed rollback. This is local schema recovery proof, not an off-host backup or broader disaster-recovery acceptance.
