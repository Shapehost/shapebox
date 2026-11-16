# Installed retained-resume retirement and exact-copy disposal

At `2026-11-16T07:10:27.475015Z`, the original lab control plane completed retirement of the failed resume from `service-split-13345ca8d8d1`. The source machine is suspended and its checkpoint is `resume_retryable`. The old resume is canceled and permanently recorded as a retired attempt. Only the source machine's compute reservation was released. At this retirement boundary, disk reservations and the quarantined copy remained retained. A subsequent exact-copy disposal completed at 07:13:37 UTC, removed only that failed attempt’s quarantine and released its 4160 MiB reserved copy budget; the source checkpoint and remaining holds are preserved.

This is installed retirement acceptance through the original node identity, signed helper preparation/mutation, durable ownership journal, and control-plane completion. It does not establish warm restore under a new helper generation, successful network checkpoint cycles, source cleanup, or full M0 readiness. The original run remains failed with zero accepted cycles.

## Exact scope and evidence

| Identity | Value |
| --- | --- |
| Lab VM UUID | `7d884427-4524-4109-a73b-fc847229a72d` |
| Source machine | `6726b1272d2ddd573d118eb9d694025c` |
| Checkpoint | `c27d13fa378facb5ab4788df4e27bc27` |
| Failed resume | `5d170a95714ccae24b6d384354903f36` |
| Retirement operation | `bea9a33c161d237f3b074075e306cdde` |
| Typed retirement command SHA256 | `222de64f2370f2f2bf43df831382e2924593d04d1479276b23f08080a13b4ba5` |
| Retained node generation | `35dd3742e7826ad9ce1d349b3d87a4ec569a104686565121fbbaccd010c69c1b` |
| Ownership after retirement | version 2, revision 3, `resume_retryable` |
| Ownership file SHA256 | `df6ef00c1d7595469ffad0947c8025786728b36f5203516f469810ee32c13cc3` |

The recovery helper was built from `9143ec99278dc78f33d3f55f3719fc995f79117f`, Linux/amd64 binary SHA256 `0dc306f1118037beb72ee36eae4430d355c3b094bd971874c4044da99180ddbe`. Its [build receipt](evidence/retained-13345-retirement/helper-build.json) records the pre-install build state; the later startup observation below proves execution. The control plane, administrative CLI and one-shot node executable use the separately reviewed [8136090 build and staging](recovery-8136090-build-2026-11-16.md).

The [preflight observation](evidence/retained-13345-retirement/admission-preflight.txt) confirms the original ordinary node and helper were stopped and the selected machine/checkpoint were still resuming. The dedicated historical helper reached running state with PID 72798 and socket mode 0660, UID 0/GID 61002. [Helper startup](evidence/retained-13345-retirement/helper-startup.txt).

The authenticated administrative admission selected the exact preserved ownership and reviewed historical helper/provenance binding. It returned `resume_retiring`, `replayed:false`; the [command identity](evidence/retained-13345-retirement/admitted-command.json) records the domain-separated Go command hash, not a generic JSON-file hash. Admission did not itself release holds.

The one-shot delivery ran as the original node UID/GID 61002 with the original credentials and state mapped into their expected paths. It invoked only `checkpoint-recovery-deliver --phase resume-retirement` for the admitted operation/hash. It did not start the ordinary worker, re-enroll, qualify, or observe a new generation. [Launch](evidence/retained-13345-retirement/delivery-launch.txt); [terminal service output](evidence/retained-13345-retirement/delivery-terminal.txt) records exit 0 and `delivery_completed:true`.

## Independently observed durable result

The [database and ownership verification](evidence/retained-13345-retirement/verification-success.txt) establishes:

- Source desired/observed state is `suspended`; node generation remains unchanged.
- Checkpoint state is `resume_retryable`; failed resume status is `canceled`; retirement status is `succeeded`, with a stored result and completion timestamp.
- The source's 1 vCPU and 1536 MiB compute reservation has `compute_released_at` set. Its 6144 MiB disk reservation remains unreleased.
- The checkpoint's 12480 MiB reservation remains unreleased. The peer's 1 vCPU, 1536 MiB memory and 6144 MiB disk reservation are unchanged and unreleased.
- Ownership preserves the real original source-exit receipt and adds the exact failed attempt to `retired_attempts`, with quarantine hash `aa8732d3683ae09f44ff8651000495f4bc63eced59fe00f90f2037b1b5bd6236` and retained inventory charge 4150 MiB. That measured retained charge is distinct from the reserved copy budget; no disk-release credit is inferred from either value.
- Original failed report SHA256 remains `a68531c97b1b5d26fc3c6d01afc2bd1edb16cb56e89838d0e6096da6b0cc7fcb`.

The first read-only verification query used nonexistent `operations.state` rather than `operations.status`; earlier SELECTs succeeded, then the query stopped. Its [failure output](evidence/retained-13345-retirement/verification-query-failure.txt) is preserved separately. Correcting the observation query required no database repair, repeated retirement, or rewritten evidence.

The parent [before](evidence/retained-13345-retirement/parent-before.json) and [after](evidence/retained-13345-retirement/parent-after.json) observations match excluding observation time: running containers, running services, normalized IPv4/IPv6 firewall, and VM UUID. This proves preservation of those observed parent surfaces; it is not an exhaustive application-level health audit.

## Subsequent exact-copy disposal

The operator admitted the completed retirement to the existing typed disposal API, then delivered only disposal operation `b5905750504dce07b44696f970e1f74b`, command SHA256 `67287757bfcfa45b5d01e3d6dbcc99fa8296961fae5e4c4f8ee5c1c6591e07bd`. The allocation was `checkpoint_initial`, with a 4160 MiB reserved copy budget. [Admission identity](evidence/retained-13345-retirement/disposal-command.json); [one-shot launch](evidence/retained-13345-retirement/disposal-launch.txt).

Before deletion, a protected archive preserved 174 small JSON metadata files (532480 bytes, SHA256 `1ebe64c10e4e743fa92453e8b48fc2765b6aec910cce53a230b9363c3c53fe50`). A separate baseline pinned all 15 source disks and checkpoint files by content hash and device/inode, SHA256 `29da318930d41eebc8917f45da69294cc1fac910b46d79bc505eb98d5f561b44`. These are metadata and source-preservation evidence, not an independent backup of all payloads. [Metadata archive receipt](evidence/retained-13345-retirement/disposal-audit-backup.txt); [source baseline receipt](evidence/retained-13345-retirement/source-baseline.txt).

The [disposal delivery](evidence/retained-13345-retirement/disposal-terminal.txt) exited 0 with `delivery_completed:true`. [Independent verification](evidence/retained-13345-retirement/disposal-verification.txt) confirmed local and control-plane disposal receipts are equal, `objects_removed:true`, exact quarantine absent, and retirement/disposal history preserved. Completion time is `2026-11-16T07:13:37.768246579Z`.

Exactly 4160 MiB was released: checkpoint reservation fell from 12480 MiB to 8320 MiB and remains unreleased. Source machine disk 6144 MiB remains held; its earlier compute release is unchanged. Peer reservations and historical node generation remain unchanged. All 15 source disks and checkpoint files retain their original content hashes and device/inode identities. The checkpoint remains `resume_retryable`; no new resume, source collection or full cleanup is credited.

The [final service observation](evidence/retained-13345-retirement/recovery-stop.txt) confirms both scoped recovery services and the ordinary node/helper are inactive with PID 0 and successful results. The original failed report is still unchanged.

A protected post-disposal database dump preserves the completed state:841480 bytes, SHA256 `881ae1626aa6b34da4aef1f3ee23bb1f32cd30d82aee78aca700d5684521b63b`. Its table of contents was readable; this new dump was not restore-tested. The earlier pre-recovery dump had a separate isolated restore test. [Terminal backup receipt](evidence/retained-13345-retirement/terminal-backup.txt). The peer's stored `running/running` state in that receipt is historical control-plane state, not fresh process-liveness evidence.

### Final parent-observation limitation

The full parent baseline matched immediately after retirement, as recorded above. The [final snapshot after disposal](evidence/retained-13345-retirement/parent-after-disposal.json) does **not** fully match the original baseline. It includes two new containers (`cw-render-w1`, `cw-render-rtmp`), a running `NetworkManager-dispatcher.service`, and a different normalized firewall hash. No baseline containers or running services disappeared; VM identity is unchanged. The [curated delta](evidence/retained-13345-retirement/parent-final-delta.json) records this precisely.

Root's [read-only follow-up](evidence/retained-13345-retirement/parent-render-observation.txt) identified the new containers as unrelated render workloads created at 07:14:36–37 UTC, after the disposal completion. No parent configuration mutation was performed by this recovery sequence, but concurrent activity means final parent equality and sole attribution of the firewall difference cannot be proven. Do not describe this final observation as a clean unchanged-parent gate or infer that the firewall difference came only from Docker.

## Separate transition-store source delivery

[PR #230](https://github.com/ccycv/agents-cloud/pull/230), reviewed at exact `f60a4d2b4ed6f14b32ea6fe9d7959e08c2ec9e5f`, merged into network integration as `a06eb532380c927bd04bc17e193eb3347ed42855`. Review found no blocking issues. No required hosted checks were reported. This change implements typed v3 lifecycle and crash-resumable collection in the store; it was not the installed retirement executable and does not enable cross-generation execution by itself.

Native Linux ARM64 tests used unchanged binary SHA256 `ca196e33322bbf1127f239a78def5754dfe46b9459591aba07303b15c293a5e7` in image `sha256:8efafb5922b98d5effdccb914f7848c556bdfe45d954a6e2b06b850a6ce52db8`, with no network and a read-only root filesystem:

- `-test.run '^TestTransition'`: [all nine top-level tests passed](evidence/retained-13345-retirement/transition-linux.txt), including four subprocess crash boundaries and substitution/cancellation refusal.
- `-test.run '^Test(Ownership|ResumeDisposal|Collection)'`: [legacy regressions passed](evidence/retained-13345-retirement/legacy-linux.txt). The standalone child helper skips intentionally; parent tests exercise child-process recovery.

Initial runs failed because the fixture home was read-only and then because the container UID could not access the private fixture directory. Both [home failure](evidence/retained-13345-retirement/transition-fixture-home-failure.txt) and [UID failure](evidence/retained-13345-retirement/transition-fixture-uid-failure.txt) remain preserved. Supplying `HOME=/run` and explicit container UID 0/GID 0 fixed the fixture without changing the test binary. These tests prove local Linux process/filesystem behavior, not power-loss durability or installed transition integration.

[PR #231](https://github.com/ccycv/agents-cloud/pull/231) subsequently merged as `3cf9d1e91a3fb8b2999d6b2da8141b3635027ebe`, after source review of `70b313a` and native Linux projection tests (nine top-level tests and twelve subcases passed). The [projection log](evidence/retained-13345-retirement/transition-projection-linux.txt) is separate source evidence. This reader slice enables conservative typed discovery and original suspend lookup; every transition phase retains debt, and ordinary mutation consumers still refuse v3. It does not enable transition execution or release holds.

The [evidence index](evidence/retained-13345-retirement/index.json) binds the curated files. No private keys, session cookies, tickets, database URLs, or fixture credentials are included.
