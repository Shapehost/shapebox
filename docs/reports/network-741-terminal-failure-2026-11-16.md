# Network741 terminal failure and preservation evidence

Status: failed integration run, retained for diagnosis/recovery. No successful cycle, runtime cleanup, storage release or reliability acceptance is claimed.

Run `service-split-13345ca8d8d1` used exact staged source `f5b8f616bf0b581c7e9f1a72b555c482be931856`; the coordinator verified all 3,799 source-manifest entries before launch plus candidate/root/data/guest/initrd pins. Fresh public witness `741cc689bc222f651edf76e8d7c9d2c7` was independently observed at sequence 0 immediately before launch. Controller 86231, launcher 86326 and guest QGA68666 identify this attempt; the preserved live handle bound the correct VM UUID. Local evidence root is `/Users/cristian/.local/share/agents-cloud-network-run-741cc689`.

The controller exited 1 and launcher finished; guest terminal exit 1 recorded RuntimeError. The report has `passed:false`, error `GDB observation deadline or exit`, managed checkpoint stage `resume_1`, zero completed cycles, cleanup error `Scoped reboot fixture command failed: vmctl`, `cleanup_verified:false` and `retained_for_recovery:true`. Report SHA-256 is `a68531c97b1b5d26fc3c6d01afc2bd1edb16cb56e89838d0e6096da6b0cc7fcb`; harness SHA-256 `74b133f3ddcdc2ccee7a7052271549ae74fd06ffd576fb40b21adf1781e81a22`. This agent read `failed-report.json`, launcher/controller terminal metadata and compared the parent snapshots locally. The original helper error remains unexposed; the independent route-ordering diagnostic below establishes a concrete defect without proving it was the sole cause of this run's failure.

Exact report binary pins:

| Binary | SHA-256 |
| --- | --- |
| control-plane | `1df6221c97cb6b72424c7763ab79caa865c07bb52a354149a863c462f703d55a` |
| vmctl | `6ae89bfdc98bff4a466ea820f5574d3a46d52d963e02bcb9865abd22c6e01a86` |
| node-agent | `47d2fd3c95168eddf7cee1f0777efc381813ed114ca471859254efafce82fe29` |
| guest-agent | `c16f77bd82e00e22c9c9b3a98fffa37db34a5473d445127eb1f196c3560f0c8e` |
| lab-network-io | `fa0e6b3e6739b2702d9d05a1958b8ad351ab2b270eaf2f297bc50ed87cb7f7ed` |

The released gate marker is present: 288 bytes, SHA-256 `7b41128ec52581f2bc78b3bcca62a58037ba9dbc11cb438c2464c0eaf7127868`. The coordinator reports its completion/external-witness proof is false while `helper_detached:true`. Presence or detachment is not successful gate proof. Preserve the exact marker and controller witness observations; do not replace this failed boundary with `not_reached` or a success claim.

Parent preservation passed: local `parent-before.json` and `parent-after.json` are equal across all keys after removing only `observed_at`, with no differences. The coordinator observed helper/node services inactive with `MainPID=0` and a process scan finding no GDB, Firecracker or node-agent. The coordinator subsequently verified original VMM PIDs 69093/69183 and guest launcher QGA68666 explicitly absent (QGA70192), alongside the root-wide process scan with no Firecracker/node-agent/GDB (QGA70180). Further read-only inspection (QGA70302) found persistent-network intent and released records for the resumed operation identified by the coordinator as `5d…`, with its namespace absent and helper/node services inactive. This selected process/namespace absence does not establish complete containment: resumed-operation partial staging and checkpoint artifacts still require scoped inspection/quarantine. Storage recovery and cleanup remain unproven.

Witness 741 is now consumed and must not be reset or reused. Preserve the new run's report, schema, installation plan, node identity, checkpoints/backing files, root and data state, helper journals and gate artifacts, alongside historical 442 permanent registry and e604 archives. Further read-only diagnosis must identify the exact failed vmctl action, CP checkpoint/exec/file-session states and original runtime process/cgroup ownership before selecting recovery. The e604-specific archive executor hardcodes its own run, paths, anchors and manifest identities and cannot be applied to 13345 or safely repurposed by an unreviewed string replacement. Any new recovery/archive plan must bind this run's exact identities and preserve all holds until typed release evidence exists.

The next work is diagnosis, exact client/installation ownership verification and reviewed scoped recovery—not another workload attempt. A later fresh witness requires the applicable reviewed terminal-proof/archive transition. The original failed report stays failed; broader M0–M7 gates remain open.

## Independently reproduced route-ordering defect

The coordinator ran bounded root diagnostics in newly created isolated network namespaces (QGA70348/QGA70366), separate from the retained runtime. Local sanitized evidence `/Users/cristian/.local/share/agents-cloud-network-run-741cc689/down-link-route-evidence.json` was read by this agent. Adding the gateway route through a DOWN veth returned exit2, `Nexthop has invalid gateway`; the same route after bringing the interface UP returned exit0. Alternative attempts using `onlink` or an explicit connected route while the interface remained DOWN also returned exit2 (`Nexthop device is not up`, `Device for nexthop is not up`, or invalid gateway). The diagnostic wrapper itself exited0 because it collected these expected command outcomes; this is not a product-run pass.

Source inspection at exact failed-run commit `f5b8f616bf0b581c7e9f1a72b555c482be931856`, `internal/hostruntime/network_pool_linux.go`, confirms the restore path intentionally leaves the outer interface DOWN, then attempts to add `GuestSubnet via PeerIP dev outer` before publishing `.staged.json`. The isolated tests deterministically reproduce rejection of that ordering. The original failed helper's underlying error was not exposed, so this evidence does not establish the defect as the sole failure cause or resolve other restore/cleanup conditions. An ACK-safe route-ordering fix is being implemented separately and requires its own source review and actual validation; simply enabling networking early would bypass the intended restore boundary.

The original report remains failed with zero completed cycles. Its retained artifacts, consumed witness, unresolved containment/storage recovery and pending final acceptance remain unchanged by this diagnostic.

## Live checkpoint ownership inspection

Read-only QGA70562 on the same lab boot verified the retained checkpoint ownership at revision 2, phase `resume_claimed`, for resume operation `5d170a95714ccae24b6d384354903f36`. Its command hash matches the durable resume-intent file. The source exit is recorded, but no resumed runtime identity or resume-exit proof exists. The checkpoint-deletions directory is absent. The exact metadata, inode identities and file hashes are retained in [sanitized observation](evidence/network13345-resume-claim.json); the private terminal receipt is `/Users/cristian/.local/share/agents-cloud-tools/network741-pending-evidence/ownership-live-qga.json`.

Source inspection confirms `PersistentManager.Resume` commits `ClaimResume` before the resume intent and runtime preparation. Existing preclaim abort rejects this state. Absence of a prepared receipt cannot be treated as absence of a durable claim, process-exit proof, or permission to retry an old operation. The current v1 ownership model records a single resume identity, so safe replacement attempts require an explicit durable model and replay fence rather than clearing the claim. That product recovery work remains open.

A separate fresh read-only observation, QGA70521, verified the original report hash unchanged, node and helper services inactive with MainPID 0, the network oneshot active with MainPID 0, and IPv4 forwarding still 1. These observations do not establish checkpoint collection or complete cleanup. No checkpoint bytes, ownership records, CP holds or consumed witness were modified.

PR #207 and PR #208 were reviewed at their final revisions and merged. The 19 diagnostic tests, actual isolated Linux route regression and 13 checkpoint/restore contract tests passed. Those changes have not yet passed a fresh microVM two-cycle run.
