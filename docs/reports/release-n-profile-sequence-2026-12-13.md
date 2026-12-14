# Release N desktop and minimal qualification, 13 December 2026

**Hold H-N2 (4) before L01.** The current installer and scheduler can support separate qualified nodes. They cannot admit both reviewed image pairs on one node generation. For the existing window order, reserve a clean minimal installation on lab02 through L13 and L14 and obtain a separately approved desktop environment. Resolve the LW6 profile choice explicitly. If only one host is available, a single desktop-to-minimal handoff also needs a reviewed way to restore a clean teardown baseline.

The source review at `7ab362f8c` and the [later lab02 observation](#post-l08d-marker-check) grant no host, workload, teardown or schedule approval. Neither exercised a profile handoff. Capacity, reservations and the other [L01 prerequisites](../plans/completion/delegation.md#l01) remain independent.

## Why two registrations cannot qualify one node twice

The [candidate comparison](desktop-rebuild-2026-12-13.md) for `c5297202a` records the same guest agent but different root and data hashes for desktop and minimal. Each difference alone breaks the artifact match. Recheck all pins against the chosen release.

1. The installer pins [one smoke profile](../../internal/serviceinstall/plan.go#L147). The [host generation](../../internal/hostruntime/generation_linux.go#L140) includes the runtime shape, profile digest and workspace identity. The [helper](../../internal/localhelper/server.go#L466) advertises one effective shape digest.
2. [Placement](../../internal/machines/admission.go#L182) checks maintenance, pool, Ready scope, manifest and network suitability under locks. [Qualification](../../internal/machines/runtime_profile_capability.go) requires the reported generation to match the accepted receipt, an active policy matching its artifacts, the exact effective shape and, for explicit profiles, a current capability. Omitting the shape cannot bypass an explicit base.
3. [Discovery](../../internal/machines/discovery.go#L46) has a legacy branch and does not establish available capacity. A registered ID, a visible template or a Ready label is insufficient evidence of placement. The [helper start path](../../internal/localhelper/runtime.go#L241) independently compares the grant, node, generation, artifacts and profile before launch. The [candidate tests](../../internal/machines/runtime_profile_integration_test.go#L131) cover the capability-only and omitted-profile cases.

## Choose a sequence before pinning

[Install B.3 and C.1](../runbooks/release-n-lab02-install.md#c1-install-shape-decisions-h-n2) assign desktop to LW2, LW3 **and LW6**. Minimal covers LW4, LW5, LW7, LW8 and LW13. The [dependency chain](../plans/completion/delegation.md#l04) puts LW6 after LW5. Following both literally on one host means desktop → minimal → desktop → minimal. The independent [capacity review](release-n-capacity-2026-12-13.md) allows only one active desktop on the recorded lab02 shape. LW6 needs two simultaneous guests on the qualified node. Its minimal sizing is conditional on revising B.3. Review the later windows individually for profile and continuity requirements. Do not silently carry any qualification across a replacement.

| Option | Conditions and evidence limits |
|---|---|
| Separate installations, preserving window order | Run L02–03 on desktop, L04–05 on minimal, L06 on desktop, then L07 on minimal. Keep the inactive node out of placement and verify assignment on every run. Each needs its own enrollment, qualification and L01 baseline. This changes the single-install premise. Desktop LW6 requires a host able to run both guests with its qualification reserve. A second VM, changes to lab02-specific windows and any shared control plane need explicit review. The [offline profile](../runbooks/release-n-format4.md) assumes a colocated loopback endpoint. It cannot authorize a remote node configuration. |
| One desktop phase followed by one minimal phase | After L03, switch once and keep L04–07 on minimal **only if** the coordinator revises B.3. [LW6 P-1 through P-6](../runbooks/lw6-hostile-guest-network.md) specify qualified restricted egress, default limits, two projects, exec jobs and reviewed tools. Demonstrate those prerequisites and two simultaneous guests on minimal before accepting this substitution. Otherwise an explicit change to the L05 → L06 dependency would be needed to run LW6 during desktop. Neither change is assumed here. |
| One unchanged node with both templates registered | Only the matching profile can run. Limit evidence to that profile and leave the other windows open. Do not edit the installed profile, swap image contents, change the receipt or relabel a template to manufacture continuity. |

[The LW8 harness](../runbooks/release-n-linux-100-cycle.md#the-slot-this-run-cannot-share-lab02-with-install-a) requires an empty installation. The [network launcher](../../scripts/lab/checkpoint_network_two_cycle_launcher.py#L70) uses that harness too. Reserve a separate empty environment or obtain a schedule and dependency revision. Cordoning an installed node cannot satisfy this check.

## Why a single handoff still needs a teardown decision

**A fresh reinstall may succeed while the next teardown is blocked.** [Lab teardown](../operator/node-teardown-apply.md#3-verify) archives files and leaves anchors and `DATA/service-teardown`. The [planner](../../internal/nodeteardown/planner_linux.go#L642) refuses previous anchors under `/etc`, `/opt`, `/var/lib` and DATA and a prior committed journal. Changing the workspace or DATA alone cannot fix this. A desktop teardown here could strand the minimal install at [L14](../plans/completion/delegation.md#l14). Establish a separate clean environment or a separately reviewed purge or reprovisioning procedure **before** committing to the handoff. Preserve evidence and unrelated resources. Never move or remove anchors to bypass the planner.

**The current lab02 layout blocks a fresh product teardown.** During
[recovery of the first disk attempt](release-n-lw8-disk-2026-12-13.md)
the diagnostic planner still refused 32 prior anchors after the warm owner
check passed. The separate lab archive preserved all 32. On that same
layout, even a new install with no workload would inherit those name
collisions. Returning to an empty installation for S0 does not demonstrate
a clean T3 baseline.

The read-only [baseline check](../../scripts/lab/teardown-baseline/main_linux.go)
counts the [same name prefixes](../../internal/nodeteardown/markers.go)
as a new plan. In a separately approved pre-install observation, verify
the host, boot and direct DATA mount independently and exclude concurrent
changes. Use a reviewed, pinned Linux build as root without arguments.
It lists only the immediate names under the four fixed roots. It never
opens a matching entry to decide whether to trust it. Preserve its counts
and exit status along with the independent host observation.

- Exit 1 means a system or DATA anchor or the teardown journal was found.
  Even an unfinished anchor, a dangling symlink or an empty journal blocks
  the new plan. A retry of the original interrupted apply has its own rules.
- Exit 2 means the observation was refused or failed. Missing or unsafe
  roots, including DATA without mode 0700, cannot yield a clean result.
- Exit 0 means no matching names at observation time. There is no installer
  lock. Other inventory, ownership, retention and installation checks still
  apply. The result grants no authority to install, reuse, move or purge.

The [Linux regression](../../internal/nodeteardown/markers_linux_test.go)
models a completed archive and a second install intent in a temporary root.

### Post-L08D marker check

**Exit 1 at 21:01 UTC on 13 December 2026.** After [L08D cleanup](release-n-lw8-disk-2026-12-13.md),
the read-only command on lab02 counted **24 system anchors and 8 DATA
anchors**. It found no teardown journal. The 32 matching names alone
require refusal of a fresh T3 plan. L01 and L14 remain held.

Both Linux amd64 builds at `955cb5e03b2a0926f6e0d85a52def51f9202ceca`
matched the executable SHA-256 recorded in the launch receipt,
`0c3f76d367ffaf0b409318d62c6449792bef1354b958982f02790c25da3caf5f`.
The transfer and launch checks confirmed lab02, the expected boot and
the [admitted XFS filesystem](fresh-m0-lab-02-2026-11-16.md) directly
mounted from `/dev/vdb` at `/var/lib/agents-cloud`. Mount ID 48 remained
unchanged across the observation. Both capacity checks met the approved
window limits.

The count agrees with the earlier inventory. It cannot establish that
the same objects remain, who owns them or whether any came from a
completed teardown. The [retained archive comparison](../design/retained-teardown-chain.md)
requires independent history and verified destinations. This observation
provides neither and authorizes no installation, reuse, move or purge.

The [R8 reinstall](../runbooks/r8-fresh-install-drill.md#10-teardown-25-min) used a new identity on the same configuration after completed deletes. It did not demonstrate a different profile on retained routes. [Fleet route validation](../../internal/hostruntime/fleet.go#L155) compares the recorded profile hash to the current base. Require a separately pinned clean workspace for the new base on qualified storage, with its own recovery bindings. Verify the old workspace independently first. [Install preflight](../../internal/serviceinstall/upgrade_preflight.go#L32) examines the selected workspace only. The [14 December rehearsal](m1-fleet-preflight-2026-12-14.md) covers profile and route compatibility in that workspace.

## Evidence at each boundary

1. **Before admission**, retain separate signed-release verification, candidate and initrd pins, host and boot identity, XFS and workspace identity, plan and receipt digests, node ID, trust and qualification records, policy and template IDs, shape and generation hashes. Repeat replay, changed-plan refusal, renewal and restart checks for each claimed baseline. Keep secrets out of reports.
2. **During placement**, show a successful matching assignment and guest check. In an isolated test pool with only that node eligible, verify the other known explicit template cannot place. Record the request, response and before/after assignments, charges and helper inventory. Rule out quota or maintenance as the cause. Stop on any wrong-node placement. Use the source tests separately for capability mismatch. Never alter live qualification records.
3. **Before retirement**, use the [maintenance plan](../operator/nodes.md#cordon) and [typed cleanup](../operator/uninstall.md#order-typed-workload-teardown-first). Resolve checkpoints on the original stack while draining, collect history, verify deletes, reconcile snapshots, exports, leases, charges and network ownership, then cordon and recheck. An unresolved owner, missing required inventory request, held checkpoint or unattributed path stops the handoff. [Workspace attribution](../operator/node-teardown-plan.md#a-node-that-qualified-or-ran-machines) retains history. A loss decision cannot prove clean deletion.
4. **For an approved lab teardown**, preserve the original sources and plan, freeze writes and require an applicable reviewed plan, check, apply and verify **before** reinstall. Record archive identities and retained workspace digest. The receipt says `cp_unverified`. Separately account for revocation of the departing identity and confirm no placement remains. Reserve the live [M1 R4](../runbooks/m1-follow-on-release-n.md#r4-revocation-reads-g3-residual-irreversible) evidence for the designated final node. An offline revocation cannot show the live exit and restart behavior.
5. **For the replacement**, issue a fresh ticket, match its new reserved ID in node configuration and runtime trust, and build a new service plan. Requalify from scratch. [Ticket retirement](release-n-ticket-retirement-2026-12-13.md) remains a separate live integration gap. Preserve each install's evidence independently and report any interrupted continuity.
