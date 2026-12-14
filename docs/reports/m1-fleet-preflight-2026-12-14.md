# Fleet workspace preflight, 14 December 2026

**M1-04 and M7-02 remain open.** A drained workspace can still bind its
original profile and route identities. On `a094e6dbb` the local installer
preflight accepted all five incompatible combinations below. The helper
would refuse them after installation. The [installer preflight](../../internal/serviceinstall/upgrade_preflight.go)
now checks fleet compatibility after verifying drain at plan time and
again on fresh apply, before creating the install journal.

| Selected workspace and proposed change | New preflight result |
| --- | --- |
| Explicit binding, changed root digest | Profile conflict |
| Explicit binding, implicit shape requested | Profile conflict |
| Unbound legacy history, explicit shape requested | Recovery required |
| Drained legacy route, runtime UID base moved past the retained owner | Recovery required |
| Drained legacy route, changed data digest | Recovery required |

The original explicit profile and the matching legacy route both passed.
During review the first implementation refused a matching profile while a
test process held the workspace lock. A configured qualification lane holds
that lease even while idle. The corrected inspection pins the directory
without acquiring the lease. The matching profile passed under the lease
and the incompatible profile still failed. An empty workspace passed with
and without an empty fleet directory.
Preflight left the original binding unchanged and created no new binding.
A checkpoint dependency took precedence over the changed root.

The [profile check](../../internal/hostruntime/workspace_profile.go)
shares the binding rules with the helper. It uses the helper's existing
[route reader](../../internal/hostruntime/fleet_journal.go), including
its file and directory syncs. It creates no route or fleet and does not
reserve the workspace. The helper checks again at startup.

## Reproduction and limits

Go 1.27.3 ran the following selections three times each on Linux ARM64
in an isolated offline container with no capabilities and a private
`/run` tmpfs. All twelve top-level executions passed without skips.

```sh
go test -count=3 -v -run '^Test(UpgradePreflightFleetProfile|RuntimeUpgradePreflightRefusesCheckpointDependency|DrainVerifierAcceptsEveryFleetRouteRetirementMidpoint)$' ./internal/serviceinstall
go test -count=3 -v -run '^TestCandidateWorkspaceBindingCannotAdoptHistoryOrChangeTuple$' ./internal/hostruntime
```

The [fixture](../../internal/serviceinstall/upgrade_profile_linux_test.go)
uses generated profile metadata, a stopped receipt and a fleet route.
It calls the shared preflight directly. It does not install services,
exercise live placement, consult the control plane or inspect another
workspace. A separate [handoff review](release-n-profile-sequence-2026-12-13.md)
is still required. The 32 retained markers on lab02 remain untouched.
