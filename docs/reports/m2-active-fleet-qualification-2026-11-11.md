# Active-fleet qualification — verification pending, 11 November 2026

The first actual run `service-split-dc61a2b75a98` failed before microVM boot; a corrected full retry is running. Two real qualification renewal windows with two active guests remain pending; expected observation spans roughly28 minutes after the baseline. No successful renewal or final cleanup is claimed yet.

## Source and test evidence

Initial race suites passed: hostruntime5.978 s, localhelper6.328 s, nodeclient10.615 s, cmd/node-agent1.012 s and enrollment21.241 s. Final affected hostruntime passed in5.428 s with vet; localhelper passed in6.331 s with vet. Four Linux component builds and the Darwin CLI build passed.

A metadata-free inspection test initially failed. The fix uses private inspection preflight while preserving checks for new candidates; the failure remains a review/test boundary, not a passing initial result. The opt-in helper now permits four runtime requests concurrently, separately from serial smoke. Actual Unix-HTTP tests cover stop/inspect/signed-delete dispatch during smoke, rejection of a fifth runtime request with503, and unchanged legacy serialization.

## Intended actual acceptance

The derived qualification profile and explicit1-vCPU/768-MiB-memory/768-MiB-disk reserve must produce fresh complete challenge receipts twice while both tenant guests remain active. Verify unchanged tenant PID/boot identity, root/data markers and network behavior, no stale-trust extension, exact lane cleanup and continued bounded lifecycle dispatch. The reserve is additional to tenant budgets, within the four-vCPU lab entitlement; the parent-side one-CPU cap is unchanged.

The before-live parent observation was captured at `2026-11-11T12:46:39.016399Z`. It is a starting observation only; no after-run comparison or preservation result is claimed yet. Root owns runtime monitoring and final evidence export.

See [acceptance contract](../architecture/active-fleet-qualification.md). Event consumers are separate work. Safe renewal acceptance, full M2 and original M0/M1/M3–M7 gates remain open pending evidence.

## Retained setup failures and retry

Run `dc61a2b75a98` failed before guest boot because CPU delegation was missing at the isolated VM's root cgroup. Diagnostic cleanup then assumed a profile attribute existed and aborted. Root subsequently verified the exact control-plane PID/configuration before stopping it, removed the owned schema/work directory and empty runtime cgroup/root, and removed the unused strict agents-cloud UID61002 account. An explicit receipt records verified cleanup and its manual recovery method; this was not initially automatic cleanup.

The harness now guards absent profile attributes, catches diagnostic errors and checks missing controllers before allocating a fixture. Deliberate negative run `226212ec929a` failed as expected with automatic cleanup verified, testing that correction. Neither attempt counts as a successful renewal.

Root restored `+cpu +memory +pids` only in the isolated VM root cgroup. Parent-side capacity limits were untouched. Only harness scripts changed; Go source and prior test evidence are unchanged. A fresh full retry is running, with a separate before-retry parent observation. Its run ID and final result remain pending; no two-window renewal acceptance or final parent preservation is inferred.
