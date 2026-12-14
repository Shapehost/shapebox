# Dashboard renderer contract check, 14 December 2026

At `3946ee2a0`, the [browser signal suite](../../scripts/lab/persistent_workflow_browser_signals_test.mjs)
failed during module loading. The dashboard's
[machine renderer](../../internal/httpapi/assets.go) gained an optional
empty-page message in `d8df08822`. The suite still searched for an exact
zero-argument declaration, so the CI launcher reported zero tests.

The check now isolates the named renderer up to the next top-level function
and compiles the expression without executing it. The assertion runs inside
the machine-row test so a missing declaration leaves the remaining contracts
runnable. No browser timing or application code changed.

Using Node 22.22.3 and the per-file launcher from
[node-tests.sh](../../scripts/ci/node-tests.sh) on archived inputs from
`3946ee2a0`, three original runs reproduced the load failure. Replacing
only the signal suite yielded ten consecutive passes of all six tests with
zero skips. All 71 dashboard asset tests passed. Three independent changes
in disposable copies each failed the intended machine-row check while all
six tests ran. The changes removed the expected renderer name, relabeled
the generation field, or gave a viewer the control action.

For a targeted rerun from the repository root, use
`node --test scripts/lab/persistent_workflow_browser_signals_test.mjs internal/httpapi/assets_test.mjs`.
This verification covered those two files only.
