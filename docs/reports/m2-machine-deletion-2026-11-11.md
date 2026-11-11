# Machine deletion verification — 11 November 2026

Final [run service-split-7bda116df70b](evidence/m2-machine-deletion/service-split-7bda116df70b.json) passed with verified cleanup. All 217 entries in the [tested-source manifest](evidence/m2-machine-deletion/tested-source-sha256.json) matched exactly. [PR #34](https://github.com/ccycv/agents-cloud/pull/34) merged `1b46c1efe2efb0977a915b9f72caa5c97a9e6fd3`, reviewed `f57deeab2a8f246c46ade12147d4ea7f5aef7b4e`; this verifies explicit stopped-only deletion, not complete M2.

Both tested machines reached deleted state with exact receipt replay. Lost acknowledgement followed by restart recovered the original completion. Old start requests could not relaunch deleted runtimes, and a new admission reused the released capacity. Reservations were released only after exact authenticated deletion completion. Permanent tombstones and journals remain retained; no garbage collection is implemented.

## Tests and retained attempts

The full race run passed: execution grants 1.020 s, machines 31.391 s, migrations 17.267 s, nodeclient 4.899 s, localhelper 6.302 s, hostruntime 3.302 s, HTTP 4.027 s, operations 6.827 s and command package 1.011 s; vet passed. After the live-observed jailer allowlist correction, affected race tests passed again: hostruntime 2.792 s and localhelper 6.296 s, plus vet, followed by the final live pass.

| Attempt | Outcome | Finding |
| --- | --- | --- |
| `service-split-27433c5b2a64` | Setup failed; cleanup verified | Required CPU delegation was absent. This was a lab prerequisite failure, not a passing deletion run. |
| `service-split-f9e1f30bbc81` | Failed; cleanup verified | Owned-path allowlist omitted the actual jailer `root/firecracker` binary and PID entry, plus `dev/userfaultfd`. The corrected allowlist verifies their exact expected types rather than allowing arbitrary contents. |
| `service-split-7bda116df70b` | Passed; cleanup verified | Final corrected source and all 217 manifest entries verified. |

The allowlist failure remains evidence for its earlier revision; it is not relabeled as final acceptance. Initial test timings recorded during implementation are superseded by the full and affected final runs above.

## Preservation and limits

Fresh parent observations immediately before and after this work found containers, services and firewall unchanged. That comparison does not restore or negate the pre-existing differences from the 6 November baseline; no historical-baseline restoration is claimed.

Deletion remains explicit and stopped-only, with no automatic dispatch or implicit stop-and-delete. The runtime remains fixed-profile, one-active and no-NIC. Unknown ownership blocks deletion, and partial cleanup cannot release reservations. See the [contract](../architecture/machine-deletion.md). Broader M2 lifecycle/networking/two-host acceptance, original M0 qualification and remaining M1/M3–M7 gates remain open.

## Recorded validation commands

```sh
go test -p 2 -race -tags=integration -count=1 ./internal/executiongrant ./internal/machines ./migrations ./internal/nodeclient ./internal/localhelper ./internal/hostruntime ./internal/httpapi ./internal/operations ./cmd/node-agent
go vet -tags=integration ./internal/executiongrant ./internal/machines ./migrations ./internal/nodeclient ./internal/localhelper ./internal/hostruntime ./internal/httpapi ./cmd/node-agent
go test -p 2 -race -count=1 ./internal/hostruntime ./internal/localhelper
go vet ./internal/hostruntime ./internal/localhelper
```

All four component builds passed. Failed-run evidence is archived alongside the final receipt; none of the failed attempts is discarded.
