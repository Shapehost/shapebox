# Cold restart and compute accounting verification — 11 November 2026

Final [run service-split-8e8d3c5138c9](evidence/m2-cold-restart/service-split-8e8d3c5138c9.json) passed with verified cleanup. All 235 entries in the [source manifest](evidence/m2-cold-restart/tested-source-sha256.json) matched exactly. Implemented in [PR #36](https://github.com/ccycv/agents-cloud/pull/36); final review and merge status are recorded on the PR; this is bounded same-node cold restart, not full M2 completion.

## Actual lifecycle and accounting

The receipt confirms guest-written root and data markers survived cold boots into generations 2 and 3. Boot IDs changed from `93121ec6-e107-44fa-bd24-2348567e66e9` to `67ae52f3-7b42-4219-befd-ff044cf96be8` and then `091ab661-86c8-4824-a3c6-3309d8270fc2`. This is cold boot with disk persistence, not memory resume.

Compute was released after stop and reused by a competitor. A capacity conflict preserved stopped disks; restart succeeded after compute became available. The predecessor workspace was retired and stale start authority denied. Generation 3 retained both markers, the historical start-key response stayed stable, an old stop acknowledgement did not release current compute, and a late observation did not change the current runtime.

Runtime handoff reflinks the retained writable root/data images, never original templates. It seals/fsyncs ownership and records one durable successor before retiring predecessor work and launching under the same profile. Immutable incarnation history and a separate current head fence historical proofs. Records are bounded to 1,024 entries and retained; no garbage collection is included.

## Tests and revision boundaries

Initial CP/helper race suites passed (machines 40.870 s, migrations 21.694 s, localhelper 6.329 s, HTTP 4.951 s, operations 8.687 s) and vet passed. The subsequent full race run passed except for an empty-template-path hostruntime test fixture, corrected without product changes. Full timings: grants 1.024 s, machines 47.226 s, migrations 23.335 s, nodeclient 6.577 s, localhelper 6.338 s, HTTP 5.123 s, operations 8.780 s, command package 1.012 s and serviceinstall 1.051 s. Affected hostruntime passed in 4.118 s; vet/builds passed.

The [earlier run157ce54c2ee0](evidence/m2-cold-restart/service-split-157ce54c2ee0.json) passed cleanup and generation-2 persistence/capacity checks before the control-plane incarnation bound and enhanced generation-3 fixture. It remains separate from final-source proof.

Final affected race suites passed: machines 35.241 s, nodeclient 6.529 s, localhelper 6.325 s and HTTP 4.919 s. Full vet and all four static component builds succeeded. Final commands:

```sh
go test -p 2 -race -tags=integration -count=1 ./internal/machines ./internal/nodeclient ./internal/localhelper ./internal/httpapi
go vet -tags=integration ./internal/executiongrant ./internal/machines ./migrations ./internal/nodeclient ./internal/localhelper ./internal/hostruntime ./internal/httpapi ./cmd/node-agent ./internal/serviceinstall
for app in node-agent vmctl control-plane guest-agent; do CGO_ENABLED=0 go build -o /opt/agents-cloud-lab/service-split-bin/$app ./cmd/$app; done
```

## Preservation and remaining gates

The fresh [parent comparison](evidence/m2-cold-restart/parent-observation.json) found containers, services and firewall all unchanged across this increment. This does not claim restoration of the previously documented drift from the November 6 baseline.

The profile remains fixed, one-active, no-NIC and same-node. Resource generalization, tenant networking, two-host scheduling, retention and original M0/M1/M3–M7 gates remain open. See [architecture](../architecture/cold-restart.md).
