# Durable fencing of missing qualification operations

Final installed-service run `service-split-c4390aa3e763` passed with verified cleanup. A started qualification whose helper operation had never been recorded was durably fenced, retired and archived. A delayed launch using that ID was rejected after helper restart, exact fence replay was unchanged, and subsequent automatic qualification used a fresh ID successfully.

## Durable absence boundary

The root helper accepts `POST /v1/linux-smoke/fence` with only a canonical `operation_id`, through the existing authenticated Unix socket. The explicit CLI is:

```sh
node-agent smoke-fence --helper-socket /run/agents-cloud-helper/helper.sock --operation-id CANONICAL_32_HEX_ID
```

Fencing and launch take the same exclusive workspace lock. The helper validates the entire journal and refuses existing intent/receipt, malformed state or uncertain cleanup. Before creating a new fence it checks for entries in the owned runs directory, child groups under the reserved smoke cgroup parent and `ac-smoke-*` network namespaces. It does not delete, stop or adopt anything. A missing journal directory can be created and synced; a preexisting empty journal remains uncertain and is refused.

A new absent operation receives an exclusive protected `.fence.json` containing version1, scope `linux_smoke_fence`, exact operation ID, original profile digest, creation time and `ready:false`. File and directory synchronization precede acknowledgement. Exact replay returns the original record, even after profile drift. The shared journal scanner rejects fence/intent/receipt collisions, and launch refuses a fenced ID before allocating runtime resources. Malformed or partial fence records block the journal rather than being repaired.

History lookup now distinguishes `fenced:true` from a completed receipt (`found:true`). Neither flag grants Ready. The client obtains and validates the actual exact-ID fence receipt before retirement; the lookup flag alone is insufficient.

## Recovery integration

For a started attempt with no completed helper receipt, `qualification-recover` requests a fence and persists the proof before server retirement and immutable archival. A lost fence response can replay the same marker after reopen. Persisted proof avoids allocating another fence. Accepted control-plane evidence combined with absent helper receipt is contradictory and remains blocked; it cannot be converted into an absence claim.

A concurrent launch either acquires the lock first and records its attempt, preventing fencing, or observes the durable fence and refuses. Existing completed receipts remain inspectable and cannot be replaced by fences. This boundary is scoped to the configured helper workspace and exact operation ID; it is not general host inventory reconciliation or permission to clean arbitrary resources.

## Validation and attempts

```sh
go test -p 2 -race -tags=integration -count=1 ./internal/hostruntime ./internal/localhelper ./internal/nodeclient ./cmd/node-agent
go vet ./internal/hostruntime ./internal/localhelper ./internal/nodeclient ./cmd/node-agent
python3 scripts/lab/service_split_smoke.py --runtime-smoke --restricted-network --auto-qualification --readiness-policy --journal-inspection --qualification-recovery --qualification-fencing
```

Race suites passed in 2.773, 6.266, 2.155 and 1.012 seconds respectively; vet passed. Tests cover launch/fence races, immutable replay/drift, partial/colliding/unfinished records, runtime residue refusal, strict bounded HTTP input, lost fence replies/reopen, archive replay, invalid fence proofs and contradictory accepted state. Python syntax and diff checks passed.

The [final live receipt](evidence/m1-qualification-fencing/service-split-c4390aa3e763.json) includes archived fence proof, delayed launch denial after helper restart, exact replay and fresh automatic qualification. [167 source/module/SQL/harness hashes](evidence/m1-qualification-fencing/tested-source-sha256.json) match final tested source.

The [initial failed attempt](evidence/m1-qualification-fencing/service-split-08a543a8f5a0.json) and [diagnostic reproduction](evidence/m1-qualification-fencing/service-split-636bd79485b5.json) are retained with cleanup verified. The replay CLI probe used `/run/agents-cloud-helper.sock` instead of the configured `/run/agents-cloud-helper/helper.sock`. Diagnostics showed the command failed socket validation without reaching the helper. The corrected harness passed against unchanged product source; failures are not relabeled as passes.

## Preservation and next work

The [read-only parent observation](evidence/m1-qualification-fencing/parent-observation.json) preserves all eight baseline container ID/name pairs and normalized firewall rules. The existing rtkit discrepancy remains: 54/55 baseline services running, with uuidd additionally running. No parent service was changed.

Unknown control-plane request keys and genuinely unfinished/ambiguous runtime state remain blocked. Safe history retention/export is required before the existing 1024-attempt limits affect unattended operation; durable fences cannot simply be deleted without reopening delayed-launch risk. Next is transactional VM create admission with project ownership, resource reservations and current readiness checks, followed by persistent runtime start/inspect/stop with assignment fencing. Admission is not proof of running. Original M0 hardware/object-store/Android-cycle/active-I/O and remaining M1–M7 gates remain open.
