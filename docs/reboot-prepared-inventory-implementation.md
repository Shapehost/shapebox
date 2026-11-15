# Prepared reboot inventory implementation

Draft code freeze: `f3887cf`, based on recovery core `51baabe`. This implements the [prepared-inventory design](reboot-retirement-prepared-inventory-design.md); it is not installed or accepted against either retained lab root. The earlier 34.669-second read-only inventory still disqualifies the old one-shot path's 30-second grant.

The explicit node command is `node-agent reboot-retire-prepared --config <protected-original-node-config> --operation <admitted-operation>`. There is no fallback to one-shot retirement and no new enrollment. Existing administrator registration, original-node confirmation and project admission remain prerequisites. The immutable CP fence is committed before preparation; every hold remains until normal typed completion.

## Protocol and exclusion

The authenticated original node requests `/v1/nodes/recovery/prepare-authorize`. CP rechecks the current non-superseded incomplete operation and signs `linux_reboot_inventory_prepare`, capped at 120 seconds and registration expiry. This scope cannot pass ordinary or retirement grant verification. It authorizes only full read-only inventory and temporary exclusion.

The helper's protected `/v1/linux-runtime/reboot-prepare` path runs full inventory and generation observation under existing root, fleet and owner locks. The existing external registry FD is also pinned and locked. No journal or root registry entry is created during preparation. Its in-memory manager allows one active preparation, rejects competing calls, freezes caller-supplied slices, and has no restart-adoption path.

Readiness returns a random per-session envelope binding immutable command, graph, operation, current generation and expiry. The worker remains inside the inventory callback, retaining all locks and FDs while awaiting final authority. The ready window is at most 30 seconds and cannot outlive preparation authority or registration. There is no renewal or cached unlocked inventory. The envelope's nonce is transient control authority and must not be logged or included in public diagnostics.

The node then calls `/v1/nodes/recovery/prepared-authorize`. CP rechecks authentication and fence status and issues `linux_reboot_prepared_retirement`, bound to the complete readiness-envelope hash, with a maximum 30-second lifetime additionally capped by readiness and registration expiry. The helper `/v1/linux-runtime/reboot-commit` atomically claims the exact in-memory session once. Invalid scope, envelope or signature cannot consume the legitimate session. It re-observes generation and rechecks the named external registry against its pinned identity before directory creation. Each root/intent/result publication rechecks context, generation and live short authority. Existing exclusive atomic publication, predecessor-chain validation and deterministic receipt semantics are reused while the original inventory locks remain held.

Preparation cancellation, expiry and helper shutdown release the held session without journal publication. A canceled final request can leave durable uncertainty once publication has begun; existing journals and CP holds must be retained. There is no local success cache or automatic second operation. Lost completion uses the existing receipt endpoint, exact-operation replay or explicit supersession, as appropriate. A repeated prepared commit is refused after its session is consumed.

The preparation HTTP response may take up to 120 seconds. The existing helper server has a 130-second write timeout; the preparation client uses 125 seconds. The explicit CLI has a 160-second overall budget, while final helper execution remains deadline-bound by the short prepared grant. CP HTTP calls retain their existing short client limits. No global ordinary grant lifetime was increased: only the isolated preparation scope permits 120 seconds.

## Source and local validation

- Portable race tests cover preparation past a legacy mutation window, fresh short authority, scope separation, foreign session rejection, concurrent commit with one winner, expiry, close and cancellation during inventory.
- Original-node mTLS transport tests cover prepare, fresh authorization, helper commit and CP completion order, with no fallback after failed preparation or wrong final scope.
- Linux protected-filesystem tests cover actual root/fleet/owner locks remaining held, an empty external registry until commit, retained graph equality, cancellation, registry replacement, second boot and single-use completion. A separate test delays the held observation by 31 seconds before requesting fresh mutation authority.
- PostgreSQL integration coverage verifies unchanged reservation/fence state during both authorization stages, exact envelope binding, lifetime limits, missing-node refusal, invalid readiness rejection, completed-operation refusal and historical receipt retrieval. Existing supersession cases also reject preparation/final authority for superseded operations.

Portable race checks passed for runtime sessions, grant scopes and mTLS transport. The PostgreSQL test package compiled; actual PostgreSQL execution was delegated to the coordinator. The native Linux ARM64 test binary for `f3887cf` compiled with SHA256 `8f1a2c45e41f78f84bf8d756af363aade4404d997067a971629962803f4e8cc5`; actual execution was delegated, not claimed here. Existing earlier evidence stays bound to its original revisions.

Still required: coordinator actual Linux and PostgreSQL results, final review of latest source, installed capability/configuration qualification, actual prepared/commit timing and original-identity retained-root acceptance. Storage collection remains separate. No VM update, service change, reboot, witness reset or retained-root mutation is authorized by this document.
