# Ordinary source-cleanup helper transport

This source increment provides typed helper preparation, execution, exact receipt
lookup and protected progress inspection for ordinary source cleanup. It composes
the shared command/receipt contracts and grant scopes. Backend removal, control
plane accounting, selected node delivery and installed acceptance are separate
requirements; this transport does not prove that any lab payload was removed.

The four exact `/v1/linux-runtime/checkpoint/` action suffixes are
`ordinary-resume-cleanup-prepare`, `ordinary-resume-cleanup`,
`ordinary-resume-cleanup-lookup` and `ordinary-resume-cleanup-progress`.
Historical helper mode admits only those added actions. Existing peer credentials,
node identity and accepted historical generation checks remain in force.
Preparation and mutation use separate signed scopes, exact payload hashes and
operation identities. Initial authority binds the cleanup operation; repair
binds the distinct repair operation. Lookup and progress do not grant mutation.

Preparation uses its signed expiry, at most five minutes, for the request and
response deadline. Execution uses the earlier of its signed mutation expiry and
preparation expiry; its returned completion time must fall inside the issued
mutation interval. Backend results are checked against exact command/request,
repair, preparation and execution identities. Uncertain errors are returned to
the explicit repair workflow rather than retried here.

Commands are bounded to 256 KiB and typed DTOs to 512 KiB by their validators. Only
these exact helper routes use a 1 MiB JSON envelope to accommodate wrappers around
the bounded payloads. Other response limits remain unchanged. Unknown fields,
trailing documents, queries, wrong methods and oversized input are rejected
before the manager is invoked. Responses are strictly decoded and bounded.

## Validation

Native authority tests cover initial and repair authority, wrong scope/hash/node,
expired grants, changed inventory, invalid result and historical generation.
Preparation deadline extension is checked separately from mutation. Envelope
refusal cases cover unknown/trailing/oversized JSON, queries and wrong methods.
Composed helper/recovery/disposal/scope checks pass; contract tests separately
exercise maximum lineage size and typed chain commitments.

An actual Linux Unix-socket test exercised preparation, execution, lookup and
progress through the server and exported client functions with 1024 checkpoint
pins and a command larger than 128 KiB. It also refused a preparation grant used
for mutation. A separate socket response test accepted a bounded larger cleanup
response, refused an over 1 MiB cleanup response, and verified that an existing
disposal route still rejects the same larger response. Final Unix round trip
passed in 1.92s; the full cleanup authority/envelope matrix passed in the same run.

The fixture used a static test binary in a scratch container, UID 0/GID 0 for the
root-owned Unix peer, read-only root, no capabilities, no network, no host mounts,
1 CPU, 256 MiB RAM and 64 PIDs. Both owned fixture containers were removed and absence
verified. It invokes a fake backend through real authenticated Unix transport;
it is not a KVM, deletion, systemd or installed-lab test.

Final raw Linux log SHA256: `338998580fa1006bf6e3eb53cb7a2806f7994452eb719a2a5107d803dec253e8`.
Operator-local logs reside under
`ordinary-recovery-delivery-tests-20261117/cleanup-helper-*`. The first native
negative test accidentally replaced an inventory digest with the same value;
its fixture was corrected to change the digest. That failed run is not credited.
