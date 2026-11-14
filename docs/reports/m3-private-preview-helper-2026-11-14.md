# M3 private-preview guest/helper integration — 14 November 2026

Pending integration on `codex/private-preview-helper`, based on `f8133b6`.
The disabled contract/grant/bridge foundation is separate evidence. This increment
plans signed helper-to-guest transport, not a publicly usable preview gateway or
browser origin. No runtime success is claimed.

## Scoped configuration and transport

Node owns hostruntime/localhelper integration: optional `Profile.PreviewPorts`
defaults to nil/off, is sorted and bounded to eight explicit ports, and is copied
immutably. CP owns guest framing on reserved vsock 1027 with host CID 2 enforcement,
a distinct guest-agent role and an opt-in candidate service on declared port 8080.
Existing minimal candidate defaults and unrelated modes must remain unchanged.

A fresh installed profile must bind the port declaration before service planning
and installation. Never edit installed helper configuration to enable a test.
Exact helper grant verification, fresh generation and runtime identity checks
remain mandatory; raw guest loopback bridging is not CP/browser authorization.

## Existing fixture integration hooks

In `service_split_smoke.py`, `ManagedSmoke.prepare()` creates the protected owned
profile, and `linux_product_fixture.prepare()` replaces candidate artifacts and
rewrites `fixture.root/profile.json`. The opt-in port declaration belongs directly
after that candidate preparation, before runtime trust and service plan/build/apply.
Rewrite only that owned profile with its existing protection; avoid overwriting
ports when later candidate preparation runs.

`runtime_install_fixture.verify_installed_runtime()` currently validates installed
trust/capacity/resource policy and node mode. Add optional exact expected port
verification against the installed smoke profile, with nil/off defaults for
unchanged callers. `installed_configuration_hashes()` already includes
`smoke-profile.json`, so final same-process service replay checks can prove that
the declared-port profile was not mutated during acceptance.

The initial proof callback fits in `linux_product_fixture.run()` after both guests
are running and peer network/ownership isolation is checked, before optional file
or snapshot operations. Pass exact machine/start/incarnation and signed-helper
transport identity. A second callback after cold restart checks new identity and
refuses old authority. Final ordinary deletion/resource cleanup remains part of
the existing enclosing fixture.

## Required actual evidence

Verify declared loopback HTTP access through the signed helper path, denial of
undeclared targets and wrong/expired identity or grants, bounded lease closure,
unchanged peer runtime, cold identity fencing and joined teardown. Source tests
must cover nil/off backward compatibility, immutable sorted port configuration,
CID enforcement and lifecycle cancellation. HTTP response bytes alone do not
prove browser security or public routing.

Record exact reviewed source, test commands/results, new candidate provenance,
configuration/binary hashes and final parent/network comparison. No mock or
fixture receipt should be called installed runtime proof. Root owns integration
and all remote execution; other agents perform source work only.

## Remaining product gates

Dedicated CP authority and relay, separate registrable HTTPS preview origin,
host-only cookie and POST bootstrap, actual HTTP/WebSocket browser acceptance,
public DNS/TLS deployment and suspend/wake are still separate. Full M3-04 and
M0–M7 remain open even if this helper path passes.
