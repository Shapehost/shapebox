# M3 private-preview guest/helper integration — 14 November 2026

Implemented source `3765c696da19cdf57233dd316dbc88b56a7ffe4a` on
`codex/private-preview-helper`, rebased onto merged foundation base `5a8891c`.
The disabled contract/grant/bridge foundation is separate evidence. This increment
implements signed helper-to-guest transport, not a publicly usable preview gateway or
browser origin. No runtime success is claimed.

## Scoped configuration and transport

Hostruntime/localhelper integration implements optional `Profile.PreviewPorts`
defaults to nil/off, is sorted and bounded to eight explicit ports, and is copied
immutably. Guest transport implements framing on reserved vsock 1027 with host CID 2 enforcement,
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

The initial proof callback is wired in `linux_product_fixture.run()` after both guests
are running and peer network/ownership isolation is checked, before optional file
or snapshot operations. Pass exact machine/start/incarnation and signed-helper
transport identity. A second callback after cold restart is wired to check new identity and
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

## Completed source validation and active runtime attempt 1

The rebased exact source preserves main replay/integrity flags and the fixed
`commit_replay` variable. Twenty local mode/candidate/lifecycle/runtime fixture
tests passed in 1.334 seconds; no remote result is inferred from those tests.
[Actual Linux preflight](evidence/m3-private-preview-helper/linux-preflight.txt)
passed guestpreview 1.011s, bridge 1.292s, grants 1.169s, hostruntime 26.073s,
localhelper 7.018s, preview helper client 1.030s and HTTP fixture 1.009s. The log
also retains binary identities and Python checks.

The separate opt-in candidate `candidate-SGSB7P3T` built successfully in 41.345s
([build log](evidence/m3-private-preview-helper/candidate-build.txt)); it was not
promoted, and normal image defaults remain unchanged. Candidate metadata is not
proof that the installed guest service works.

The [archived source inventory](evidence/m3-private-preview-helper/source-manifest.json)
contains 898 entries; serialized JSON SHA-256 is `f63b5d8630b50fa1ea5b8980671821936cc132628ee58489debdeaa3939aae16`.
Runtime attempt 1 failed before preview checks, as recorded below. Signed helper HTTP behavior, active-stream Stop
closure, cold fencing, normal cleanup and final source/parent preservation remain
pending. No preview gateway, browser origin or full M3 qualification is claimed.

## Attempt 1 failed before preview acceptance

[Evidence](evidence/m3-private-preview-helper/attempt1-evidence.json) records
`service-split-649cfa194107`, 175.308478 seconds, failed with normal cleanup
verified. The fixture requested a 40000 ms guest-exec readiness timeout, exceeding
the existing 30000 ms hard maximum. This was fixture input rejection before any
preview acceptance, not an observed failure of signed preview transport.

All 898 [attempt source entries](evidence/m3-private-preview-helper/attempt1-source-manifest.json)
were verified. Forwarding returned to 0 and the namespace listing was empty.
The [actual parent comparison](evidence/m3-private-preview-helper/parent-comparison-attempt1.json)
compares the current container/service lists and firewall digest before/after;
all three match. Historical baseline flags were not substituted for comparison.

The Python readiness timeout is being corrected within the existing guest-exec
limit. Corrected validation and attempt 2 remain pending. The failed attempt is
retained independently; cleanup success does not convert it into preview proof.

## Attempt 2 failed at active-Stop proof

[Attempt 2 evidence](evidence/m3-private-preview-helper/attempt2-evidence.json)
records `service-split-2788cdddf116`, 286.907752 seconds, failed with normal cleanup
verified. Both guest HTTP responses, undeclared-port/epoch/start identity negatives
and lease behavior passed before the active-Stop proof failed. Early EOF did not
establish that Stop closed a still-active stream; the approximately thirty-second
polling timing is a possible fixture cause, not a confirmed transport defect.

[Source inventory](evidence/m3-private-preview-helper/attempt2-source-manifest.json)
and [preflight](evidence/m3-private-preview-helper/attempt2-preflight.txt) retain
that attempt. [Actual parent comparison](evidence/m3-private-preview-helper/parent-comparison-attempt2.json)
found identical current containers, services and firewall. Normal cleanup passed,
but partial positive checks do not constitute combined preview acceptance.

Source correction `b6decc2` makes the existing schema callback return quiet,
bounded scalar output for heartbeat timing: psql `-A -t -q`, at most 64 KiB,
without logging returned contents. Two extracted-callback tests passed in 0.028s.
Further readiness/Stop timing correction and fresh attempt 3 remain pending.
