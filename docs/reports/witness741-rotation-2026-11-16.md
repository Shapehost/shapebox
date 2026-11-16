# Retained741 witness archive and fresh activation

The consumed witness run `741cc689bc222f651edf76e8d7c9d2c7` was archived at
sequence310, and a new run `cdc7ad8a8cb103a578760c6c00bf1eb1` was activated at
sequence0. Independent post-activation verification authenticated the new state,
verified its running binary/unit and preserved old archive. No workload had
started at that observation. This clears the witness-rotation prerequisite for
a fresh test; it does not credit a network cycle or turn the old failed run into
a passing result. [Observed archive and active state](evidence/witness741-rotation/active-verification.json).

## Fresh terminal evidence and safe refusals

The reviewed collector from PR250, source
`fdadbaf5694a34d0e88c4f3fc2f69dd7b4cc234b`, script SHA256
`87711d2b0f2481c8bb89de41d3659855cf1651a7d6780aaff890d6dfe85a1b61`,
was executed by the coordinator on original lab01. The first invocation,
QGA74067, refused the original report's file mode before evidence writes. The
original report was left unchanged. An exact-byte protected copy was then used;
QGA74091 exited0 and produced the first fresh receipt. [Collector result](evidence/witness741-rotation/collector-result.json).

That receipt binds the original report hash, retained QGA68666 terminal/VM handle,
original boot, masked/unbound execution installation and preserved source files.
Its live checks verified exact ownership journals and PID/start-tick absence,
runtime UID/executable absence, empty owned cgroups, absent runtime namespaces,
partial-resume retirement evidence, stopped recovery units, and unchanged CP
holds/generation against the pinned pre-quarantine baseline. The detailed
observation remains protected on the host; its hash is
`388cf1614b0ea37ce2534eec4e6ffae313c31689c2745bb4059c5c80aa4cbea7`.
[First terminal receipt](evidence/witness741-rotation/terminal-first.json).

The endpoint's initial archive CLI invocation used a relative path and refused
before creating an intent; the coordinator verified the service unchanged. The
corrected absolute-path invocation succeeded. These initial refusals are retained
as separate outcomes, not reported as successful executions.

## Archive and activation receipts

| Phase | Observed result | Evidence |
| --- | --- | --- |
| Initial terminal collection, QGA74091 | Exit0, same-boot containment and unchanged holds | [First receipt](evidence/witness741-rotation/terminal-first.json) |
| Archive old741 | Endpoint stopped, sequence310 journal and original credential preserved; no new credential created by archival | [Archive phase](evidence/witness741-rotation/active-verification.json) |
| Fresh preparation, QGA74144 | New independent terminal observation before preparation | [Preparation receipt](evidence/witness741-rotation/terminal-prepare.json) |
| Fresh activation, QGA74182 | New independent terminal observation before activation | [Activation receipt](evidence/witness741-rotation/terminal-activate.json) |
| Independent endpoint verification | Archive authenticated, new run active at sequence0, no workload started | [Active verification](evidence/witness741-rotation/active-verification.json) |

The immutable archive receipt SHA256 is
`8c1cff425e834b64ff59aaa62fbac4929da5c13eaf117002dadf15861719d04c`.
The fresh unit SHA256 is
`5db0365b3b44e669f01f84c2ff88c53fc05b466e5111d080ee5524d17d424dcf`;
coordinator review found only the intended run ID and credential-path changes.
The executable remains the reviewed binary
`a1a5ae8eee3c0b1e9ea2d351286f1f1751ecd7b8587a35033a6c6c8ad3140ade`.
The independently observed service PID/start ticks were38692/7725313. These are
recorded observations, not an assertion that the process will remain unchanged.

All committed JSON is non-secret receipt metadata. The exact copied bytes and
hashes are indexed in the [evidence manifest](evidence/witness741-rotation/index.json).
Original private collection logs remain under the coordinator's tools directory,
including `retained-13345-terminal741-protected-report-collect-ds8vqfhh` and
`witness741-reviewed-femwe1rq`. Credentials, database URLs and signed access
material are not included.

## Remaining gates

The original failed report remains failed and unchanged; retained13345 payloads
and holds were not released by this rotation. The collector verifies containment,
not checkpoint restoration. No helper-upgrade transition or new same-RAM cycle is
credited. Fresh lab02 same-stack qualification, bounded two-cycle acceptance,
then the separate100-cycle run remain pending at this observation.

This endpoint-specific verification does not add a fresh parent-host firewall or
all-application comparison. The earlier quarantine report's render-container
changes and incomplete parent comparison remain explicit limits. Source tests,
installed terminal collection, endpoint archive/activation and future workload
acceptance are separate evidence layers.
