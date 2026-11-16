# cdc7 archival and fresh witness activation

The consumed cdc7 witness was archived at sequence1265 and a distinct fresh run,
`7d0b22c60caafaeaa90b10bfe13e5778`, was activated and independently verified active
at sequence0 (PID41025 at that observation). The independent receipt exactly
matches the activation receipt and confirms the old archive remains preserved.
This proves endpoint preparation and activation; no new workload or network
checkpoint acceptance is credited.

The original cdc7 guest report still passed cleanup, while its external clock
acceptance remains failed. Both outcomes are explicitly preserved in the archive
and activation records. The earlier archive invocation also remains failed: its
historical-directory preflight refused before service stop or intent creation.
The subsequent reviewed source `75065dd8d56d1207320a8d1f5ab1c23a8c324d57` passed a
full read-only historical preflight before the successful mutation stages.

All twelve delivered source modules were bound by manifest SHA256
`ebde782266613ec23074e41cb3044f6a6132bdad2ed2fa31026f7ff6889b35bf`, with delivery
archive SHA256 `8e28550ed88655b04b4e3c0d805de7e649c7dda08da7109ae6f4d382028fdd73`.
Fresh read-only guest collections separately preceded archive (QGA13582), prepare
(QGA13597), and activate (QGA13622); all exited0. Their terminal hashes are in the
[sanitized receipt](evidence/network-cdc7-rotation/result.json).

The archived journal SHA256 is
`cc3f9644d17df2e960689da15e14a7541a8f79ca53709bd3be10d27e1be6b2e5`.
Its durable archive phase SHA256 is
`451c1f5e5497493ac02ff623a9454c0039f570b03b48ac80c14558ac9f30733a`, independently
bound by both preparation and activation results. The reviewed fresh unit SHA256
is `5e0bf3f606699ae590d6d3fd07296c32fb04d1488a94a23cda2c270076c67a7e`.
The old state/lock identity and original credential were preserved. No credential
contents, credential hashes, full reports or raw logs are published here.

Private evidence is retained under the operator tools directory
`witness-cdc7-history-d898op07`: `endpoint-preflight.stdout`, the three
`lab-collect-*` directories, `terminal-archive2.json`, `terminal-prepare.json`,
`terminal-activate.json`, `archive-result.json`, `prepare-result.json`,
`activate-result.json`, and `active-verification.json`. The sequence0 statement
is tied to that verification and is not a continuing claim after workloads start.
Future acceptance belongs to the fresh run and must satisfy the complete
controller and guest gates. The
[retirement runbook](../runbooks/unaccepted-external-witness-retirement.md)
continues to define the separation between those outcomes.
