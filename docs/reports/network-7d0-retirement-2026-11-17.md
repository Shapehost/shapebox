# Incomplete 7d0 witness retired; fresh endpoint activated

The consumed `7d0b22c60caafaeaa90b10bfe13e5778` witness was archived at
sequence 1262 with its exact authenticated journal and archive identity preserved.
A distinct fresh run, `4b534e90c09725ac9d48abd60aaee859`, was activated and
independently observed active at sequence 0, PID 43997. The independent receipt
matches the activation receipt and confirms that the old archive remains
preserved. This establishes endpoint retirement and activation only. No new
workload, two-cycle controller acceptance or 100-cycle acceptance is credited.

The original guest report remains passed with verified cleanup. Its external
controller remains `incomplete_no_final_receipt`, with external acceptance false.
The recovered coverage diagnostic remains separate; no missing original receipt
was created, and the controller interruption cause remains unknown.

Reviewed source `b13697d9b47c117b5e61612ac58c77acab9bd46e` was delivered as sixteen
modules to the endpoint and lab02. Manifest SHA256 is
`8665a185a7c6822772879af7f6f3b1c221a8f746aec3a35cfa8b50d6e9f37c6a`.
Lab source setup/verification completed through QGA 29509 and 29521, both exit 0.
The endpoint's read-only historical preflight verified the pinned predecessor
chain before mutation. Fresh operator and same-boot guest observations separately
preceded every stage:

| Stage | Operator observation UTC | Guest observation UTC | QGA result |
| --- | --- | --- | --- |
| Archive | 07:33:01.600260 | 07:33:33.270952 | 29532, exit 0 |
| Prepare | 07:34:38.684082 | 07:34:49.232259 | 29548, exit 0 |
| Activate | 07:35:25.223966 | 07:35:26.029011 | 29566, exit 0 |

All observations are dated 2026-11-17. Each stage required fresh local process
absence, exact retained artifacts and missing outputs, and fresh same-boot guest
containment. Preparation created a new identity only after archive verification;
activation then required authenticated sequence 0. The original state/lock
identity and credential were preserved. Credential contents and credential
hashes are excluded from the [sanitized receipt](evidence/network-7d0-retirement/result.json).

The archived journal SHA256 is
`7c9f50c8fa84a10dc4f93059264632a75afba0da70d7ad1d36e3b97f4f7367fd`.
The durable archive phase SHA256 is
`15582f6d014c5649203d658dd7b08a466b976f965209fad7850d3ec2e2665771`.
This is distinct from the CLI archive-result file hash; preparation and activation
bind the durable phase. The fresh unit SHA256 is
`873a96dc2cc707f84bdef3b1a22f86d4426687635d63fc1861fa72747c23fb2b`.

Private source, observations and receipts remain in the operator tools directory
`witness-7d0-b13697d9-6bpw3j4z`. The sanitized receipt records file hashes and
stage timestamps without raw reports or logs. Local documentation validation
re-read the private receipts, checked successful QGA exits, exact activation
receipt equality, archive bindings and the independent sequence 0 observation.
The documented sequence and PID describe that observation, not a continuing
claim after workloads begin. No new parent-app comparison is claimed here.

The next gate is a fresh two-cycle run with actual controller acceptance, followed
by the separately prepared 100-cycle run. The
[incomplete-controller retirement runbook](../runbooks/incomplete-controller-witness-retirement.md)
requires that subsequent actual acceptance before another completed rotation.
