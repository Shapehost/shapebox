# Recovered 7d0 guest result and missing external acceptance

The retained launcher output and recovered guest report for run
`7d0b22c60caafaeaa90b10bfe13e5778` show two completed cycles with
`passed:true` and `cleanup_verified:true`. Report ID is
`service-split-91b86a2bd8c4`; the original launcher terminal record reports exit0
for QGA13679 on the pinned lab02 UUID. Runtime bundle remains `e6c21ba`; the
controller source was `b370b024` with periodic clock sampling.

External acceptance is not established. The original controller directory has
no acceptance, failure or final-clock document. On resumption, the root operator
found the local process absent and the old QGA handle unavailable. The retained
terminal record is the evidence of launcher exit; the unavailable handle is not
used to invent an exit outcome. No original controller result or failure receipt
was synthesized, and the reason its observations stopped is not established.

Fourteen clock windows were retained. The last completed at
`2026-11-16T11:10:23.103326+00:00`, before the held gate at
`2026-11-16T11:14:50.468863Z`–`11:14:52.548448Z`. Applying the reviewed
`bounds_near_gate` validator to those retained windows and the recovered gate
refused with `Clock windows do not bracket the held gate`. This is a new recovery
diagnostic about the available evidence, not the missing original controller
outcome. The guest result must not be promoted to full network acceptance.

The recovered report SHA256 is
`14d02e71ead5c6a9e109ca19231b0a0c25966655359fd68b98643485a477c8eb`;
the gate SHA256 is
`e21d64718f0361670a382de12054c676b75c575eecac382ecd27d2b2b953d239`.
Only the [sanitized receipt](evidence/network-7d0-recovered/result.json) is stored
in Git. Private source records remain under the operator directory
`agents-cloud-network-run-7d0b22c6`, including `launcher/terminal.json`,
`controller/run-stdout.log`, `recovered-report-20261117/`, and
`resume-observation-20261117/`. Full reports, raw logs and credentials remain
outside the repository.

Fresh QGA29342 exited0 on the same lab02 boot. Its bounded process scan found no
Firecracker or jailer, and both lab node/helper services were inactive with
MainPID0. This is not a fresh full typed-cleanup collector result. The initial
report scan checked only top-level report files and returned none; the exact
nested report was subsequently recovered by its known report ID.

A fresh read-only endpoint observation confirms the same witness run at sequence
1262, authenticated journal SHA256
`7c9f50c8fa84a10dc4f93059264632a75afba0da70d7ad1d36e3b97f4f7367fd`,
and active PID41025. This proves the current consumed witness state; it does not
supply the missing clock windows or grant acceptance. The private record is
`witness-resume-20261117.json`.

The fresh parent observation `parent-resume-20261117.json` matches
`parent-before.json` for containers, running services, normalized firewall hash,
and both VM UUIDs. This comparison does not establish all application health or
identical memory/filesystem usage. The complete two-cycle external acceptance
and subsequent separate 100-cycle gate remain open. Original run evidence is
preserved; no rerun, archive or rotation is credited by this recovery report.

Validation: parsed the retained launcher/guest/diagnostic documents, independently
matched both recovered artifact hashes and the two guest cycle records, confirmed
absence of original acceptance/failure/final-clock files, and compared all five
parent fields. The curated JSON parses and `git diff --check` passes. No runtime
mutation is part of this documentation change.
