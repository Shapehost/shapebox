# Separate 100-cycle run launched

The new run `d03ddde7a37f4c9e528131d0dde59bf1` was launched with 100 cycles requested
by both the external controller and guest launcher. Its state at launch is
**RUNNING**, not accepted. This report records launch evidence only and does not
claim 100 completed cycles, cleanup or milestone completion.

The preceding [two-cycle acceptance](network-two-cycle-4b53-2026-11-17.md) remains
separate. Completed-run rotation preserved its consumed witness archive at
sequence 1045 and independently verified the distinct new endpoint active at
authenticated sequence 0. The same sequence 0 state was checked before this launch;
the two-cycle witness was not reset or reused for the 100-cycle gate.

Fresh lab preflight QGA 4221 exited 0. The controller uses source
`b370b024de60a74a3e1349b437193566f75a1862`; the guest product bundle remains
`e6c21ba5b3dc8139210c2a9a03e19c7c4cc0c6e7`, source-manifest SHA256
`4d1b5de25c1759c587c176bb7dba09f7612954c34aa7b8b68f3c6661dc785901`.
These are separate source layers, not a claim that the newest integration branch
was deployed. The existing minimal Linux candidate is used for this network gate.

At 2026-11-17 08:15:41 UTC, supervisor PID 48179 launched controller PID 48189.
The guest launcher retained live QGA handle 4268 for lab02 UUID
`cb9d447f-5fc1-4e42-9358-4db0d7925d83`. A live handle proves launch binding, not a
terminal result. A retained observation at 08:17:11 UTC confirmed QGA 4268
not exited and both supervisor/controller PIDs alive. This is a timestamped
ongoing observation, not a terminal receipt. Parent-before evidence was retained for a later bounded
comparison; no after-run comparison is credited here.

The [sanitized launch receipt](evidence/network-hundred-cycle-d03d-launch/result.json)
binds requested cycle counts, both source layers, preflight, original live
handle, supervisor/controller identities, witness-before, parent-before and
independent rotation verification hashes. Private run evidence is under
`agents-cloud-network-run-d03ddde7`; rotation evidence is
`witness-7d0-b13697d9-6bpw3j4z/rotation-active-verification.json` in the operator
tools directory. No credential contents or access configuration are published.

Documentation validation checked both requested counts, successful preflight,
new sequence 0 identity and preserved old sequence 1045 against retained bytes.
No remote operations were performed. Continue monitoring the original owned
run; final acceptance requires its own completed controller report, guest
cleanup and independent verification. A later terminal result must be recorded
separately from this historical launch observation.
