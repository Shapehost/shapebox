# Owned terminal node-relay crash — 13 November 2026

Status: corrected revision `057d800` passed bounded actual node-crash qualification in run `661fde453df1`, taking 467.150437 seconds with cleanup verified and 430 matching source hashes. Final review and PR completion remain pending. Branch `codex/terminal-node-crash` follows merged PR #59 (`f39efc4`). Full M0–M7 acceptance remains open.

## Bounded qualifier

Kill the exact owned node service main process with SIGKILL and observe its configured automatic restart. Retain control-plane and helper process identities, guest boot identities and guest/peer data. The targeted condition is a client-sent frame without a received acknowledgement, not deterministic proof that the server, node or helper was processing it at the instant of the kill.

Recovery must preserve the original authentication session, terminal identity, guest epoch and exact input bytes/sequence. Accept one side effect from exact replay, or explicit UNKNOWN without automatic replacement input, sequence or shell. Missing acknowledgement is not proof of nonexecution. Record the observed branch precisely; an exactly-once result does not also qualify UNKNOWN recovery.

## Final actual result

Run `661fde453df1` verified the owned node main process changing from PID 55652 to 56140 after SIGKILL, with systemd exit code 2/status 9 and `NRestarts` increasing from 0 to 1. Gateway/helper identities, configuration, service UID, guest boot identities and data were preserved.

Recovery reported exactly once: same shell and epoch, one exact replay, one marker side effect and no replacement shell. The original authenticated session was denied access to the old incarnation after cold restart. All 33 execs passed; package and root/data persistence, peer preservation, deletion of both guests, reservation release and unchanged source images passed. Final cleanup was verified.

The final parent comparison covers 15:18:26.474056–15:26:30.981993 UTC and records unchanged current containers, services and firewall. This proves the observed lab-client exactly-once branch only: runtime UNKNOWN recovery, browser crash behavior and deterministic in-flight interruption are not credited. Next is guest-agent owner loss with fresh-epoch and old-shell cleanup proof, followed separately by helper crash qualification.

## Source validation and retained first attempt

Source `771afab` passed four Go race tests in 1.011 seconds, vet and the client build. Nine Python tests and three CLI configurations passed. Evidence is retained under `docs/reports/evidence/m3-terminal-node-crash`.

Attempt `4411e19796fd` verified automatic node restart from PID 52854 to 53378, with `NRestarts` increasing from 0 to 1. Recovery reported exactly-once replay, the same shell and epoch. Both guest boot identities and data, plus control-plane and helper identities, were preserved. These are the observed node-crash assertions; the UNKNOWN branch was not observed.

The overall attempt failed later at package-update sequence 17: the approximately 15 MB universe index exceeded the 30-second timeout. Cleanup passed, 430 source hashes matched, and current parent containers, services and firewall were unchanged during 15:04:01–15:09:42 UTC. The failed full attempt remains retained; it is not a combined-run pass.

Further attempts and the corrected-source rerun are recorded below. The final corrected combined result is recorded above. The next distinct owner-loss gate remains guest-agent restart, requiring a new epoch and old-shell cleanup proof, followed by helper crash qualification.

## Restart-identity timing failures and corrected rerun

Attempt `f30ea21a401b` failed during restart identity verification with `Node executable differs from owned release`. The new main PID was active before all expected executable identity checks passed. Cleanup was verified and 430 source hashes were retained.

A transfer failed with `ARG_MAX`, leaving old source `771afab` installed. The ensuing third attempt `797e78255687` therefore also ran the old source and failed with the same executable-identity message after 185.482416 seconds. Cleanup was verified and 430 hashes were retained. Readiness before the expected executable transition is a likely explanation, not a proven cause of both failures. This accidental old-source run does not validate the correction.

Revision `057d800` replaces the immediate check with a bounded wait for all existing identity guards; it does not weaken them. Nine Python tests and compilation passed. Transfer now uses gzip, an explicit source assertion and fail-fast shell execution. All 430 preflight hashes matched, and the corrected actual run passed as recorded above.
