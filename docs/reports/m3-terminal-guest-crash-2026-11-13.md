# Guest-agent terminal owner loss — 13 November 2026

Status: bounded actual guest-agent owner-loss qualification passed; final review and PR completion remain pending on `codex/terminal-guest-crash`, following merged [PR #60](https://github.com/ccycv/agents-cloud/pull/60), commit `4346247`, reviewed at `69be6e1`. Source `db295808` passed run `62968e58bbf8` in 466.94926 seconds with cleanup verified and 432 matching hashes.

## Bounded scope

Exercise loss of the guest agent that owns the terminal, using its existing `Restart=on-failure` and one-second restart delay. This is a different boundary from gateway or node-relay restart: the old shell/session must not be adopted into the new agent epoch.

Required evidence includes exact old/new agent identity and fresh epoch; denial of the old terminal; independent proof of old-shell cleanup; and a new terminal created only through explicit authorization. Preserve the guest boot identity, root/data state, peer state and host process identities. Agent restart alone is not proof that old shell descendants were reaped, and guest-root processes that escape the documented containment boundary must not be silently counted as cleaned.

## Qualification boundaries

The observed actual result is recorded below. Unobserved failure branches remain open. No automatic replay of ambiguous input or replacement shell is permitted.

Helper crash remains a separate next gate. Browser crash behavior, deterministic in-flight interruption, runtime UNKNOWN branches not observed, browser absolute-lifetime expiry, native IME, latency guarantees and complete M0–M7 acceptance remain open. Root is the sole remote executor; the full build goal stays active.

## Source validation

Commit `db295808003f0406729ccf3c0e244e8d74d3a52d` passed seven Go race tests in 1.010 seconds, vet and the Linux lab-client build. Thirteen Python metadata tests and eight callback tests passed, as did compilation and three invalid CLI guard configurations. All 432 source hashes matched preflight. The actual result below supplies the separate runtime evidence.

## Actual bounded result

Run `62968e58bbf8` passed in 466.94926 seconds with cleanup and 432 matching source hashes. Guest-agent PID changed from 595 to 728 and `NRestarts` increased from 0 to 1. The old shell PID/start-time identity was absent and the replacement agent reported a fresh valid epoch. This is not proof of cleanup of an arbitrary descendant tree.

The old terminal was promptly denied, without wire-level proof of the exact denial reason. An explicitly created new terminal under the original authenticated session was operational and closed successfully. Access to the old cold-start incarnation returned HTTP 409. Control-plane, node and helper PID/start-time identities were preserved, along with the guest boot, root/data and peer state. Package persistence, deletion of both guests, released reservations and unchanged source images passed.

Of 37 execs, 36 completed. Sequence 14 was the expected agent-kill command and returned UNKNOWN; it was not retried. This is not qualification of the terminal-mutation UNKNOWN recovery branch.

The parent comparison from 15:34:20.578303 to 15:42:35.562702 UTC records unchanged current containers, services and firewall. No browser-crash, guest-not-ready UI, serial-diagnostic, deterministic in-flight or descendant-tree qualification is claimed. Next is the separate helper-crash boundary; the full goal remains active.
