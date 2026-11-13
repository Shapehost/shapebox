# Bounded guest PTY foundation

This increment provides a shared contract and guest-owned Linux PTY manager. It does not yet integrate the public guest wire, a helper grant, node/control-plane delivery or xterm.js. Source validation and actual jailed-guest qualification must be recorded separately; no live terminal qualification is claimed here.

The manager starts `/bin/sh -i` with a fixed working directory and environment. It owns the PTY master, shell process group, output buffer and child reaping independently of individual request contexts. A disconnected request therefore does not imply shell termination. The guest agent itself remains within the tenant-controlled guest trust boundary.

## Identity and limits

Every request binds session ID, original open ID, project, machine, assignment, start operation/hash, node, node-generation digest, machine generation, assignment epoch and a random agent-lifetime epoch. Open adds immutable geometry and lifetime settings. Reusing an identity with different settings fails; an agent restart creates a new epoch and never adopts an old PID or lease. These fields are a contract, not a substitute for the future host authorization checks.

| Resource | Bound |
|---|---|
| Active sessions | Four per manager |
| Output storage | At most four 1 MiB ring buffers across live and retained closed sessions |
| Read response | 16 KiB maximum |
| Input frame | 4 KiB maximum |
| Geometry | 1–512 rows and columns |
| Idle timeout | 1 second–15 minutes |
| Absolute lifetime | 1 second–60 minutes; at least the idle timeout |
| Identity tombstones | 1,024 per agent epoch; no automatic identity reuse |
| Encoded contract | 60 KiB maximum inside the future 64 KiB frame |

Tombstones are in-memory and payload-free; they are not durable storage or cross-agent-restart recovery. Opening another session may evict a closed session's retained output to stay within the buffer budget. Absolute expiry removes retained output. Idle expiry stops the process; retained output remains subject to absolute expiry and eviction. Polling output does not extend the process's absolute lifetime.

## Cursor and writer semantics

Read cursors count raw output bytes. A successful read returns `NextOffset = requested Cursor + len(Data)`, including empty reads. `FirstOffset` identifies the oldest retained byte. An older cursor produces an explicit `gap` with `FirstOffset = NextOffset = oldest retained`; it never silently skips bytes. Open and inspect use `NextOffset` as the current output tail instead. A future transport/UI must preserve this distinction.

Open returns one private writer lease. Input and resize share an increasing sequence. An exact retry of the latest sequence returns its cached result without repeating the write or resize; the same sequence with a different request hash conflicts. Older sequences are rejected as `sequence_too_old`, and future gaps as `sequence_gap`. Only the last mutation result is retained. A partial or interrupted write is UNKNOWN, not proof that no bytes reached the shell. No automatic retry with a new sequence is safe after that uncertainty.

Inspect, read and reconnect refer to the existing session in the same manager lifetime. Cold boot, guest-agent restart and future snapshot recovery are separate boundaries. This foundation provides no durable shell restoration, session-ticket security or remote attachment authority.

## Cleanup and containment

Close, idle/absolute expiry and manager shutdown request process termination. The manager owns the sole child wait; it signals the unreaped leader's process group before reaping and uses kernel terminal hangup, avoiding adoption or later signaling of a recycled PID. Ordinary same-group descendants are included. Descendants that deliberately escape the group or terminal are not guaranteed to be killed; this is not guest-wide process containment.

Close waits at most two seconds and reports incomplete cleanup honestly. In-kernel operations can still delay completion. Request cancellation is distinct from manager lifetime cancellation. Output and writer leases are private and must never enter generic logs, events or CLI metadata.

## Next acceptance

Focused Linux race tests passed for manager lifetime, same-shell reconnect/cwd, resize, exact input replay, output overflow/gaps, finite timeouts, session/buffer limits and shutdown; see the [validation report](reports/m3-bounded-guest-pty-2026-11-13.md). Next integrate typed guest wire/capability and dedicated helper authorization, rebuild and qualify the changed agent artifact, and exercise the same behavior through a real jailed guest with cleanup evidence.

Only after that boundary is proven should authenticated node/control-plane delivery and browser xterm.js be added. Attachment must recheck project permission and current incarnation and have explicit revocation behavior. Persistent PTYs are one part of M3; desktop access, larger file streaming and all broader M0–M7 gates remain open.
