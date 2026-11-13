# Bounded guest PTY foundation — 13 November 2026

This increment adds strict shared contracts and an independently owned Linux PTY session manager. It is not connected to the guest wire, helper, control plane or browser. The [design and boundaries](../bounded-guest-pty-plan.md) describe the next integration gate.

## Validation

Inside the isolated Ubuntu lab VM, using Go 1.27.3, `go test -p 1 -race -count=1 -timeout=5m ./internal/guestpty ./internal/guestprotocol` passed: contracts 1.015 seconds and guest protocol 7.032 seconds. `go vet ./internal/guestpty ./internal/guestprotocol` and `CGO_ENABLED=0 go build ./cmd/guest-agent` passed. The [log](evidence/m3-bounded-pty-foundation/initial-race-vet-build.log) and [four matching formatted source hashes](evidence/m3-bounded-pty-foundation/source-sha256.json) bind these checks.

Tests create actual Linux PTYs on the lab VM and cover request disconnection with same-shell cwd/environment, geometry changes, exact input retry with a single side effect, output cursor/gaps and noisy output bounds, four-session and retained-buffer limits, independent peers, idle/absolute expiry, natural exit and no respawn, process-group child cleanup, manager shutdown and uncertainty results. This is process-level testing in the outer lab VM, not jailed microVM acceptance or a public terminal product.

The manager uses a fresh agent-lifetime epoch and bounded in-memory identity tombstones. It never adopts PIDs after restart. Input and resize consume a sequence before the syscall; only an exact latest retry returns its cached result. Partial input remains UNKNOWN. The cancellation callback is joined before a subsequent write can change its deadline. Close kills the original process group before reaping its leader, closes the owned terminal and waits for the output pump. It does not guarantee cleanup of descendants that deliberately escape that group or terminal; in-kernel operations may delay completion.

No durable shell restoration, helper authority, browser streaming or complete M3 acceptance is claimed. The guest agent build is not deployed by this foundation change. Parent applications were not mutated; no service installation or network policy was needed for these tests.

The branch incorporates merged PR #52 (`7467c1a`). That merge changes no PTY/guest-protocol dependency source, `go.mod` or `go.sum`; the four tested source hashes remain unchanged. No redundant test rerun is credited for the merge.
