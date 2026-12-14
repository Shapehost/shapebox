# LW13 offline inventory request composition

The [composer](../../scripts/lab/rebootrequest/compose.go) covers the
single-generation qualification lane in [G-R1](../runbooks/release-n-reboot-replay.md).
It returns version 2 [inventory request](../../internal/hostruntime/reboot_inventory.go)
bytes and their lowercase SHA-256. It performs no I/O. L13 remains held.

## Evidence required by the caller

1. Preserve the exact pre-reboot [node observation](../../cmd/node-agent/reboot_retirement.go)
   including its final newline. Pin its byte digest separately from the
   accepted old generation digest. Verify both belong to the same enrolled
   node and candidate before passing them to the composer. The observation
   contains no node ID.
2. Supply the reviewed fleet profile, limits and root descriptor in the
   original boot's device coordinates. The composer checks the qualification
   profile digest by applying the [lane transformation](../../internal/hostruntime/qualification_lane.go)
   to a copy of the base profile. The request keeps the base profile. It
   also checks artifact hashes and any observed resource envelope's fleet limits.
3. Independently reconcile the expected owner roster with installation
   history and the [control-plane ownership rules](../../internal/machines/reboot_ownership.go).
   Include every unreleased reservation on that node with an incarnation on
   the old generation, even when compute is released. Include F-RUN,
   F-STOP, F-CKP and any other retained owner, including cleaned or deleted
   history still represented in the root. Resolve mixed generations or
   ambiguous history before using this single-generation path.
4. Supply a separate authenticated owner projection with one row per owner.
   Bind the original machine operation, project, machine, node and generation.
   The composer requires exact set equality with the reviewed roster and
   sorts by original operation ID. Duplicate machines or operations, a
   missing suspended owner, and foreign rows all refuse without output.

The output has no trailing newline. Preserve the returned bytes exactly.
The digest identifies those bytes only. An owner missing from both inputs
cannot be detected by comparing them. The authenticated export, independent
review, protected publication and inspected binary pins remain outstanding.
The [Linux reader](../../internal/hostruntime/reboot_inventory_linux.go) must
still check live identities, routes and journals. Inclusion in inventory
grants no authority to retire or collect a machine. In particular F-CKP
remains fenced and charged as described in the [rehearsal matrix](../reports/reboot-readiness-2026-12-13.md).

## Verification

Run `go test -race -count=1 ./scripts/lab/rebootrequest` and
`go vet ./scripts/lab/rebootrequest`. The [synthetic fixtures](../../scripts/lab/rebootrequest/compose_test.go)
check stable output across reordered rows, exact digests, request decoding
and 28 refusals. No installed observation or graph is claimed.
