# CKP-02 slices T0–T2: read-only teardown planner (2026-11-27)

Scope: [#746](https://github.com/ccycv/agents-cloud/pull/746) implements slices T0–T2 of the
[failed-installation teardown design](../design/failed-installation-teardown.md). It adds
no apply, no deletion and no control-plane call. It takes no human decision (Q1–Q7). The
frozen one-run tools (`d03teardown`, `m3teardown`, `m3purge`, `m5purge`) are unchanged,
and `TestImportIsolation` keeps them apart from the new package in both directions. The
operator page is [node teardown plan](../operator/node-teardown-plan.md).

## What changed

- **T0 facts.** `internal/serviceinstall/teardown_facts_test.go` pins these facts:
  - the exact `intent.json` bytes;
  - Apply's order: intent, then directories, files, start, health and `complete.json`, read from
    the source with `go/ast`;
  - that only the ticket and the publication credentials are recorded with `noHash`;
  - the teardown layout against replay's expected file set, modes and hashes;
  - that `DATA/service-teardown` is not a path that blocks a fresh install;
  - the units' default `KillMode`, `Restart=on-failure`, `RuntimeDirectory` and
    `multi-user.target` enablement;
  - the §5.3 boot source: the start intent has no host boot, while the ownership
    record and the forwarding journal have one;
  - that the installer never runs an account tool.

  The installer's intent bytes, refusal path set, directory list and `node.json`/`preflight.json`
  derivations are now named helpers. Their behaviour is unchanged, and the full serviceinstall
  package passes.
- **T1 planner.** `internal/nodeteardown` and `vmctl node teardown-plan`.
  - The plan is canonical JSON with a domain-separated digest, and decoding is strict.
  - Equal observations give equal file bytes.
  - Every read goes from a held root descriptor one component at a time with
    `O_NOFOLLOW`. Ancestors must be root-owned and not group- or world-writable;
    `DATA/service-agent` may be owned by 61002, and only that exact path.
  - FIFOs, sockets and devices are never opened.
- **T2 workspace.** The drain verifier, plus the reboot inventory reader's own name table.
  `hostruntime.RecoveryInventoryPathVerdict` is extracted from the reader's walk, so both
  use one table. With owners present, the reader itself must accept a pinned request.

## Verification

All runs were on the lab host in `golang:1.27.3`, as root in an unprivileged container,
with a private `GOCACHE`. No run needed a privileged container.

| Run | Result |
| --- | --- |
| `go vet` nodeteardown, serviceinstall, hostruntime, cmd/vmctl | pass |
| `go test ./internal/nodeteardown/` (root fixture) | pass |
| `go test ./internal/serviceinstall/` (whole package) | pass |
| `go test ./cmd/vmctl/` (whole package) | pass |
| `go test -run 'RebootInventory\|RecoveryInventory\|Inventory' ./internal/hostruntime/` (`TMPDIR=/tmp/w`) | pass (828 s) |
| `TestHostPathInventoryGuard` | pass after one fix: the drain verifier export first took a bare path (flagged); it now takes the decoded helper profile |
| `go test ./internal/docscheck/` | pass |
| `GOOS=darwin go build ./internal/nodeteardown/ ./cmd/vmctl/` | pass |

Two defects were found while testing and fixed before the first review:

1. The safe opener refused `DATA/service-agent` as an ancestor, because it is owned by 61002.
   So every enrolled install was unattributed.
2. The fixture's forwarding snapshot was invalid.

## Mutation pass

There are 28 mutants. Each is a literal replacement in the source. A mutant counts only
when it compiles and a test fails. The first run had four mutants that did not build and one
whose text did not exercise its property; those five were rewritten and the pass re-run.

| ID | Mutation | Result |
| --- | --- | --- |
| M01 | directory walk without `O_NOFOLLOW` | killed (tampered journal: journal symlink) |
| M02 | ancestor group/world-writable check removed | killed (writable unit directory) |
| M03 | ancestor owner check removed | killed (foreign-owned unit directory) |
| M04 | `service-agent` accepted as ancestor with any owner | **equivalent**: its owner is checked directly as a planned directory, and nothing below an unattributed one is read |
| M05 | P secret hashed and compared like other files | killed (partial install) |
| M06 | hard-link check removed | killed |
| M07 | J live identity not compared with the record | killed (drift: replaced inode) |
| M08 | P bytes not compared | killed (content mismatch) |
| M09 | intent-only journal with an extra entry accepted | killed |
| M10 | intent naming another plan accepted | killed |
| M11 | unplanned children of installer directories accepted | killed |
| M12 | other tools' anchors ignored | killed |
| M13 | FIFO inside an archived tree recorded as content | killed |
| M14 | mount inside an archived tree ignored | killed |
| M15 | inventory family verdict ignored | killed |
| M16 | drain verifier failure ignored | killed |
| M17 | owners accepted without an inventory request | killed |
| M18 | `Decode` digest check removed | **equivalent**: the canonical re-encode refuses through `Encode`'s digest check |
| M19 | enablement link target not checked | killed |
| M20 | systemd drop-ins ignored | killed |
| M21 | node ID not validated | killed (hostile node ID) |
| M22 | node-agent mode in the layout changed | killed (layout agrees with replay) |
| M23 | completion records not validated like replay | killed (record with wrong mode, ticket with hash) |
| M24 | forbidden output roots ignored | killed |
| M25 | machine-id binding removed | killed (other host) |
| M26 | install journal never archived | killed (fresh failed install) |
| M27 | journal mode not checked | killed |
| M28 | `ac-` network namespaces not refused | killed |

The result is 26 killed and 2 equivalent, with no survivors.

## Not done (by scope)

These are slice T3 or later: apply and verify; the CP binding (decision record or ticket
cancellation, which stays `binding: unbound`); and K and E attribution. Kernel objects are
listed unattributed (`kernel_object_requires_t4`). The production planner has not been run
on a real lab installation. T3's lab drill does that.

## Independent review (2026-11-27)

An independent review of #746 found and fixed these:

- **`--output` through a symlinked ancestor.** The forbidden-tree check compared the
  path text only. `--output /tmp/x/plan.json`, with `/tmp/x` a symlink to `DATA`,
  wrote the plan into the observed tree. `WritePlanFile` now walks the parent from `/`
  with `O_NOFOLLOW` and creates the file relative to that descriptor. A symlink on any
  component is refused as `unsafe_output`. `TestPlannerWritesOnlyOutput` covers it.
- **Group of a planned file.** A `P` file was checked for owner and mode but not
  group. It must now be `root:root`, as `Apply` creates it (new case `secret foreign group`).
- **Two surviving mutants** in the reviewer's own set of 20: an extra journal entry
  beside a valid `complete.json`, and the installed `preflight.json`/`node.json` paths
  (`TestTeardownFactInstalledConfigPaths`). Both are now killed. The remaining survivor,
  removing the inode re-check in `lookup` after the open, needs a swap between
  `fstatat` and `openat`, which a deterministic test cannot produce. It is kept as defence.
- The operator page now lists the command's own refusal reasons.

The review ran on the Mac's local Colima, because the lab gate was closed (`m5-w1pp`):
`golang:1.27.3` as root in an unprivileged container. It ran `go vet`, the full
`nodeteardown`, `serviceinstall` and `cmd/vmctl` packages, `TestHostPathInventoryGuard`
and `docscheck`, and all passed. The `cmd/vmctl` PG suites skip without a database.
The `hostruntime` inventory tests were **not** re-run: they wait for the lab gate. The
inventory change is a verbatim move of the name checks into `inventoryPathRefusal`, plus a
read-only export, and the review checked that diff line by line.
