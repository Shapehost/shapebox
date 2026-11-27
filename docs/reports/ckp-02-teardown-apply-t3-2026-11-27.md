# CKP-02 slice T3: teardown apply and verify, lab only (2026-11-27)

Scope: [#760](https://github.com/ccycv/agents-cloud/pull/760) implements the code and local
tests of slice T3 of the [failed-installation teardown design](../design/failed-installation-teardown.md).
The lab drill comes later. The operator page is
[node teardown apply](../operator/node-teardown-apply.md). The PR takes no human decision:

- the account is retained (Q3);
- the workspace is retained (Q1);
- the CP interlock is the §3.6 b decision record, accepted only with `use: lab_drill`. The
  receipt always reports `cp_unverified`, and production use waits on Q4.

The frozen one-run tools are unchanged, and `TestImportIsolation` still holds.

## What changed

- **Decision record** (`internal/nodeteardown/decision.go`). It is strictly decoded, and any `use`
  other than `lab_drill` is refused. It has two shapes:
  - enrolled: node ID and the workload-teardown attestation;
  - never enrolled: ticket ID, reserved node ID and `cancelled_withdrawn`.

  `teardown-plan --decision` binds its file SHA-256. A record for another host, machine,
  install plan or enrollment shape refuses the plan (`decision_mismatch`). The plan scope is
  now `drained_archive_t3_lab_only`.
- **Planner order** (§3.4 step 4). The order is now: stop node, stop helper,
  `reset_failed` both, a new `verify_stopped` step (the helper cgroup unpopulated and
  `/run/agents-cloud-helper` absent), the forwarding rollback, then the network oneshot's
  stop and `reset_failed`. The rollback therefore runs only after both managed units are
  `inactive`, which is what `RecoverIPv4Forwarding` requires. The planner also refuses this
  tool's own anchor prefix as a foreign anchor.
- **Apply** (`internal/nodeteardown/apply_linux.go`):
  1. It checks the plan SHA-256, the canonical decode, applicability, the CP binding, the
     lab use, the hostname confirmation and the bound inputs.
  2. It takes the installer lock and re-observes the host: machine, mount, `DATA`,
     hostname, and the boot when the plan has a rollback.
  3. On a fresh run it re-derives the plan and requires it to be byte-equal.
  4. It writes a journal committed by rename (`DATA/service-teardown/<sha>`).
  5. It runs each step as intent, act, result, with fsynced exclusive records.
  6. It archives by `renameat2(RENAME_NOREPLACE)` between held directory descriptors into
     a per-root anchor (`/etc`, `/opt`, `/var/lib`, `DATA`). Each anchor is created
     through `.creating` with an owner record, and statx mount IDs must be equal.
  7. It writes the receipt.

  A re-run resumes. Before anything acts, it re-checks every remaining archive and every
  anchor. Secrets are only `fstatat`'d. D directories move by one rename and are not
  walked.
- **Verify**: a read-only re-check of the anchors, the archived identities and old-path
  absence, the units and the runtime directory.
- **Seam**: `serviceinstall.TeardownSystemctl` allows only `stop`/`reset-failed` of one
  installation unit and a bare `daemon-reload`.
- **Commands**: `vmctl node teardown-apply` (with `--check`) and `vmctl node teardown-verify`.

## Verification

The lab gate was closed (`m5-w1pp`), so everything ran on local Colima:
`golang:1.27.3` as root in an unprivileged container, 2 CPU / 1.5 GB, private GOCACHE.
Systemd was the fake seam, never real systemd.

- `go vet` on nodeteardown, serviceinstall and cmd/vmctl: pass.
- `go test` on nodeteardown, serviceinstall, cmd/vmctl and docscheck: pass.
  `TestHostPathInventoryGuard`: pass. darwin cross-build: pass.
- Apply tests on a synthetic failed install below a root prefix:
  - full apply (complete, enrolled, forwarding, enablement links);
  - intent-only and never-enrolled;
  - partial install;
  - 18 refusals, each with the whole tree unchanged;
  - `--check` writes nothing;
  - a crash at every point (every intent, act, result, journal and anchor commit,
    pre-rename and the receipt) in two shapes, then a resume;
  - a double crash;
  - an idempotent re-run;
  - a populated helper cgroup;
  - a unit that does not stop;
  - 12 hostile resume cases;
  - verify tampering;
  - fsync coverage;
  - a planted rename target.

  Every successful run must leave a digest of everything outside the plan unchanged.
- **Mutants: 22, all killed.** Lock removed; identity re-check skipped; rename without
  `RENAME_NOREPLACE`; record fsync missing; archive directory fsync missing; wrong stop
  order; reset-failed not run; cgroup check removed; plan SHA-256 check removed; confirmation
  check removed; production use accepted; re-derivation compare removed; boot check
  removed; journal archived first; mount check removed; result post-check skipped; anchor
  owner check removed; intent not written; verify presence check removed; content re-hash
  skipped; unbound CP accepted; foreign journal accepted. The first run had two survivors,
  NOREPLACE and verify presence. Tightened tests now kill both.
- **Not covered locally:**
  - real systemd;
  - a real second mount below an archive root (the container cannot mount). The review
    below covers the refusal through a mount-ID seam and the mechanism on real
    filesystems;
  - power-loss partial writes, which a re-run reports as `teardown_recovery_required`.

  The lab drill covers real systemd.

## Independent review (2026-11-27)

The review of #760 found and fixed these defects on the PR branch:

- **Cross-filesystem refusal came after a change.** `cross_filesystem_archive` was only
  checked inside `archive()`, after the journal, the unit stops and earlier archives.
  `precheckArchive` now compares the `statx` mount ID of each object with its archive
  root. A fresh run and `--check` therefore refuse before the journal exists, and a resume
  refuses before any further step acts. `archive()` still checks against the opened
  anchor.
- **Secrets were opened.** The planner and apply observed the ticket and the publication
  credentials through the safe opener, which opens a regular file (`O_RDONLY|O_NONBLOCK`)
  without reading it. They are now only `fstatat`'d. `observeArchive` and `Verify` use
  `fstatat` as well.
- **Lab binding without decoding.** `bindDecision` set `use: lab_drill` for any
  `Decision` it was handed. It now refuses every other `use` itself, so a library caller
  that skips `DecodeDecision` cannot bind a production record.

New tests:

- the cross-filesystem refusal through a mount-ID seam (fresh, `--check`, resume, each
  with the tree unchanged);
- real `statx` mount IDs and `renameat2` `EXDEV` across two tmpfs mounts;
- a full apply and verify with a write lease held on each secret, which any open would
  break;
- a non-lab `Decision` refused at binding;
- plans of another scope (including `read_only_plan_t1_t2`) refused before any change;
- a re-digested plan that forges the lab binding refused as `plan_changed`;
- eight kinds of planted anchor, at the anchor and its `.creating` name;
- a forwarding rollback done outside the run, found on a resume, refused and not re-run.

**Review mutants: 20, all killed.** They are listed in the PR review comment and include
the cross-filesystem precheck and its comparison, the fstatat-only secret paths in the
planner and apply, the binding's lab check, Apply's use and verification check,
confirmation, the boot check, the plan SHA-256, the re-derivation compare, the post-check
of a step with a result, the resume precheck, the cgroup check, the anchor owner record,
the anchor mode, owner and group, both verify checks, the non-idempotent post-state rule
and the mount-inside check. The first pass had two survivors: an empty `.creating`
anchor with the wrong mode or group, and a rollback found done without an intent. It
also had four mutants that did not compile. New tests kill both survivors, and the four
were rewritten so that they compile. All runs used one unprivileged `golang:1.27.3`
container as root on the lab host, with a private GOCACHE. Systemd was the fake seam.

The gate stays an attestation: the tool cannot tell a lab host from a production host,
and the operator page says so.
