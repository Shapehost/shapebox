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
  - the `cross_filesystem_archive` refusal, because the container has one filesystem
    (the mount-ID check is in place but untested);
  - power-loss partial writes, which a re-run reports as `teardown_recovery_required`.

  The lab drill covers real systemd.
