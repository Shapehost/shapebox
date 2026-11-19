# Archived-secret purge tool for the 19 November installation (H3′), 2026-11-19

**Result: source and tests only; nothing ran on lab02 or touched the Mac's
retired files.** H3′ = `purge` was given on 2026-11-19. The
[fresh-cycle 2 teardown report](m3-lab02-fresh-cycle2-teardown-2026-11-19.md)
recorded it as purge-pending, because no reviewed purge tool existed. This
change adds that tool and its procedure:

- `cmd/lab-m3-purge` and `internal/m3purge` for lab02;
- `mac-secret-purge.py` for the Mac's retired copies;
- three lab02 payloads: `purge-stage.sh`, `purge-run.sh` and the read-only
  `purge-observe.sh`;
- the runbook section
  [Purge archived secrets (H3′)](../runbooks/m3-lab02-fresh-cycle.md#purge-archived-secrets-h3-the-19-november-installation).

The binary pin and the payload pins are `<pinned at merge>`: a pins PR fills
them from the merge commit. Until then `purge-stage.sh WHAT=binary` and
`purge-run.sh` refuse.

## Design

### Input: the teardown's own records, bound to its report

The tool reads the following, and nothing from the live archive alone:

- `state/complete.json` (the teardown receipt);
- `state/manifest.json`, which must be the reviewed
  `0950696edfb0a3621300f9af7210de97b642ed2d86a63c41fd8351e697af266c`;
- `steps/06-paths-settled.done.json` and `steps/03-forwarding-rollback.done.json`,
  the teardown's inventories of the trees it recorded after the services
  stopped.

`internal/m3purge/env.go` (`Bound`) binds these from the report:

- the manifest hash;
- the four anchors;
- the install journal hash (`d4f14879…`);
- the dump hash (`9dcd9629…`);
- the 21 archived-entry `inventory_sha256` prefixes, by archive target.

For every present entry, the tool rebuilds the recorded inventory. That is the
manifest's inventory for the exact entries, and the settled or forwarding
record for the other three. Each rebuilt inventory's digest must equal the
receipt's value and carry the report's prefix. Entries, sources and targets
must equal m3teardown's allowlist for `Install20261119`. The receipt must be
version 2, `m3-20261119`, completed, and bound to the reviewed manifest.
`--manifest-sha256` and `--anchors` must equal `Bound`: they are what the
operator copies from the report.

### Purge set: the recorded inventory filtered through a reviewed class table

As the coordinator asked, the purge set is taken from the manifest's
inventory, not from a hand list of paths. A recorded **regular file** is
removed only if all three hold:

1. exactly one row of the class table (`Secrets` in
   `internal/m3purge/spec.go`, printed by `lab-m3-purge allowlist`) names it,
   by exact path or by whole-name pattern;
2. its recorded owner is the class's owner (the control-plane account from the
   manifest, root, or the node account 61002);
3. its mode is owner-only.

Required classes must be present, or plan refuses. The table:

- **Control-plane private files** (required): `database-url`,
  `server-key.pem`, `node-ca/ca-key.pem`, `execution.key`,
  `bootstrap.token`.
- **Server CA key** (required): `ca-key.pem`.
- **Ticket copies** (required): both `ticket` files.
- **Publication credentials** (optional, when installed).
- **Node identity**: `identity.json` (required) and an interrupted
  `.identity-<digits>`.
- **Certificate recovery state**: `certificate-recovery.json` and
  `certificate-recovery-<64 hex>.json`.

Recorded files with secret-looking names that no class names are kept and
listed for review. None exist in the 19 November shape.

### Verification and removal

`plan` writes only `/opt/agents-cloud-lab/m3-purge-20261119/state/plan.json`
(root `0600`), and only after it has verified the following:

- **Anchors and their trees.** Each anchor is a root `0700` directory on ext4
  or XFS. Its tree equals the teardown's records path by path: kind, device,
  inode, owner, mode, size, sha256 and link target. Its `owner.json` is the
  teardown's exact record. It contains no hardlink, symlink (except the
  archived enablement link) or special file.
- **Mounts.** Nothing is mounted at or under an anchor, the stage or the
  teardown state.
- **Teardown.** It is not running (its lock is not held).
- **Holders.** No process holds a secret through a file descriptor or a
  mapping.
- **Retained anchors.** The `m3-20261118` anchors are inventoried in full.

`apply --plan-sha256` re-derives the removal set and requires it to equal the
plan. It re-takes every observation, checks open holders for every pending
removal, and then takes each file in turn:

1. It reaches the file's directory through `O_NOFOLLOW|O_DIRECTORY`
   descriptors from the anchor down, each one the recorded inode.
2. It checks the file's inode identity, hashes the file through one
   descriptor, and writes an fsynced `intent` record.
3. It re-checks holders and checks that ctime and mtime are unchanged since
   the hash.
4. It calls `unlinkat`, fsyncs the directory, and writes an fsynced `done`
   record.

At the end the tool requires three things: each anchor equals the plan minus
exactly the removed paths; the retained anchors are unchanged; and the
teardown records are unchanged. It then fsyncs each touched directory once
more and writes the receipt. The receipt holds the removals, the before and
after listings of every directory that held a removed file, and the before
and after inventory digests and full after inventories of the anchors.
The fsync discipline follows #439 and #453. Records are written as a file
fsync followed by a directory fsync. On resume, a removal with an intent whose
file is gone repeats the directory fsync before it records completion: a
metadata write-back error is sticky on ext4 and XFS. The receipt is written
after one directory barrier per touched directory.

Resume and idempotence:

- an interrupted apply continues from its journal;
- a completed apply re-verifies and returns the same receipt;
- a torn record, a completion without an intent, an unexpected journal file or
  a changed receipt refuses.

The tool never removes a path that is not in the plan.

### Unlink semantics and threat model

What unlink gives here:

- **The name goes away.** `unlinkat` of the only name of a file with no
  holder frees the inode, so no path on lab02 reaches the file any more.
- **The bytes stay on disk.** Neither ext4 nor XFS zeroes freed blocks. The
  secrets stay in free space. Guest root, anyone holding the qcow2 or raw
  images on the parent (or their copies and snapshots), and the parent's SSD
  can still recover them.

The tool does **not** overwrite, for three reasons, set out in full in the
runbook:

- earlier copies already sit in free space (the leaf key the install tool
  unlinked, the uploaded ticket, and the node's temporary identity files);
- an overwrite writes new blocks under copy-on-write layers: XFS reflink,
  qcow2 snapshots and the SSD's flash translation layer;
- it would add a crash state, a file whose name remains but whose bytes no
  longer match its record, which breaks verify-before-unlink and resume.

The real control is revocation: none of these credentials authorizes
anything now.

- the node is revoked;
- the CP and its units are gone;
- the database and its role are dropped;
- the CA, node issuer and execution key are trusted only by this
  installation's archived configuration.

Erasing the media would mean retiring lab02's disk images, which is an owner
decision outside this tool. The teardown dump stays as evidence. It holds the
dropped database's rows, and the tool never reads it.

### The Mac (part M)

`scripts/lab/m3_lab02_fresh/mac-secret-purge.py` runs under
`/usr/bin/python3 -I` (3.9). It acts only on
`~/.local/share/agents-cloud-tools/m3-lab02-install-20261119-retired`, which
must be `0700`, owned by the caller and reached through no symlink. Its
plan, apply and observe steps follow the same discipline as the lab02 tool:

- a full-directory inventory with device, inode, mode, owner, links, size and
  sha256;
- a name allowlist: `*.password`, `bootstrap.token`, `node.ticket`,
  `m3-forward-key`, and the files under `state-*/`;
- verification of the whole directory before the first removal;
- a per-file check before each removal;
- per-file intent and done records with fsync, resume, and a receipt;
- ticket hashes withheld from the output.

The runbook makes it a separate step with its own go-ahead (H9). It records
APFS local snapshots, Time Machine destinations and the FileVault status,
because unlink on APFS does not reach those.

There is a discrepancy to settle at M.1. The teardown report lists the
passwords, token, ticket and sessions in `$I1/private`, and only the task key
in the retired directory. The coordinator reports all of them archived into
the retired directory. The helper acts only on the retired directory, and the
runbook stops if any of them is still in `$I1/private`.

## Tests

All tests ran in `golang:1.27.3` as root (`--privileged`, `--memory 2600m`),
with the source streamed from `git ls-files`. Each Docker run was gated on the
lab gate reading `open`.

- **`go test ./internal/m3purge ./cmd/lab-m3-purge`**, plus `go vet` (linux
  and darwin) and `gofmt`: all pass.
  - **Fixture.** A hand-written 19 November archive: the four anchors holding
    the 21 trees in r3's shape, owned by 987 and 61002, with settled and
    forwarding records that differ from the manifest's plan-time inventory.
    The teardown state sits beside it, and the four `m3-20261118` anchors
    hold secrets of their own.
  - **Plan and apply.** Exactly the 10 expected paths are removed, written
    out in the test. Every other path in both installations' anchors and the
    teardown state is unchanged, inode for inode. The retained secrets are
    still there. A second apply returns the same receipt, and a second plan
    refuses.
  - **18 November.** A teardown state for 18 November in the input directory
    is refused, even with `Bound` set to its values. So is a receipt naming a
    retained anchor.
  - **Tampering.** 23 cases, each run before plan (plan refuses and changes
    nothing) and between plan and apply (apply refuses before any removal):
    - a secret rewritten, replaced by a symlink, hardlinked from outside the
      anchors, replaced by an equal copy, widened, re-owned or deleted;
    - an unexpected file in a tree or in an anchor;
    - evidence changed or removed;
    - an anchor's owner record, its mode or the anchor itself swapped for a
      symlink;
    - a retained anchor changed (between plan and apply only);
    - the teardown receipt, manifest or settled record changed;
    - the teardown running, a secret held open, a mount under an anchor,
      another filesystem type, or the wrong host.
  - **Plan and record bindings.** A widened plan, with a certificate added and
    re-hashed, is refused. Each teardown binding is changed with everything
    else re-bound (`rewriteTeardown`), and each change is refused. Recorded
    secret owners and modes are enforced.
  - **Optional and pattern classes.** These are removed, and look-alikes
    (`old-ticket`, an upper-case hex recovery name, `private-key.bak`) are
    kept and listed.
  - **Walker.** It refuses a symlink child, a hardlink, a fifo, a setuid file
    and a nested tmpfs mount.
  - **Changes while apply runs.** A later secret changed or deleted, and a
    kept file changed before the receipt, are all refused. No intent is
    written for a file that is not the recorded one.
  - **Crash and resume.** Interruption after the intent, before the unlink,
    after the unlink and after the directory fsync, at removals 0, 4 and 9,
    plus before the receipt. Each resumed run reaches exactly the clean
    result, with `absent_at_resume` set exactly where expected. A replaced
    file after an intent, a torn record, a completion without an intent, an
    unexpected journal file and a changed receipt each refuse.
  - **Production adapters.** The real `/proc/self/mountinfo` parsing, with
    escapes, and `statfs`. A holder is detected through `/proc/<pid>/fd` and
    through a mapping.
- **End to end on a real teardown archive.** `TestExportAppliedArchiveForPurge`
  (a test-only file in `internal/m3teardown`, so the r3 binary is unchanged)
  runs m3teardown's own fixture plan and apply (revoked, drop) for both
  installations. It renames each applied root, inodes intact, into
  `$M3PURGE_EXPORT`. `TestEndToEndOnARealTeardownArchive` then runs the purge
  on those roots:
  - the 18 November state, moved into the purge's input path, is refused;
  - on the 19 November archive, exactly the nine expected files are removed
    (the teardown fixture's node state has `identity.json` only) and every
    other path is unchanged;
  - the teardown's scope string equals the purge's copy.

  Command:
  `d=$(mktemp -d); M3PURGE_EXPORT=$d go test -run TestExportAppliedArchiveForPurge ./internal/m3teardown && M3PURGE_EXPORT=$d go test -run TestEndToEnd ./internal/m3purge`.
- **`/usr/bin/python3 -B -m unittest discover -s scripts/lab -p test_m3_lab02_fresh.py`**
  (Python 3.9.6, `/bin/bash` 3.2.57): 73 tests OK (the purge and Mac subsets also pass under uv Python 3.12).
  - **Payload checks.** The three new payloads refuse every malformed value by
    name before anything runs. `purge-run.sh` refuses the 18 November anchors,
    three anchors or an extra anchor, and inputs on the wrong action.
  - **Relocated runs.**
    - The stage refuses before the teardown receipt exists, refuses a
      re-stage, hardlinks and extra files, and checks the pin.
    - The run checks the pin and mode, then execs the tool with exactly
      `plan --manifest-sha256 … --anchors …` or `apply --plan-sha256 …`.
    - Both refuse with the placeholder pin.
    - The observation lists identities and hashes, never contents. It
      withholds the ticket's hash, tags exactly the allowlisted paths
      (look-alikes untagged), summarises both 18 November and teardown state,
      and reaches `secret_matches=0` after the removals.
  - **Pins and parity.** The payload pins are equal. The observation's class
    table equals the Go table. Every fresh-cycle file has one pin row.
  - **Mac helper.** Exactly the allowlisted files are removed. The tests also
    cover: refusal of other directories, symlinked paths, a widened directory
    and a state directory inside it; seven tamper cases between plan and
    apply; a widened, hardlinked or symlinked secret at plan; a one-run plan;
    changes while apply runs; crash and resume at three removals in two
    phases; plan-sha and journal binding; and the CLI's isolated-mode check
    and ticket-hash withholding.

### Revert-sensitive mutations

Each check was mutated away, one at a time, in a container copy (the worktree
was never edited), and the suite was run against it.

- **Go:** 41 of 43 killed.
- **Mac helper:** 15 of 15 killed.

The first Go pass had 17 survivors. Most were checks shadowed by an earlier
check that refuses the same tamper. The tests added for them exercise each
check on its own path:

- a manifest that is consistent but not the reviewed one;
- installation fields changed with everything else re-bound;
- a receipt whose digest alone differs;
- recorded owner and mode;
- a hardlink whose second name is outside the anchors;
- direct walker tests;
- changes while apply runs;
- a completion without an intent;
- a changed receipt;
- an `old-ticket` look-alike.

The remaining survivors are listed with the reason each cannot be reached
separately:

- **The ambiguous-classification refusal.** It cannot be reached with the
  current table, which has no overlapping rows. `TestSecretsTable` pins the
  table, so a later overlapping row is a reviewed change.
- **The mid-read stability check in `hashFD`.** A size, mtime or ctime change
  while one file is being read needs a racing writer, so no deterministic test
  can exercise it. The ctime/mtime comparison just before `unlinkat` is
  exercised (`change after verify`, killed).

The second pass also exposed a fixture defect. tmpfs mounts with mode `1777`,
so the nested-mount walker test was refused by the sticky-bit check and never
reached the device check. With `mode=0700` that mutation is killed too.

## Reproducible build

From `b56d94f78876729b24279dd13f0bb05a0967895a` (later commits in this PR change only Markdown), run twice, byte-identical:

```bash
git archive <commit> | docker run -i --rm --memory 2600m golang:1.27.3 sh -c \
  'mkdir /src && cd /src && tar -xf - && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
   go build -trimpath -buildvcs=false -o /tmp/lab-m3-purge ./cmd/lab-m3-purge && cat /tmp/lab-m3-purge'
```

The result is `0186a734b883e16a2b37b0c287934f518feadf67552c9b705433f0840737b054` (8,969,878 bytes); `cmp` found the two builds identical. This is not the pin: the pin is
built the same way from the merge commit by the pins PR, and the runbook's
step L.2 checks it.

## What this does not establish

- Nothing ran on lab02. The real filesystem types, the real `service-agent`
  inventory (41 paths) and therefore the optional classes present are known
  only from the plan and the observation. The real device and inode numbers
  are not known either: a reboot since the teardown that renumbered a device
  would make plan refuse.
- The Mac discrepancy above is settled only at M.1.
- No media-level erasure: see the threat model.
- `docs/implementation-tracker.md` is not updated.
