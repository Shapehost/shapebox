# Failed d03 witness retirement: phase 1 plan

This is phase 1 of the [failed-d03 witness retirement](../runbooks/failed-d03-witness-retirement.md):
a reviewable plan. **Nothing was retired or archived, nothing was activated, and
no terminal or plan evidence was assembled.** The witness, failed report
`8a17711d…`, consumed journal and typed receipts `ce4c1483…` are unchanged.
Lab02 was not rebooted, nothing was installed or written on it, and nothing on
the witness endpoint was changed.

One needed observation path did not exist in merged source: a read-only CP
observation, needed because the restricted CP is stopped. It was proposed in
[PR #347](https://github.com/ccycv/agents-cloud/pull/347), since reviewed and
merged at `2a27a737` (see [the runbook](../runbooks/failed-d03-witness-retirement.md#phase-2-prerequisites-and-approvals-17-november-2026)). Under the task's
rule, collection stops here until that PR is reviewed. The collector and
planner were therefore **not** run.

## Tool revisions

All Go builds used `golang:1.27.3` with
`CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath`. Each binary was built
twice, and both builds gave the same hash.

| Tool | Source | SHA-256 | Notes |
| --- | --- | --- | --- |
| `failed-network-terminal` | `a043251663103f4ce93e35ae0507bff9c8a294dc` | `1c9e9c26793dfca2529a1bc451d4d0634946d04d0593eec55413a994828a03b0` | Reproduces the binary already staged on lab02 (`recovery-a0432516-20261117/bin/`, root 0555, single-link). Recommended validator |
| `failed-network-terminal` | integration `66f38c178b8bfd9c8634e317594d72bc495fa919` | `2d50c14b242feb33ea0d18c5f5d424b544d32697b93533983b1f55c9ed996855` | The `internal/hostruntime` changes since `a0432516` touch host inventory, network policy and Android profile code. They do not touch `OrdinaryResumeCleanupResult.ValidFor`/`SHA256`, the disposal/recovery digests or `DeleteReceipt.Valid`, so validation decisions should be the same |
| `d03-cp-observe` | PR #347 head `c819f801` (not merged) | `15d091edc0b8575815fac04e775821dc1995a350a2789bbc56b554fb01dc113f` | Pre-review only. **Superseded; do not use** |
| `d03-cp-observe` | PR #347 merge `2a27a7370c1744e2d7f26721f881b85d9f2d70ed` | `ed709d411d0bd710c6ac989b3c78be3b6560721b8409235fb46e4ebd4c8d2b5c` | Reviewed. Built by the review from a clean cache, twice, identical. Phase 2 reproduces this before staging |

The Python tools have not changed since `a0432516`. File hashes at
`66f38c17`:

| File | SHA-256 |
| --- | --- |
| `collect_network_d03_terminal.py` | `b5962ef503e04819124574ecfd299a10ec9af3020ff6e817bdce0d5a5ae37495` |
| `plan_network_d03_retirement.py` | `eb5d2c2586627f2766b57dd5da0d2c6f33f189a44b4af9af50dd67319193e12c` |
| `plan_failed_network_witness_retirement.py` | `20961238728bbc0f0278a14e52326f4764a6784822607f0a346dcd7b1976ee50` |
| `network_endpoint_rotation.py` | `b09470239bc4907ebad74ce9f5873ed0f8719b96443279ef8b521ab2dfcce601` |
| `network_endpoint_transition.py` | `4d2cf47551bad51b51055df8b6ae200f2173413977919ab48e347f026dc07040` |
| `archive_network_d03_witness.py` | `1eaee95050d9ccb4ac2bb6660a43dc12fe24d2c9a0475a1384b549ec4bff4b4f` |

The review found that these six files are not the whole package. Their import
closure also loads the four modules below, and the archive adapter reads two pin
files beside itself. None changed between `a0432516` and integration `2a27a737`.
The staged package manifest must cover all twelve files.

| File | SHA-256 |
| --- | --- |
| `archive_failed_network_witness.py` | `60729e7edda22af25cf39bd1bd9937a73ce6073789f86cf8d18f0943f55b9605` |
| `activate_fresh_failed_witness.py` | `006e89c8fa0015ae791b4da3ec01b21bb5f4fa1cc80d0811ade76a7e55f34412` |
| `checkpoint_network_terminal.py` | `2ec9f0e1ed5c202316723f34eafb3b16a9a1e42e0aa7ed3e52e899a11a45b964` |
| `plan_network741_witness_retirement.py` | `b534bb02c34100425fedf95e328035c4633394de22071497a4048b3f14c57164` |
| `network_d03_history_pins.json` | `28fee48e1f1a0c73c00013947003b4c262fd904ab2c3089e9ae4110747dbe6d7` |
| `network_d03_nested_pins.json` | `c87f91d14f4b5f91eb37b615ed324187211dfb2eec7c721e4d5721b7f51cf139` |

## Why a new CP observer was needed

`cp_acceptance` must bind the cleanup and peer-deletion IDs and digests. The CP
stores the cleanup result as `jsonb` in `checkpoint_ordinary_resume_cleanups.result`,
and `cleanup_sha256` is a domain-separated typed digest. Only Go code using
`hostruntime` can recompute it; a `psql` count cannot. The peer's stored
`machine_deletions.receipt_sha256` is `sha256(json.Marshal(DeleteReceipt))`,
the same value the validator emits as `peer_delete_sha256`.

The restricted CP that served the 15:5x observations is stopped. No merged tool
reads the retained schema, and `failure_cp_summary.py` neither binds digests nor
runs standalone.

[PR #347](https://github.com/ccycv/agents-cloud/pull/347) adds
`scripts/lab/d03-cp-observe`:

- it runs one `REPEATABLE READ READ ONLY` transaction and always rolls it back;
- its SQL is a single constant, schema-qualified statement;
- it accepts only a loopback DSN, and only owner-only, single-link inputs;
- it binds the CP rows to the validator output;
- it always retains `cp-observation.json`, and writes `cp-acceptance.json` (the
  planner's exact 9 fields) only when every check holds.

Unit tests and a PostgreSQL 16.15 integration test pass. The integration test
runs the real SQL against current migrations and shows the transaction refuses
an `INSERT`.

Review before merge added two things. The observer now checks the stored cleanup
chain and receipt times against the pins itself, including start `57a8ea4e…`,
peer command `64b5978f…`, 13 checkpoints and boot `d7a1d856…`; it no longer relies
on the unauthenticated receipts file for those. The integration test now stores the
typed receipts as `jsonb`/`bytea` in a populated schema and re-derives both digests.

## Read-only pre-checks (not the fresh window)

These checks only confirm the starting state and find blockers. They are too old
to serve as planning evidence.

**Lab02, QGA 27111, 17:46:24 UTC.** UUID-pinned path; boot `d7a1d856…`
re-checked first.

| Check | Result |
| --- | --- |
| Units | Node, helper, network and restricted CP units `not-found`. Only the object store is loaded |
| Account | `agents-cloud` and 61002 resolve to nothing (passwd and group) |
| Forwarding | IPv4 and IPv6 `all` forwarding 0, no network namespaces |
| Installation paths | All eight checked roots absent, including the work directory and `/run/agents-cloud-helper` |
| Processes | No 61002, runtime-UID, VMM, node-agent, vmctl or control-plane process. QGA controller PID 4268 absent |
| Preserved | Report `8a17711d…`, receipts `ce4c1483…` (root 0600, single-link), validator `1c9e9c26…` |
| Report `plan_sha256` | `beec032c9904fa145dcdfff601106a72795b3f26582989ac5e13163dcd82b735`, the same as the teardown manifest's install plan hash |
| Retained DSN | `/opt/.agents-cloud-recovery-d03d/work/database.url` (root 0600, single-link, under root 0700 ancestors). Metadata only; contents not read |
| CP, ad hoc `READ ONLY` transaction rolled back | `transaction_read_only=on`, 0 unreleased machine reservations, 0 unreleased checkpoint reservations, 0 non-deleted machines, 1 completed ordinary cleanup, 1 completed deletion, no other sessions |
| Tools | Python 3.12.3, PostgreSQL 16 `psql` |

**Lab02, QGA 27222, 18:04:45 UTC.** Stat only: `result.json` is root **0644**,
in root 0700 directories.

**Endpoint, 17:46:46 UTC.** Documented root alias, read-only. No credential or
journal MAC was read, and no request was made to the service.

| Check | Result |
| --- | --- |
| Identity | uid 0, machine `049e085666244635bd3195e5bf230590` |
| Service | Active/running, MainPID 45134, start ticks 15902706, 0 restarts, no drop-ins |
| Unit | Matches pin `6c5be204…` |
| Executable | Matches pin `a1a5ae8e…` |
| State | Exactly `owner.lock` and `state.json`. Run `d03ddde7…`, sequence 8249 (minimum 8249) |
| Transitions | The seven expected directories are present. No `failed-d03ddde7…` target exists, and the transition lock file is present |

## Blockers found

1. **PR #347 needs review and merge**, then a pinned rebuild from the merge commit.
2. **The original report is 0644.** The collector and planner `private_input`
   accept only 0400 or 0600. Use a hash-verified 0400 copy in a new root-only
   directory, and leave the preserved original's mode unchanged.
3. **The staged validator is under `bin/` (0755).** The collector's
   `protected_package_path` requires a parent directory with no group or other
   bits. Copy `1c9e9c26…` into a root 0700 directory as single-link 0500, and
   re-verify its hash.
4. **Staging needs explicit approval.** Phase 2 has to write a new root 0700
   directory under the existing private stage on lab02 (for example
   `recovery-a0432516-20261117/private/witness-retirement-<rev12>/`). It would
   hold the observer, the validator copy, the report copy, the reviewed Python
   package and private outputs. It also has to write a reviewed source package
   on the endpoint, as in the 7d0 precedent. These are file writes outside every
   installation path and absence check, not installations or witness changes.
   They still need coordinator approval.
5. **Glue code must be reviewed as text.** Two pieces are not merged tools: the
   absence payload (precedent: teardown attempt 3's independent observation) and
   the endpoint observer wrapper. The wrapper would compose the reviewed
   `D03Host`/`FailedArchiveHost` read path, following the precedent
   `observe-endpoint.py` for 7d0. The reviewer decides whether text review is
   enough or a merged tool is required.

## Phase 2 sequence (after review)

**Before the window:**

- Rebuild the observer.
- Assemble the Python package with a manifest of hashes.
- Stage both hosts, then verify the staging in separate read-only calls.
- Prepare the payload texts.

**The five-minute window.** Everything below must fall within 300 seconds of
`observed_at`. The planner allows 30 seconds of future skew.

1. **Operator.** Run `parent-observe.py` and compare it to
   `labop-teardown3-parent-after-20261117.json`; this gives
   `parent_baseline_preserved`. Check that the original operator supervisor and
   controller PIDs (48179 and 48189) are absent.
2. **One lab02 QGA call** (read-only apart from writes inside the staging
   directory):
   - re-check the boot;
   - run `d03-cp-observe --database-url-file <retained DSN> --typed-receipts <validator stdout> --output-dir <new>`;
   - run the absence payload and save its raw bytes;
   - write `observation.json` (0600) with `observed_at` set to the earlier of
     the CP and absence times, plus `vm_uuid`, `vm_boot_id`, `cp_acceptance`
     and `absence`.
3. **Lab02 QGA.** Run `collect_network_d03_terminal.py` with the report copy,
   `receipts.json`, `observation.json`, the validator copy and its SHA-256
   `1c9e9c26…`. This writes `terminal.json` (0400).
4. **Endpoint, root alias.** The reviewed wrapper writes the
   `failed_endpoint_readonly_observation`. It needs an authenticated journal,
   sequence at least 8249, a verified lock binding, and PID and start ticks.
5. **Operator.** Run `plan_network_d03_retirement.py` on private 0400 copies.
   Expected output: `execution_allowed: false`,
   `requires_separate_execution_review: true` and
   archive `/var/lib/agents-cloud-endpoint-transitions/failed-d03ddde7a37f4c9e528131d0dde59bf1`.

Archival is a separate, later action. It needs the execution review and then a
new run of steps 1–4 within five minutes of `archive_network_d03_witness.py`,
which only root on the endpoint may run. A rehearsal plan does not stay fresh.

**Absence mapping** for the review:

| Field | Required evidence |
| --- | --- |
| `controller_exited` | QGA 4268 absent, and operator PIDs 48179/48189 absent |
| `all_owned_lineages_absent` | Helper 19789 and VMM 4462/17967 absent. No 61002 or 200000–200099 process. No firecracker, jailer, node-agent, vmctl or control-plane executable |
| `owned_cgroups_absent` | No helper, node, network, restricted CP or firecracker cgroup |
| `owned_namespaces_absent` | `ip netns` empty. Links `lo` and `enp1s0` only |
| `services_absent` | All four units `not-found`, with no fragments, drop-ins or links |
| `install_paths_absent` | All 13 teardown sources absent |
| `account_absent` | No 61002 entry in `passwd`, `group`, `shadow`, `gshadow`, `subuid` or `subgid` |
| `forwarding_removed` | `ip_forward` 0 and IPv6 `all` forwarding 0. No nftables, iptables or ip6tables rules |
| `parent_baseline_preserved` | The operator comparison in step 1 is equal |
| `installation_plan_sha256` | `beec032c…` |
| `controller_qga_pid` | 4268 |
| `observation_sha256` | SHA-256 of the retained absence output bytes |

Three root-owned `/run` entries still carry the dangling GID 61002; they are
outside the teardown's scope. Decide explicitly whether they affect
`account_absent`.

## What the execution review must check

- PR #347 is merged, and the observer binary was rebuilt from the merge with a
  reproduced hash. The deployed bytes equal it.
- The validator copy hashes to `1c9e9c26…`, or else to a reviewed alternative.
- The collector, planner and archive Python files match the hashes above, or
  reviewed successors.
- The raw `cp-observation.json` is reviewed:
  - `transaction_read_only=on` and `repeatable read`;
  - the cleanup and deletion rows and statuses;
  - the stored receipts re-hash to the receipt digests;
  - both machines are deleted and released;
  - holds are 0.

  `cp-acceptance.json` must equal the `cp_acceptance` in `observation.json`.
- The raw absence output is reviewed against the mapping above and its hash
  matches. Nothing was asserted from old observations.
- Every `observed_at` is within the window, both at planning and again at
  archival. The boot is still `d7a1d856…`. Lab02 still has no installation
  (step 2/M3 has not started).
- The endpoint observation shows the pinned machine, unit and binary, sequence
  at least 8249, `journal_authenticated` and `lock_binding_verified`, and the
  exact PID and start ticks. No `failed-d03…` target exists, and history and
  nested pins still validate.
- The plan output has `execution_allowed: false`. A separate root decision
  authorizes `archive_network_d03_witness.py` with
  `--expected-machine-id 049e085666244635bd3195e5bf230590` and
  `--expected-unit-sha256 6c5be20401a151f0a0a74cd0026cdd5b886a8409f30b3b699b89ce19a510eaf9`.
- No credential bytes or credential digests, DSN, ticket, journal MAC or
  manifest content appears in any shared record.

## Private evidence

Operator tools directory `agents-cloud-tools/witness-d03-plan-20261117/`:

- the pinned builds and their source trees;
- `precheck-lab02.sh` and `precheck-lab02-modes.sh`;
- `precheck-endpoint.sh` and its output `precheck-endpoint-20261117-1.txt`.

Lab QGA evidence is under `agents-cloud-network-run-d03ddde7/`:

- `labop-witness-plan-precheck-20261117-1`
- `labop-witness-plan-precheck-20261117-2`

Nothing private is in Git.
