# Failed d03 witness retirement: phase 3 archive window, stopped before the archive

This is phase 3 of the [failed-d03 witness retirement](../runbooks/failed-d03-witness-retirement.md#phase-3-conditions).
It follows the [phase 2b report](failed-d03-witness-retirement-phase2b-2026-11-17.md)
and the [execution review](../runbooks/failed-d03-witness-retirement.md#execution-review-17-november-2026).

**Outcome: stopped before the archive.** `archive_network_d03_witness.py` was
**not** run. The witness service, its state, its credential and the transition
directory are unchanged. Nothing was archived. No identity was generated.

The window ran on the pinned bytes. Every pinned tool succeeded:

- the parent observation and the operator check;
- `d03-cp-observe`, `observe`, `observation` and the collector;
- the endpoint observer.

Every field was true. The residue was exactly the three reviewed paths. The
endpoint was still at sequence 8249, PID 45134, start ticks 15902706.

The stop came from the operator-side driver, after the endpoint observation and
before the planner. Its check compared the transferred `endpoint.json` with the
endpoint's own hash, and that comparison failed. The bytes were not the cause:
both sides hash to `4c643819…`. The driver's `grep` matched two lines, the
`sha256sum` line and the `stat` line, so its expected value was wrong. See
[Refusal](#refusal).

The runbook allows a retry in a new window only for a stop caused only by
timing. This stop was a hash-check failure. It was not overridden in the field.
Fixing the driver changes operator code, and a retry needs staging that phase 3
did not approve. So this phase stops here for a new review.

**Execution-order step 1 is not done. Lab02 is not released for M3.**

All times are UTC on 17 November 2026.

## Boundaries kept

- Lab02 was not rebooted. Its boot was `d7a1d856…` at every call.
- Lab02 writes: the one approved new root 0700 output directory, `archive-window-1/`,
  in the existing workdir, and the files the pinned tools created in it.
- Endpoint writes: the one approved new root 0700 directory,
  `/opt/agents-cloud-witness-d03-f5db89f9088d/archive-window/`, holding exactly the
  report copy, `terminal.json` and `endpoint.json`.
- All writes were exclusive creates. Nothing was overwritten, and the phase 2b
  outputs were not reused.
- Lab01, the parent and unrelated services were not changed. The lab02 local
  object store service is preserved and running. M3 has not started. No cloud
  resources were created.

## Pre-window checks (19:21 UTC, read-only)

| Where | Check | Result |
| --- | --- | --- |
| Operator | `parent-observe.py` | `9c2fc155af9505bcb91546200cb736b6ca376c8e9ff384cdeff73478238e26a1` |
| Operator | Local package | Manifest `f0534cd3…`, 14 of 14, no `__pycache__` |
| Lab02 | Boot | `d7a1d856-0f6c-4926-9782-064907e41b68` (up since 07:43:55) |
| Lab02 | Workdir package | Manifest file `f0534cd3…`, `sha256sum -c --strict` 14 of 14 OK, 14 entries, no `__pycache__` |
| Lab02 | Pinned inputs | `d03-cp-observe` `ed709d41…` (0500); validator copy `1c9e9c26…` (0500, single-link); report copy `8a17711d…` (0400); `typed-receipts.json` `2f2060bd…`; receipts `ce4c1483…` |
| Lab02 | Nothing installed | The node, helper, network and restricted CP units are `not-found`/`inactive`. The `agents-cloud` account does not exist. Install roots are absent. The only matching unit is the preserved `agents-cloud-local-object-store.service` |
| Endpoint | Host | Machine `049e085666244635bd3195e5bf230590` |
| Endpoint | Service | `agents-cloud-network-endpoint.service` `active`/`running`, MainPID 45134, `NRestarts=0`, start ticks 15902706 |
| Endpoint | Transitions | Exactly the seven pinned directories, with no `failed-d03ddde7a37f4c9e528131d0dde59bf1` target |
| Endpoint | Staged package | 14-line inline manifest OK, 14 entries, no `__pycache__`. `archive-window/` absent |

## Staging (approved exclusive creates)

| Where | Write | Result |
| --- | --- | --- |
| Lab02 | `…/witness-retirement-f5db89f9088d/archive-window-1/` | root:root 0700, empty, parent fsynced |
| Endpoint | `/opt/agents-cloud-witness-d03-f5db89f9088d/archive-window/` | root:root 0700 |
| Endpoint | `archive-window/result.json` | root:root 0400, single-link, 1,066,764 bytes, re-verified as `8a17711d…`. Uploaded from the operator's hash-verified phase 2b copy |

## Window

A single operator driver sequenced the window and would have stopped at the
first failure. Every package script ran with `python3 -B` from a package whose
manifest had just been verified. As in phase 2b, the operator steps ran on Python
3.11.15, and the lab02 and endpoint steps on Python 3.12.3.

| Step | Where | Started | Result |
| --- | --- | --- | --- |
| Parent observation | Operator → parent | 19:24:48.606 | Observed at **19:24:48.845** (earliest) |
| `operator` | Operator | 19:24:48.893 | `preserved_and_absent: true`. Observed at 19:24:48.939. Baseline `e0ee8c13…` preserved, PIDs 48179 and 48189 absent |
| Lab02 pin re-check | Lab02 | 19:24:49.439 | Boot, manifest, `__pycache__`, observer, validator, report copy, typed receipts and receipts all re-verified |
| Stage operator file | Lab02 `archive-window-1/` | 19:24:49.4 | Exclusive create 0600, hash `e3dbb138…` re-verified |
| `d03-cp-observe` | Lab02 | 19:24:49.495 | `accepted: true`. Observed at 19:24:49.503 |
| `observe` | Lab02 | 19:24:49.901 | `lab02_absent: true`, `false_fields: []`, 3 residue paths. Observed at 19:24:49.936, completed at 19:24:51.013 (1.1 s) |
| `observation` | Lab02 | 19:24:51.037 | `assembled: true` |
| Collector | Lab02 | 19:24:51.087 | `assembled: true` |
| Lab02 end checks | Lab02 | 19:24:51.477 | Boot, manifest, `__pycache__` and all pinned hashes unchanged. CP and collector stderr 0 bytes |
| Driver gate (lab02) | Operator | 19:24:51.9 | Pass. See below |
| Stage `terminal.json` | Endpoint `archive-window/` | 19:24:51.942 | Exclusive create, root 0400, single-link, re-verified as `5f37d8f5…` |
| Endpoint observer | Endpoint | 19:24:54.038 | `observed: true`, sequence 8249. Observed at 19:24:54.112 |
| Driver transfer check | Operator | 19:24:54.3 | **STOP `endpoint_transfer_hash`.** A driver parsing fault. See [Refusal](#refusal) |
| Planner (for the record) | Operator | — | Not run |
| Archive | Endpoint | — | **Not run** |

Measured from the earliest observation (parent, 19:24:48.845), the operator
check came at +0.09 s, the absence observation at +1.09 s and the endpoint
observation at +5.27 s. The stop came at about +5.5 s, far inside the 270 s
budget. Timing played no part in the stop.

**Driver gate on lab02 outputs** (all passed):

- the operator observation is preserved and both PIDs are absent;
- the absence host is lab02, on the pinned boot and UUID;
- all eight derived fields are true;
- the residue is exactly `/run/agents-cloud-fleet-identity.lock`,
  `/run/agents-cloud-helper-network.lock` and `/run/netns`, each `root` with
  GID 61002;
- the scan found 0 violations and nothing unreadable, over 151,733 entries;
- all four anchors are `root:root` 0700;
- install paths and mounts are empty, and no named PID is present;
- the account, namespaces, services and cgroups are clean;
- in `observation.json`, all nine `ABSENCE` fields are true and the observation
  binds the absence hash;
- `terminal.json` equals the observation's `absence` and `cp_acceptance`;
- `cp_acceptance` equals `cp-acceptance.json`: both machines are deleted and
  both hold counts are 0;
- `terminal.json` records validator `1c9e9c26…`, receipt input `ce4c1483…` and
  report `8a17711d…`;
- `observed_at` is the parent observation time.

**Endpoint observation, checked offline after the stop.** The driver's endpoint
gate passed on the actual bytes:

- machine, unit and binary pins as before;
- run `d03ddde7…`, sequence **8249**;
- journal hash unchanged from phase 2b (`4ab3e612…`);
- `journal_authenticated` and `lock_binding_verified` both true;
- state entries exactly `owner.lock` and `state.json`;
- service active with PID 45134 and start ticks 15902706.

## Refusal

**Stop: `endpoint_transfer_hash`, raised by the operator driver, not by a pinned tool.**

After the endpoint observer ran, the driver decoded the transferred
`endpoint.json`. It then compared the hash with the endpoint's own `sha256sum`
output. To get that expected value, it ran
`grep 'archive-window/endpoint.json$' | cut -c1-64`. The endpoint payload printed
two lines that end in that path: the `sha256sum` line and the `stat` line. So
the expected value held two lines, and the comparison failed.

The bytes themselves match. Here are both hashes:

| Copy | SHA-256 |
| --- | --- |
| Endpoint `archive-window/endpoint.json` (remote `sha256sum`) | `4c643819177b0bee831a7f5025552d6f4a0b807b60ec69a630cd790d4d236d46` |
| Operator copy, decoded from the transfer | `4c643819177b0bee831a7f5025552d6f4a0b807b60ec69a630cd790d4d236d46` |

The matching lab02 check (`grep ' terminal.json$'`) was not affected. The leading
space excludes the `stat` line, whose path ends in `/terminal.json`.

**Why the window was not continued or retried.** The phase 3 conditions say to
stop and change nothing if "any hash or manifest check fails". They also say
"never edit code, and never loosen a check in the field". A retry in a new window
is allowed only for a stop caused only by timing. This stop was a failed hash
comparison, so it does not qualify. Continuing by hand past the failed check, or
fixing the driver and re-running, would both bypass the review.

**Proposed fix for review** (not applied). Anchor the expected value to the
`sha256sum` line, and require exactly one match. The lab02 `terminal.json` and
`absence-observation.json` extraction should use the same pattern:

```sh
ES=$(grep -E '^[0-9a-f]{64}  /opt/agents-cloud-witness-d03-f5db89f9088d/archive-window/endpoint\.json$' "$WD/endpoint-call.out")
test "$(printf '%s\n' "$ES" | wc -l)" = 1 || stop endpoint_hash_line
ES=${ES:0:64}
```

**Staging a retry needs a decision.** The approved archive command reads fixed
paths in `archive-window/`. That directory now holds this window's stale
`terminal.json` (`5f37d8f5…`) and `endpoint.json` (`4c643819…`). The phase 3
approvals allow exclusive creates only, and they forbid overwriting.

The review must therefore approve one of these:

- **(a)** rename `archive-window/` to `archive-window-attempt-1/`, a
  same-filesystem rename that keeps every byte. Then create a fresh
  `archive-window/` with a new report copy. The approved command text stays
  unchanged. This option is recommended.
- **(b)** create a new directory, such as `archive-window-2/`, and approve the
  archive command with those paths.

Lab02 also needs a second new output directory, `archive-window-2/`, because the
pinned tools refuse an existing output directory.

## Post-stop verification (19:25:35 UTC, read-only)

| Host | Check | Result |
| --- | --- | --- |
| Endpoint | Service | `active`/`running`, MainPID 45134, `NRestarts=0`, start ticks 15902706 |
| Endpoint | Transitions | 7 directories, `failed-d03…` target absent |
| Endpoint | State | `/var/lib/ac-net-fixture/state` holds exactly `owner.lock` and `state.json` |
| Endpoint | `archive-window/` | root 0700. `endpoint.json` 0600, `result.json` 0400 and `terminal.json` 0400, each root and single-link. Hashes `4c643819…`, `8a17711d…` and `5f37d8f5…` |
| Endpoint | Package | No `__pycache__` |
| Lab02 | Boot | `d7a1d856…` |
| Lab02 | Package | Manifest OK, no `__pycache__` |
| Lab02 | Original report | Still root 0644, single-link, `8a17711d…` |

## Hashes

**Pinned inputs, unchanged.**

| Item | SHA-256 |
| --- | --- |
| Failed report (original and both copies) | `8a17711d05e584f9b3afd36340e6ab7ea3d2c7f64310fe2cdfce12f841f31d4a` |
| Package manifest (14 lines) | `f0534cd31f7f23b58483b18019b172534c57933d491cee32ab43e2503a7dfca1` |
| `d03-cp-observe` | `ed709d411d0bd710c6ac989b3c78be3b6560721b8409235fb46e4ebd4c8d2b5c` |
| Validator copy | `1c9e9c26793dfca2529a1bc451d4d0634946d04d0593eec55413a994828a03b0` |
| Receipts | `ce4c1483c4b2e0247a154db5f1b95f92efb1a9b66d0113ff9391180998fb7cdb` |
| Typed receipts (reused, as allowed) | `2f2060bd6c60d8c4db9809e6c4956a6265feb277c9cd8a58b497105eb9d71562` |
| Parent baseline | `e0ee8c13a774435375a7ddc7e192a6782fa7d0a7add13dcc3a29626aca58deed` |
| `parent-observe.py` | `9c2fc155af9505bcb91546200cb736b6ca376c8e9ff384cdeff73478238e26a1` |

**Fresh window outputs.** These are stale now and must not be used for a later archive.

| File | Location | SHA-256 |
| --- | --- | --- |
| `parent-observation.json` | Operator window directory | `de133d238b41240cdedf0cfcdb108cc4fa25bdd478839d40f05b5e91bfb74e4a` |
| `operator-observation.json` | Operator, lab02 `archive-window-1/` (0600) | `e3dbb138d8073a5aff4692b7c57b38b5860d1c77f35978f687415b688ed8d5b6` |
| `cp-window/cp-observation.json` | Lab02 (0400) | `e56530fb34bcd489e8dd42b8fe257e0e2d181f7ab778b3955777c1cf834a4b2c` |
| `cp-window/cp-acceptance.json` | Lab02 (0400) | `0ab3bbcfd6ab8254c763c222100e05b282f93e198e20efc9dfafc54d82bcf4db` |
| `absence-observation.json` | Lab02 (0600) | `99578874d647b55533c1661fcb507b4aa9cded269097578e5482efd45a65d313` |
| `observation.json` | Lab02 (0600) | `d96b8058aabd5429cc886c0b6a88c9711a689390cc1a9030e98542594d3ed949` |
| `terminal.json` | Lab02 (0400), endpoint `archive-window/` (0400), operator copy | `5f37d8f536ed246aff0b5148e990ceb6fbb0dd1bc24eeeecbed26e945dfa0dcc` |
| `endpoint.json` | Endpoint `archive-window/` (0600), operator copy | `4c643819177b0bee831a7f5025552d6f4a0b807b60ec69a630cd790d4d236d46` |
| `plan.json` | — | Not produced |
| Archive receipt | — | Not produced |

**Retention.** Raw files stay in place on lab02 (`archive-window-1/`) and on the
endpoint (`archive-window/`). Hash-verified 0400 copies of every lab02 output are
in the operator's private run directory, under
`labop-witness-3-window-20261117-1/lab02-raw/`.

**Orchestration payloads.** These are private, in
`agents-cloud-tools/witness-d03-phase3-20261117/`. They only call the pinned
tools above.

| Payload | SHA-256 |
| --- | --- |
| Window driver (holds the fault) | `931939145b9479d39d667caebbb5f707fc2d166a60f542d612f73379725b7a0d` |
| Lab02 window template | `05819795db4e6d2e2da5b4c087132b2fd151c057ed52a40edd9cc66276846009` |
| Lab02 window payload, rendered | `a8f73a2524e22d787777f72b28cf66617baba0f9ccf70e250bb02331901304a2` |
| Endpoint window payload | `8ce23808916d2b61579eb611d5fd3f6f81ed553410b7a94d014fbb9f2e5e330b` |
| Terminal staging (endpoint) | `afcd7c8e3004ad2737d770a5d3c34d689a703b85c3ff0faa0c62d76766dd6831` |
| Stop-condition gate | `391dde81e666380e358d55aa80aac872263d52fdb4affcc22a272494bf9ab2fe` |
| Archive payload template (never rendered or sent) | `f7c1a37242eb94fd3a910f1eab0ad2ad3b7a965cfe33eb062aaf9b9d644cc215` |
| Lab02 / endpoint staging | `678547bc…` / `9e772111…` |
| Lab02 / endpoint pre-checks | `21747cbd…` / `e310b702…` |

Lab QGA evidence directories are under `agents-cloud-network-run-d03ddde7/labop-witness-3-*`.

Nothing private is in Git. This report contains none of the following: a DSN, a
credential or its digest, a ticket, a journal MAC, or manifest content.

## Blockers and next step

1. **A new review is required before any retry.** It must:
   - accept the driver fix above, or another fix;
   - decide how to restage, with option (a) or (b) on the endpoint and a new
     lab02 output directory.

   The pinned tools, the package and the approved archive command need no change.
2. After approval, the retry is a fresh phase 3 window with the same pinned bytes,
   under the same conditions and stop rules.
3. Execution-order step 1 stays open, and M3 must not start on lab02 until a
   phase 3 report records a successful, verified archive.
