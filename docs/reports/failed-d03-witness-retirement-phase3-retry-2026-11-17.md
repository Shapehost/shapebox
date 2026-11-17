# Failed d03 witness retirement: phase 3 retry, archived

This is the phase 3 retry of the [failed-d03 witness retirement](../runbooks/failed-d03-witness-retirement.md).
It follows the [first phase 3 window](failed-d03-witness-retirement-phase3-2026-11-17.md),
which stopped before the archive. It ran exactly the
[retry procedure](../runbooks/failed-d03-witness-retirement.md#retry-procedure) that
[execution review 2](../runbooks/failed-d03-witness-retirement.md#execution-review-2-17-november-2026)
approved.

**Outcome: archived and verified.** `window` exited 0 with `ARCHIVE_DONE`. The
pinned archive tool ran once and returned `phase: archived`. The read-only post-check
passed:

- the endpoint service is stopped;
- the state directory has moved into the archive;
- the credential is preserved;
- no new identity exists.

**Execution-order step 1 is done. Lab02 is released for step 2 (M3).**

The original d03 run stays **failed**. The receipt records
`original_run_passed: false`. Archiving it confers no 100-cycle, M5 or other
acceptance, and the failed report `8a17711d…` is unchanged.

All times are UTC on 17 November 2026. Every step ran once, in order, each with a
new record directory under the operator's private run directory
(`labop-witness-3-{precheck,restage,window}-20261117-{2,3}/`).

## Boundaries kept

- Lab02 was not rebooted. It was on boot `d7a1d856-0f6c-4926-9782-064907e41b68`
  throughout.
- The witness service was not started, and no identity was generated. Nothing
  was rerun.
- Writes were limited to the approved restaging and window writes, then the one
  approved archive command. No code was edited, and no check was loosened.
- Lab01, the parent and unrelated services were not changed. The lab02 local
  object store service is the only `agents-cloud*` unit, as before, and it is
  preserved. M3 has not started. No cloud resources were created.

## Step 0: pin check (before step 1)

| Item | SHA-256 |
| --- | --- |
| `git show 2d8e2a00f80b0211d00ed589ee7c2bbfe942c22d:scripts/lab/witness_d03_phase3_driver.py` | `301e9820d628c7d4281437dee86db2e888fff039227d75adcc3101358cf5b52f` |
| The copy that was executed, checked again before each subcommand | `301e9820d628c7d4281437dee86db2e888fff039227d75adcc3101358cf5b52f` |
| `test_witness_d03_phase3_driver.py` | `1383a5cbbf4f408076a7da192c53612f8f948edab044606d9905f7088a859c17` |
| QGA runner `fresh-m0-02-33oqxraz/qga.py` | `47478b0b1a1f531a4f986e6ffceff6d56bb840a9c582fe12f03df1176f48860e` |
| `parent-observe.py` | `9c2fc155af9505bcb91546200cb736b6ca376c8e9ff384cdeff73478238e26a1` |

The executed copy was the one in the integration checkout at `f0544afa`. The
driver checked every other pin itself. Each subcommand printed `CHECK_OK local`.

## Steps 1 to 3: precheck, restage, precheck

| Step | Started | Exit | Output |
| --- | --- | --- | --- |
| 1 `precheck` | 20:13:08 | 0 | `STATE lab02 lab02_outdir absent`, `STATE endpoint archive_window attempt1_stale`, `STATE endpoint attempt1 absent`, `PRECHECK_OK` |
| 2 `restage --report-copy <phase 2b result.json copy> --lab02-outdir archive-window-2` | 20:13:18 | 0 | `MARK restage_start 20:13:20.065`, `MARK restage_done 20:13:22.831`, `RESTAGE_OK` |
| 3 `precheck` | 20:13:28 | 0 | `STATE lab02 lab02_outdir empty`, `STATE endpoint archive_window staged`, `STATE endpoint attempt1 preserved`, `PRECHECK_OK` |

Each step printed exactly the states the procedure requires.

The endpoint side of `restage` printed this sequence, with empty stderr:

- `CHECK_OK restage_pre`;
- `RENAME_OK archive-window archive-window-attempt-1`;
- `CHMOD_OK 4`;
- `CHECK_OK restage_preserved`;
- `MKDIR_OK archive-window`;
- `PUT_OK result.json 8a17711d…`;
- `CHECK_OK restage_post`;
- `PAYLOAD_OK restage_endpoint`.

## Step 4: window (20:13:38 to 20:13:45 UTC)

`window --lab02-outdir archive-window-2 --phase2b-window <phase 2b window dir>`
ran 8 s after step 3 ended. **Exit status 0**, `ARCHIVE_DONE`.

| Mark | Time | Note |
| --- | --- | --- |
| `driver_start` | 20:13:38.547 | |
| `parent` | 20:13:38.620 | Parent `observed_at` **20:13:39.020** (T0, the earliest) |
| `operator` | 20:13:39.070 | Observed at 20:13:39.111 |
| `lab02_start` → `lab02_done` | 20:13:39.908 → 20:13:42.182 | `cp` 40.024, `observe` 40.475, `observation` 41.633, `collector` 41.717. CP and collector stderr 0 bytes. `GATE_OK lab02` |
| `endpoint_start` → `endpoint_done` | 20:13:43.786 → 20:13:44.083 | Observer at 43.901, observed at **20:13:43.954**, sequence 8249, PID 45134. `GATE_OK endpoint` |
| `planner` | 20:13:44.201 | `execution_allowed: false`. Binds terminal `1dcdb468…` and endpoint `ef550fc9…`. `GATE_OK plan` |
| Timing gate | — | Offsets from T0: operator 0.091 s, absence 1.493 s, endpoint 4.933 s, elapsed 5.216 s. `GATE_OK times` |
| `archive_dispatch` | 20:13:44.236 | Dispatched once |
| Remote `archive_start` | 20:13:45.158 | Endpoint check `ELAPSED 6.107` s from the staged `terminal.json`. `CHECK_OK archive_precheck` |
| Remote `archive_end` | 20:13:45.357 | `ARCHIVE_RC 0` |
| `archive_returned` | 20:13:45.381 | `ssh_rc 0` |

The archive started about 6.1 s after the earliest observation. The limit is
270 s.

### Archive receipt

This is the archive tool's full stdout, the durable receipt:

```json
{"archive_identity_preserved":true,"credential_generated":false,"endpoint_evidence_sha256":"ef550fc9ee3109cbc1f164a5a5a652d9dda23b8abaa070250366df25987d1dfc","endpoint_stopped":true,"journal_sha256":"4ab3e61266bef1aecea37a08a2441bccaa47af1f10e84d38abe8f0b5c5baf879","new_run_id":null,"old_run_id":"d03ddde7a37f4c9e528131d0dde59bf1","original_credential_preserved":true,"original_run_passed":false,"phase":"archived","report_sha256":"8a17711d05e584f9b3afd36340e6ab7ea3d2c7f64310fe2cdfce12f841f31d4a","sequence":8249,"terminal_evidence_sha256":"1dcdb468c9cfc98474a22f86d217bc5f81fd7737aeffae938136c33177af51d6","version":1}
```

The receipt bytes, with their trailing newline, hash to
**`62eeabffd47cde88b22a89ef334e63325644417ce2d092650a31ac237b4f6f90`**. That is
also the hash of the durable `phase.json` on the endpoint, so the durable phase
is `archived` and equals the printed receipt byte for byte.

## Post-archive verification (read-only)

**Endpoint (20:14:32 UTC, as root over the documented SSH alias).**

| Check | Result |
| --- | --- |
| Host | Machine ID `049e085666244635bd3195e5bf230590` |
| Service stopped | `agents-cloud-network-endpoint.service` `inactive`/`dead`, `MainPID=0`, `NRestarts=0`. PID 45134 is gone, the cgroup is gone and nothing listens on port 80 |
| Unit | Unchanged at `6c5be204…`. No `.pending` file. `UnitFileState=enabled` is unchanged, because the archive does not disable the unit |
| State moved | `/var/lib/ac-net-fixture/state` is absent. Its parent is now `750 root:ac-net-fixture`, the hardened mode the archive sets |
| Archive directory | `/var/lib/agents-cloud-endpoint-transitions/failed-d03ddde7a37f4c9e528131d0dde59bf1/`, root 0700. It holds `phase.json`, `plan.json`, `baseline.json`, `old.service`, `failed-report.json`, `terminal.json`, `endpoint.json`, `old-state/` and `old.credential` |
| Archived state | `old-state/` is `700 ac-net-fixture:ac-net-fixture` and holds exactly `owner.lock` and `state.json`. `state.json` hashes to `4ab3e612…`, the journal in the receipt |
| Credential preserved | The run credential is still in place: a regular file, 0600, single-link. `old.credential` is root 0600, single-link, and byte-equal to it. They were compared on the endpoint, and no credential bytes or digests left the host |
| No new identity | `new_run_id: null` and `credential_generated: false`. There is no `fresh/` child. Nothing under `/etc/agents-cloud-network-witness`, including its six run directories, was modified at or after 20:13:00 |
| Transitions | 8: the seven pinned directories, plus the new `failed-d03ddde7…` |
| Archived input hashes | `failed-report.json` `8a17711d…`, `terminal.json` `1dcdb468…`, `endpoint.json` `ef550fc9…`, `old.service` `6c5be204…`, `plan.json` `9f3e632e…`, `baseline.json` `4521ef47…` |
| `archive-window/` | root 0700, holding `result.json` 0400 (`8a17711d…`), `terminal.json` 0400 (`1dcdb468…`) and `endpoint.json` 0600 (`ef550fc9…`), each root and single-link |
| `archive-window-attempt-1/` | root 0500, with files 0400: `endpoint.json` `4c643819…`, `result.json` `8a17711d…` and `terminal.json` `5f37d8f5…`. Unchanged from attempt 1 |
| Package | No `__pycache__` |

**Lab02 (20:14:48 UTC, through the pinned QGA runner).**

| Check | Result |
| --- | --- |
| Boot | `d7a1d856-0f6c-4926-9782-064907e41b68`, unchanged |
| `archive-window-2/` | root 0700. It holds `operator-observation.json`, `cp-window/`, `absence-observation.json`, `observation.json`, `terminal.json`, and empty `cp-window.stderr` and `collector.stderr` |
| Units | One `agents-cloud*` unit, the preserved local object store. This is the same as the attempt-1 precheck. Nothing is installed, and M3 has not started |
| `archive-window-1/` | Present and untouched |

## Hashes

**Pinned inputs, unchanged.** These are the failed report `8a17711d…`, manifest
`f0534cd3…`, `d03-cp-observe` `ed709d41…`, validator copy `1c9e9c26…`, receipts
`ce4c1483…`, typed receipts `2f2060bd…`, parent baseline `e0ee8c13…`, endpoint
unit `6c5be204…`, binary `a1a5ae8e…` and journal `4ab3e612…`. The driver
enforced them all.

**Fresh window outputs.**

| File | SHA-256 |
| --- | --- |
| `parent-observation.json` | `bf749611e42358df872fbdaa8d81c2bd1cc9f35566b919cd9f93ae7f3d154c28` |
| `operator-observation.json` | `6d8a23c44926681d60495cfcba18f739e14f8d5c6cbc9494ee0ae02110b32607` |
| `cp-window/cp-observation.json` | `e2c6a5a108fc0f7887a257ad8935f7b4f457e29506f5da5d8e712f5bdfac5b17` |
| `cp-window/cp-acceptance.json` | `d33f9b73d74c8ea0b7e09c9ba2fed28222c5dcd42fb2cee19e57cad219b8649f` |
| `absence-observation.json` | `6c62c9514e1c6d519163fffc2fb699d67fb47385097e43bffbd2c0f0c133627e` |
| `observation.json` | `8786838af0d83373e2b6f6cefe3a584bdcf41dc7bd66c0e451bed06cc3f24297` |
| `terminal.json` (lab02, endpoint and archive copies) | `1dcdb468c9cfc98474a22f86d217bc5f81fd7737aeffae938136c33177af51d6` |
| `endpoint.json` (endpoint and archive copies) | `ef550fc9ee3109cbc1f164a5a5a652d9dda23b8abaa070250366df25987d1dfc` |
| `plan.json` (operator, for the record) | `734c33bd708f728f337bcab8091af4f0befd4e96e034f121827f76be54a793bd` |
| Archive receipt and durable `phase.json` | `62eeabffd47cde88b22a89ef334e63325644417ce2d092650a31ac237b4f6f90` |

**Rendered payloads**, written by the driver into the window record directory:

| Payload | SHA-256 |
| --- | --- |
| `lab02-window.sh` | `e8378cb717d6fddafe743a7e3958896c6ad985c79211637dd591a1143ae51bc9` |
| `endpoint-window.sh` | `baa0aed447f03201e0809995cb0bef7bda167425349354e6b285bbf9cfa47c69` |
| `archive-endpoint.sh` | `4c75eddd2cd9d5395e2d261196e45ac81608646de319e509e18512fda9404d39` |

**Retention.** The lab02 outputs stay in `archive-window-2/`. The endpoint inputs
stay in `archive-window/` and in the archive directory. Hash-verified copies are
in the operator's private record directories.

Nothing private is in Git. This report contains none of the following: a DSN, a
credential or its digest, a ticket, a journal MAC, an access-bearing URL, or
manifest content.

## Notes for the coordinator

- **The endpoint unit stays `enabled`.** The archive stops the service but, by
  design, does not disable it. Its state directory is gone and its identity is
  archived. A future fresh run on the endpoint is a separate reviewed
  configuration and activation action. The
  [boot-behaviour review](../runbooks/failed-d03-witness-retirement.md#endpoint-boot-behaviour-after-the-archive-17-november-2026)
  found that at boot the unit fails closed in a restart loop. It recommends
  disabling the unit as a
  [reviewed action](../runbooks/failed-d03-witness-retirement.md#pending-action-disable-the-endpoint-unit-not-executed).
  That action has since been executed. See the status section below.
- `archive-window-attempt-1/` and lab02 `archive-window-1/` are kept as evidence
  of attempt 1.
- The archived d03 identity must never restart.

## Status: endpoint unit disabled (17 November 2026)

The reviewed follow-up action ran once at 20:22:35 UTC as a separate step. The
[runbook status record](../runbooks/failed-d03-witness-retirement.md#status-endpoint-unit-disabled-17-november-2026)
has the details.

- **Pre-check (20:22:32, read-only): passed.** Machine ID `049e0856…`. The unit was
  `inactive`/`dead`, `MainPID=0`, `NRestarts=0` and `enabled`, with the usual
  `FragmentPath` and no drop-ins. The unit hashed to `6c5be204…`, with no
  `.pending` file. The state directory was absent. `phase.json` hashed to
  `62eeabff…`, with no `fresh/` child. There were 8 transition directories, no
  transition process and no port 80 listener.
- **Command:** `systemctl disable agents-cloud-network-endpoint.service` exited 0
  and removed only the `multi-user.target.wants` symlink.
- **Post-check (20:22:41, read-only): passed.** The unit is `disabled` and its
  symlink is absent. It is still `inactive`/`dead`, `MainPID=0`, `NRestarts=0`.
  The unit hash `6c5be204…` is unchanged, with no drop-ins. `phase.json` is still
  `62eeabff…`, with no `fresh/` child. The state directory is still absent, there
  are still 8 transition directories, and nothing listens on port 80.

The endpoint can now reboot without restarting the archived d03 unit. Whether a
future fresh unit is enabled is left to that activation's own review.
