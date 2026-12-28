# CKP-22 sanction candidate review

**Offline only.** Do not send `scripts/lab/ckp22_sanction.sh` to a host.
The [drill](ckp22-host-stack-drill.md) still requires independent review
and publication of the merged payload and test hashes, a release containing
the [conditional CLI](host-stack-upgrades.md#arming-a-node), an eligible
installation and an approved window. The legacy observer pins cover only
the original files. Keep format 4 observation and G3 on hold.

## Inputs to review

Check the original LW1 D receipt and service plan with the format 4 verifier.
The candidate checks selected fields against that prior review. It does
not reconstruct the installation or establish that only fixture machines
exist. Review that condition independently before every phase.

| Input | Required binding |
| --- | --- |
| `RUN` | One `ckp22-YYYYMMDD-<suffix>` for all phases, with 1–12 lowercase ASCII letters or digits in the suffix |
| `MODE` | One of the four rows below |
| `NODE`, `DATA` | The 32 lowercase hex node ID and the selected installation root, `DATA` or `LAB_DATA` from the [format 4 review](ckp22-format4-observer-pins.md) |
| `BOOT_ID` | Fresh reviewed lowercase boot UUID for this phase, renewed after each approved reboot |
| `PLAN_SHA` | P-2 SHA-256 over the exact bytes of `/root/service-plan.json` including the final newline, distinct from the embedded `plan_sha256` |
| `SHAPEBOX_CLI_SHA` | Release digest for `/opt/shapebox/bin/shapebox` |
| `STACK_SHA` | Independently observed original stack SHA-256 from the approved installation |
| `LAB_CONFIRM` | Exactly `--lab-confirm=<MODE>:<NODE>:<RUN>` |

| Step | Mode | CLI expectation |
| --- | --- | --- |
| B.1 | `arm` | `armed` on the observed original stack |
| B.2 | `unchanged` | `unchanged` with the same timestamp and stack |
| K.4 | `disarm` | `disarmed` with B’s baseline digest as the previous stack |
| K.7 | `rearm` | `armed` after returning to the original stack |

The candidate checks lab02 identity, hashes the CLI and plan, and follows
the plan pin to the original node input. It checks the baseline before and
after one CLI invocation. A successful response contains the checked receipt and the raw plan digest as `plan_file_sha256`.
The independent heartbeat observations remain mandatory.

Each phase exclusively creates and syncs `/root/<RUN>-<MODE>.attempt`
before invocation. The marker must survive reboots. Retain all markers
through handback and account for them in the cleanup review. This guards
against duplicate attempts for the same run and mode. It cannot establish
phase order or authorize a different run. Never change the run name to
retry. After a timeout, missing output, unexpected receipt or interruption,
stop and reconcile with the coordinator. A write might already have occurred.

## Offline checks

`test_ckp22_sanction.py` checks the plan and receipt contracts for both
roots. `test_ckp22_sanction_run.py` relocates paths and identities and
substitutes a temporary CLI. It cannot prove installed ownership, a
physical reboot, QGA delivery or the drain behavior of an installed node.

### Publication and readback on 17 December 2026

At `e251db3c2` eight concurrent writers attempted a first baseline.
One succeeded. Existing files, symlinks and dangling links retained
their identities. The installer refused a concurrent first write and
a readback with the same digest but a different sanction time.

Eight host stack tests passed three shuffled runs with race detection
on macOS and three runs on Linux ARM64. Seven installer tests passed
three runs on each platform. Two CLI tests passed three runs on macOS.
Linux vet passed for both library packages. All 52 CKP-22 Python tests
passed, including UTF-8 byte limits and Go JSON escaping for the kernel
field. No installed sanction, disarm or reboot ran.

## Comparing retained receipts offline

Supply a JSON array of the original output objects in table order to the
[offline checker](../../scripts/lab/review_ckp22_sanctions.py). Use
independently reviewed pins. For B alone supply the first two objects.

```sh
python3 -IB scripts/lab/review_ckp22_sanctions.py \
  --scope B --run "$RUN" --data "$DATA" --node "$NODE" \
  --plan-sha "$PLAN_SHA" --stack-sha "$STACK_SHA" --boot-b "$BOOT_B" < "$RECEIPTS"
```

For B and K together use `--scope BK` with all four objects and add
`--boot-disarm "$BOOT_K" --boot-rearm "$BOOT_RETURN"` before redirection.
The three boot IDs must differ. Require exit zero and exactly
`CKP-22 offline receipt comparison matched scope B` or its `BK` equivalent
for the selected scope. The 16 KiB input limit applies to the whole array.
The comparison checks the original sanction time on B.2. It cannot
establish order from clocks across boots, authenticate observations,
replace heartbeat evidence or authorize G2 or G3.
