# LW12a DR drill payloads (release N, lab02)

Used only by [LW12a on release N](../../../docs/runbooks/control-plane-dr-drill.md#lw12a-on-release-n),
the installed control-plane DR drill (OPS-19, OPS-03, OPS-09). The runbook
section is **NOT DRILLED**. No payload here has run on any host.

Each host payload is sent once through the UUID-pinned QGA runner, as in the
[M3 fresh cycle conventions](../../../docs/runbooks/m3-lab02-fresh-cycle.md#conventions-for-every-phase)
(`compose <out.sh> <payload> KEY=VALUE…`, then `send <evidence-dir> <out.sh>`),
and only while its bytes equal the pin rows in the runbook's "Pins of the
LW12a payloads" section (`scripts/lab/test_lw12_dr_pins.py`). Each payload:

1. validates every prepended value with a fixed pattern and refuses
   (`refused: …`, exit 2) before anything else runs;
2. checks root, the hostname `agents-cloud-m0-02` and the SMBIOS UUID
   `cb9d447f-5fc1-4e42-9358-4db0d7925d83` (the mutating ones also check `BOOT_ID`
   and an exact `LAB_CONFIRM`);
3. journals every change in `/var/lib/agents-cloud-lab-dr/<RUN>/journal.jsonl`
   before making it, and prints one JSON document with no URL, password, key
   or row data.

| File | Kind | Runbook step |
| --- | --- | --- |
| `lw12-dr-observe.sh` | read-only | O.1, R.3, O.3: release hashes, units, `status.json`, every entry's `verification.json`, the drill's own state |
| `lw12-dr-scratch-pg.sh` | **mutating** | P.1 (`MODE=provision`: cluster `16/lw12dr` on `127.0.0.1:5433`, role `ac_dr_restore` without superuser), C.3 (`MODE=destroy`) |
| `lw12-dr-restore.sh` | **mutating** | R.2: one measured fenced restore of one entry into the scratch cluster, the target control plane on `127.0.0.1:18544`, restored-state checks, five startup refusals |
| `lw12-dr-cleanup.sh` | **mutating** | C.1: stop the run's target, drop its database and any `ac_backup_verify_*` on the scratch cluster, remove `r<N>`, keep the receipt digest |
| `lw12_dr_record.py` | Mac-side | `pins` (refuses until release N is pinned) and E.1 `evaluate` (pass criteria, RPO and RTO) |

`KEY_CUSTODY` and `CUSTODY_DIR` (H-KEY) and the RPO and RTO objectives
(D-05/D-06) are owner decisions. Nothing here has a default for them.

## Tests

```bash
python3 -B -m unittest discover -s scripts/lab -p 'test_lw12_dr_*.py'
```

They run each payload past the host check on a relocated temporary root with
fakes for `id`, `runuser`, `psql`, `pg_lsclusters`, `pg_createcluster`,
`pg_dropcluster`, `systemctl`, `openssl`, the release's
`control-plane-recovery` and `control-plane` (the fake applies the startup
gate's five refusals and listens on a free loopback port), and a fake
`/proc`. No PostgreSQL server or host is touched.
