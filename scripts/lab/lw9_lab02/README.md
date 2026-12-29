# LW9 A6–A8 drivers

Used only by the installed cases A6–A8 of the
[object-store provider acceptance runbook](../../../docs/runbooks/object-store-provider-acceptance.md#a6a8-installed-integrity-interruption-and-deletion-cases-lw9).
That runbook is **NOT DRILLED**. No driver here has run on any host or
against any object store.

The two lab02 payloads are sent once each through the UUID-pinned QGA runner,
as in the [M3 fresh cycle conventions](../../../docs/runbooks/m3-lab02-fresh-cycle.md#conventions-for-every-phase)
(`compose <out.sh> <payload> KEY=VALUE…`, then `send <evidence-dir> <out.sh>`),
and only while their bytes equal the pin rows in the runbook's "Pins of the
LW9 drivers" section (`scripts/lab/test_lw9_lab02_pins.py`). Each payload:

1. validates every prepended value with a fixed pattern and refuses
   (`refused: …`, exit 2) before anything else runs;
2. checks root, the hostname `agents-cloud-m0-02`, the SMBIOS UUID
   `cb9d447f-5fc1-4e42-9358-4db0d7925d83` and `BOOT_ID`;
3. needs `LAB_CONFIRM` to be exactly `--lab-confirm=<case>:<PUBLICATION>:<RUN>`
   for every mutating mode;
4. records its claim under `/run/agents-cloud-lab/lw9/<RUN>/` with `O_EXCL`
   before it acts, so a mutation runs once per `RUN`;
5. prints one bounded JSON document (the receipt).

| File | Runs on | Kind | Case |
| --- | --- | --- | --- |
| `lw9-store.sh` | lab02 (QGA) | `MODE=observe` and `MODE=verify` (pinned stored-object reads) read-only; `MODE=tamper`/`repair` **mutating**, one object | listings for A2–A4 and A6–A8; the A6 tamper and its repair |
| `lw9-upload-kill.sh` | lab02 (QGA) | **mutating**, one `SIGKILL` | A7 |
| `lw9_restore_race.py` | the Mac | control-plane calls through `shapebox user`, receipt version 2 | A8 |
| `lw9-store-partition.sh` | lab02 (QGA) | **mutating**, one owned `inet agents_cloud_drill` table; `MODE=remove` lifts it | A8b (prerequisite F-6) |

`lw9-store-partition.sh` (F-6) differs from the other payloads in three
ways. Its confirmation is `--lab-confirm=f6:<NODE_UID>:<STORE_ADDRS>:<port>:<RUN>`.
`MODE=drop` returns once the table is listed back: the hold lasts until
`MODE=remove`, or until its dead-man timer (`agents-cloud-drill-f6-<RUN>.timer`,
armed before the table, `HOLD_S` at most 10,800 s) deletes the table. And it
keeps its records in the same `/run/agents-cloud-lab/lw9/<RUN>/` directory as
`f6-drop.json`, `f6-held.json` and `f6-remove.json`: drop is idempotent for
its `RUN` (`already_held`), remove is repeatable (`already_removed`), and a
lifted `RUN` is never applied again. `DRY_RUN=1` runs every check and prints
the ruleset without writing anything. It reads only `server_url`,
`publication_backend_file` and the destination endpoint from the running
node's credential directory, never a credential.

The store payloads talk to the provider with the Python standard library
(AWS Signature Version 4, path-style, HTTPS only, the OBJ-2 CA as the only
trust anchor). They use only `GET`, `HEAD` and `PUT`; nothing deletes an
object or a version. The test-administrator credential is read from a
root-owned `0600`/`0400` single-link file (`CRED_FILE`). It never appears on
a command line, in the output or in an error.

## Tests

```bash
python3 -B -m unittest discover -s scripts/lab -p 'test_lw9_lab02*.py'
```

They need `openssl` (for a throw-away test CA) and run under the Mac's
`/usr/bin/python3` 3.9 or a Linux container. Each lab02 payload runs past its
host checks on a relocated temporary root with fake `id` and `systemctl`, a
fake cgroup tree and node state directory, against a fake versioned S3
endpoint over HTTPS. The endpoint checks each request's signature with its
own implementation, and the payloads' signer also matches the AWS
documentation's "GET Object" example. For A7, a watcher thread plays the
kernel (`cgroup.events` follows `cgroup.freeze`) and systemd (kill proof,
restart), and the pidfd call is replaced by a recorder that also records the
freeze state at the signal. The A8 driver runs against a fake `vmctl` with a
scripted control plane.
The F-6 partition payload runs against fake `nft`, `systemctl`,
`systemd-run`, `ss` and `journalctl` and a fake resolver
(`test_lw9_lab02_store_partition.py`); the fake `nft` lists its table in the
JSON shapes of nftables' own `tests/py` fixtures. No test here touches a real
packet filter.
