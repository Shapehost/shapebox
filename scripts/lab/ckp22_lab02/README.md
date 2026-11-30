# lab02 CKP-22 drill payloads

Used only by the [CKP-22 host-stack guard drill](../../../docs/runbooks/ckp22-host-stack-drill.md),
which is **NOT DRILLED**. No payload here has run on any host.

Each payload is sent once through the UUID-pinned QGA runner, as in the
[M3 fresh cycle conventions](../../../docs/runbooks/m3-lab02-fresh-cycle.md#conventions-for-every-phase)
(`compose <out.sh> <payload> KEY=VALUE…`, then `send <evidence-dir> <out.sh>`),
and only while its bytes equal its pin row in the runbook's "Pins of the
CKP-22 payloads" (`scripts/lab/test_ckp22_lab02_pins.py`). While that test has
`AWAITING = True`, the rows are `<pinned at merge>` and nothing is sent.

| File | Kind | Prepend | Runbook step |
| --- | --- | --- | --- |
| `ckp22-observe.sh` | read-only | `NODE=<32 hex>`, `STATE=` (`/var/lib/agents-cloud/service-agent` or `/var/lib/agents-cloud/m5-desktop-runtime/service-agent`), optional `DB=ac_rn_<12 hex>` | A.3, B.3, C.3, F.2–F.4, K.2–K.7 |

`ckp22-observe.sh`:

1. validates every prepended value with a fixed pattern and refuses
   (`refused: …`, exit 2) before anything else runs;
2. checks root, the hostname `agents-cloud-m0-02` and the SMBIOS UUID
   `cb9d447f-5fc1-4e42-9358-4db0d7925d83`, then selects the `ac_rn_` database;
3. reads the guard's inputs as the product does: `/etc/machine-id` (printed
   only as its SHA-256, the `host_id_sha256` of the stack), `/proc/cpuinfo`
   (the CPU identity digest of `internal/hostruntime` `cpuIdentity`, with a
   per-field summary that includes every microcode revision), `uname` (the
   kernel string), the installed smoke profile's Firecracker/jailer pins, the
   pinned files' SHA-256 and mount-point status, and whether each pinned file's
   namespace passes `internal/hostruntime` `trusted` (root-owned, no symlink,
   not group- or other-writable up to `/`), as `ObserveHostStack` requires;
4. recomputes the stack's `Stack.SHA256` and the guard decision of
   `internal/hoststack` `Evaluate` from those inputs and
   `<STATE>/host-stack-baseline.json` (read only if it is a regular file of
   the agent account, closed to others, at most 4096 bytes, with the exact
   fields);
5. reads the node's reported `host_stack` capability, its maintenance state
   and its machines from the CP in one `REPEATABLE READ READ ONLY`
   transaction as the `postgres` OS user, and compares the two decisions
   (`decision.agree`);
6. prints one JSON document with `observation` `complete`, or `refused` with
   the reasons and exit 3 (an unreadable machine ID, CPU identity, smoke
   profile or database, a missing node, or a state directory that is not a
   `0700` directory owned by `61002:61002`). An unsafe or invalid baseline is
   not a refusal: it is an input, and it makes the guard `unverified`.

It writes nothing, opens no socket, and prints no key, ticket, certificate,
plan or profile field other than the two pins and their paths.

## Tests

```bash
/usr/bin/python3 -B -m unittest discover -s scripts/lab -p 'test_ckp22_lab02_*.py'
```

`test_ckp22_lab02_observe.py` runs the payload past the host check on a
relocated temporary root (lab02's identity files, `/etc/machine-id`, a fake
`/proc/cpuinfo` and mountinfo, `/boot`, the smoke profile with two artifact
files, the node state directory and its baseline) with fake `id`, `runuser`
(psql) and `systemctl`, and checks each guard state (unbaselined, sanctioned,
changed by kernel, microcode or host ID, unverified by a replaced or
bind-mounted Firecracker file, an unsafe or invalid baseline), the CP
comparison, the refusals, the bounds, that no secret is printed and that the
tree is unchanged. Its `Stack.SHA256` and `cpuIdentity` vectors are also
checked by the Go tests `internal/hoststack/observer_vector_test.go` and
`internal/hostruntime/cpu_identity_vector_linux_test.go`.
