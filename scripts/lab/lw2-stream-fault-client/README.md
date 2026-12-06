# LW2 stream fault drivers: B1, L3, U1, J2

Drivers for four cases of the
[installed M3 fault matrix](../../../docs/runbooks/m3-installed-fault-matrix.md).
**Not drilled.** Nothing here has run against lab02 or any installed host; the
tests ran on a fake tree and a fake gateway only. Use only the bytes pinned in
the runbook's "Pins of the B1, L3, U1 and J2 drivers" section
(`scripts/lab/test_lw2_stream_fault_pins.py`).

Two parts, both run on the Mac as the operator, through the window's owned
tunnel (`--origin https://127.0.0.1:18443`):

- `scripts/lab/lw2_stream_faults.py` (Python 3.9, standard library): the
  driver. One run is one case, one shot. It validates its environment, reserves
  the run, injects once, observes and writes a receipt.
- `scripts/lab/lw2-stream-fault-client/` (Go): the stream client the driver
  calls. It reads the CLI profile's `session.json` and keeps cookies, CSRF
  tokens, tickets, writer leases and terminal bytes in memory. It prints only
  stage names, identities, sequences, close codes and typed error codes.

Build the client at LW1 from the reviewed merge, like `vmctl-darwin`: darwin
Go 1.27.3, `CGO_ENABLED=0 go build -trimpath -buildvcs=false -o <dir>/lw2-stream-fault-client ./scripts/lab/lw2-stream-fault-client`
twice, byte-identical. Its SHA-256 is `CLIENT_SHA256`; record it in the window
report.

## Environment

Every value is required and matched against a fixed pattern; anything else is
`refused: <name>`, exit 2, with nothing done.

| Variable | All cases |
| --- | --- |
| `CASE` | `B1`, `L3`, `U1` or `J2` |
| `RUN` | `[a-z0-9][a-z0-9-]{7,62}`, new per run |
| `LAB_CONFIRM` | `--lab-confirm=<CASE>:<MACHINE>:<RUN>`; for B1 `--lab-confirm=B1:<CONTAINER>:<MACHINE>:<RUN>` |
| `ORIGIN` | `https://127.0.0.1:<port>` |
| `CA_FILE` | the public CA, `0600` |
| `STATE_DIR` | the operator's CLI state directory, `0700` |
| `PROJECT`, `MACHINE` | 32 hex; the fixture machine of this case |
| `CLIENT`, `CLIENT_SHA256` | the built client and its pin |
| `EVIDENCE` | `$TOOLS/lw2-fault-matrix-$DAY/<case>`, `0700` |

| Variable | L3, U1, J2 | B1 |
| --- | --- | --- |
| `GUEST_BOOT_ID` | the fixture guest's boot ID (read before the window) | refused |
| `VMCTL`, `VMCTL_SHA256` | the window's `vmctl-darwin` and its pin | refused |
| `DOCKER` | refused | the executor's Docker CLI |
| `CONTAINER` | refused | the running executor container, `ac-m3-executor-<32 hex>` |
| `WORK_DIR` | refused | the workflow runner's `--work-dir` (`0700`) |
| `PHASE` | refused | `initial` or `cold_restart` (the adapter's phase names, `scripts/lab/persistent_workflow_browser.mjs:22`) |

`<EVIDENCE>/<CASE>-<RUN>.started` is created with `O_EXCL` before the first
network call; a second run with the same `RUN` is refused. The receipt
`<EVIDENCE>/<CASE>-<RUN>.json` (`0600`, `O_EXCL`) is written at the end,
whatever happened, and printed.

Exit: 0 pass; 1 an observation differs from the expected row (a stop
condition: record, do not rerun); 2 refused, nothing done; 3 not run, a
precondition failed before the injection; 4 error during or after the
injection, outcome uncertain (record, never retry).

## Cases

| Case | Fixture | Injection (once) | Pass |
| --- | --- | --- | --- |
| **B1** | a dedicated W1 run on a new config (it fails by design); start the driver when the runner reaches `browser_initial` | waits up to 30 min for the adapter's progress stage `desktop_renewal` (the open control stream); requires that phase's runner request (`<WORK_DIR>/<PHASE>-browser-request.json`) to name `PROJECT` and `MACHINE` with the receipt nonce the progress file reports, exactly one executor container (the named one) and exactly one Chromium main process in it; `SIGKILL` to that process, checked by PID and start time | the kill landed; a probe on the operator profile (its own `view` desktop session, revoked at the end) attaches every 16 s for 180 s; every refusal before the first admitted attach is 4409 `attachment_busy`; one attach is admitted. The receipt records `release_path`: `after_busy` (the lease or release took ≥ 1 attempt) or `immediate` |
| **L3** | a running fixture machine | the client creates a terminal, proves the shell, sends one input (`printf x >> /tmp/lw2-l3-<random>`) and never reads its reply; the driver `SIGKILL`s the client 3 s later | a fresh ticket reattaches the same terminal and epoch with `next_sequence` one past the pending one (the input ran and only its reply was lost; the pending one itself fails the case: no lost response); the exact same frame, sent once, is answered `running`; the marker holds exactly 1 byte; the terminal closes 4000 `session_ended` |
| **U1** | a running fixture machine | the shell is replaced by `stty raw -echo && exec sleep 900`; 4 KiB inert input frames are sent until the guest's PTY write cannot complete within its 1 s bound (`internal/guestprotocol/pty_linux.go:266-322`) | that frame is answered `unknown` / `outcome_unknown` and the stream closes 4422 `session_unavailable`; a reattach shows the same session and epoch, `running`, with that sequence consumed; the exact same frame is answered `unknown` again (never rewritten); the terminal then closes 4000 |
| **J2** | a **new** fixture machine, deleted after the case | a 64 KiB PUT is staged to `prepared` (no Commit); one guest exec writes `commit.json` = `{"command":` (truncated JSON, root, `0600`, noclobber) into that transfer's journal, refusing unless the journal holds exactly this prepared PUT and no other transfer; then Commit once | recovery ([BRW-80](../../../docs/security/findings-register.md#brw-80)): Commit is an HTTP refusal with a typed code; the transfer does not read `committed`; the target file is absent in `/data/workspace`; the truncated record has left the journal (the four prepared records remain) and `/data/.agents-cloud-file-stream-quarantine/<transfer>` holds exactly `torn_record.commit.json.<16 hex>` and its `.json` evidence (names only are read); Release answers `released`; a second 4 KiB PUT on the same machine stages, commits (`committed` receipt) and its file is present |

The engine quarantines a provably truncated record and marks its transfer
release-only, so the machine takes new transfers again without deletion. The
fixture machine is still deleted in the teardown, as for any fault fixture.

Before and after L3, U1 and J2 the driver reads the guest boot ID through one
`vmctl user exec` (`/bin/cat /proc/sys/kernel/random/boot_id`); a mismatch
before is `not_run`, a change after is a stop condition.

## Tests

```bash
/usr/bin/python3 -I -B scripts/lab/test_lw2_stream_faults.py
/usr/bin/python3 -I -B scripts/lab/test_lw2_stream_fault_pins.py
go test -race -count=1 ./scripts/lab/lw2-stream-fault-client
```

The Python tests use fake `vmctl`, client and `docker` executables. The guest
and container shell bodies run for real only on Linux (GNU `stat`, `/proc`),
against a relocated `/data` tree (as root) and owned fake `chrome` processes.
The Go tests run the client against a fake TLS gateway that models the
terminal relay, the guest PTY's sequence and exact-retry rules, 4409, 4422 and
4000 closes, and desktop attach refusals.
