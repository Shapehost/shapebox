# M0 baseline measurement tools: boot timing and interaction latency

Status: **NOT DRILLED.** Both tools have unit tests on fakes only. Neither
has run on any host, so this page credits no register row and changes no
task status. It supplies the "baseline tooling" that the
[M0/M2/M4 exit-gate audit](../reports/m0-m2-m4-exit-gate-audit-2026-11-30.md),
M0 section (b), lists as missing for M0-11 and INS-18. The
[baseline report](../reports/m0-baseline-and-compatibility-2026-11-17.md#gaps-m0-11-still-needs)
records both measurements as "not measured".

| Tool | Measures | Runs on | Receipt |
|---|---|---|---|
| [`scripts/lab/boot_timing.py`](../../scripts/lab/boot_timing.py) | Jailed boot from VMM launch to each serial mark, in (cold, cached) pairs. Image preparation is timed separately | A pinned lab node, as root | `m0-boot-timing/v1` |
| [`scripts/lab/interaction-latency-client`](../../scripts/lab/interaction-latency-client/main.go) | Terminal keystroke-to-echo latency and desktop pointer-to-frame latency and RFB update traffic through the product's browser routes | Any operator machine that reaches the CP origin | `m0-interaction-latency/v1` |

Where they are used:

- **LW7** (nested baselines on lab02, after LW1): both tools, as nested
  regression reference points ([lab plan, LW7](../lab-evidence-plan.md#group-a-release-n-on-lab02)).
- **LW18** (dedicated hosts): the same tools again. Only those numbers can
  support M0-11 and INS-18 ("Measure on dedicated host").

Neither tool produces a capacity figure or an SLO (D-06 stays open).

## Boot timing (`boot_timing.py`)

### What one run does

1. **Refusals, before any effect.** The tool refuses unless all of these
   hold: Python is not optimized; `--pairs` is 1–100; `lab_identity.require_lab()`
   passes (root plus the exact pinned hostname and SMBIOS UUID); the data root
   `/var/lib/agents-cloud` is XFS with at least 4 GiB free; its `reports/` and
   `runs/` directories exist; the cgroup parent `/sys/fs/cgroup/agents-cloud-m0`
   exists; no other run holds `boot-timing.lock`; Firecracker and the jailer
   match the v1.16.0 pins of `boot_smoke.py`; the profile is valid; and every
   profile input sits on the data mount and matches its SHA-256.
2. **Pairs.** For each pair, one cold sample, then one cached sample.
3. **Each sample:**
   - *Prepare* (timed as `prepare_seconds`, never part of boot): create the
     jail; hard-link the kernel (and initrd); for each drive, either take a fresh
     `cp --reflink=always` clone (`clone`, chowned to 61000, mode 0600) or
     hard-link the pinned file (`shared-ro`, attached read-only); write
     `config.json`; create a network namespace with no devices.
   - *Cold only:* `sync`, then write `3` to `/proc/sys/vm/drop_caches`
     (`drop_seconds`).
   - *Residency:* `fincore` for the kernel, initrd, `shared-ro` drives, clones
     and the Firecracker binary, just before launch. Both residency checks
     require one row per distinct input path, unique fields, nonnegative
     integer byte counts and a file size matching the input. Resident bytes
     may include the whole final page. A malformed reading fails the sample
     and stops the run before a cached boot can inherit an invalid count.
     A cold sample needs every
     kernel, initrd and `shared-ro` input at 0 resident bytes. A cached sample
     needs each of them at least as resident as right after the previous
     (cold) boot reached ready (`resident_after_ready`), and the kernel and
     initrd resident at all. It does not need them fully resident: Firecracker
     loads only an ELF kernel's loadable segments, so the symbol tables of an
     unstripped `vmlinux` are never read. Otherwise `cache_state_verified` is
     false and the sample is **invalid**. It stays in the receipt but is left
     out of the summary.
   - *Launch:* the jailer with the `boot_smoke.py` shape (UID/GID 61000, its
     own network namespace, cgroup v2 child with `memory.max` = guest RAM +
     512 MiB, `cpu.max` = vCPUs × 100 ms per 100 ms, `pids.max=64`). The serial
     console is read through a pipe. The first read that completes each
     mark's literal sets `marks_seconds[name]`, measured from just before
     launch. No trailing newline is required. A partial literal cannot
     satisfy readiness. Marks completed in one read share a timestamp.
     Byte offsets determine their order. Overlapping first matches fail
     the sample. Once the ready mark is seen, `fincore` runs again on the
     kernel, initrd and `shared-ro` drives (`resident_after_ready`) before
     teardown starts.
   - *Ready* is the last mark. The deadline runs from just before launch.
     A timeout or a late mark fails the sample. Missing earlier marks,
     VMM exit before ready, serial capture errors and output over 2 MiB
     also fail it. Check the console through EOF after shutdown. Marks
     seen out of order complete the sample but make it invalid.
   - *Shutdown timing* starts immediately before SIGTERM and ends when
     the child exits within the ten-second wait. Only then is
     `teardown_seconds` recorded. Serial drain and resource cleanup happen
     afterward. A timeout fails the sample without a shutdown measurement.
   - *Cleanup* runs even on failure. The harness sends SIGKILL to a still
     running child and waits up to ten seconds. It checks the pinned cgroup
     leaf and confirms its removal before releasing the namespace and work
     files. A busy leaf or uncertain removal retains those resources. The
     harness only deletes resources whose identities it confirmed. If the
     namespace creation reply was lost, inspect ownership before cleanup.
4. A sample with an exception stops the run and records the error. A
   completed sample with the wrong cache state or out-of-order marks can
   continue to the next sample if cleanup succeeds. Both kinds count as
   invalid and contribute no timing values to the summary.
5. Stop on unverified cleanup. Inspect the receipt before any further run.
   Exit 0 requires all requested samples to be valid and cleanup verified.
   An invalid run exits 1. A refusal exits 2. A refusal before the run
   starts may leave no receipt.

### Profile (version 1)

```json
{"version": 1, "name": "linux-minimal",
 "kernel": {"path": "/var/lib/agents-cloud/artifacts/<kernel>", "sha256": "<64 hex>"},
 "drives": [
   {"id": "root", "path": "/var/lib/agents-cloud/artifacts/<root>.ext4", "sha256": "<64 hex>", "mode": "clone", "root": true},
   {"id": "data", "path": "/var/lib/agents-cloud/artifacts/<data>.ext4", "sha256": "<64 hex>", "mode": "clone"}],
 "boot_args": "console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda rw init=/init",
 "vcpu_count": 1, "mem_size_mib": 256,
 "marks": [["kernel", "Linux version"], ["init", "Run /init"], ["ready", "M0_GUEST_READY"]],
 "deadline_seconds": 60}
```

Use UTF-8 JSON with integer version 1 and only the keys shown above
plus optional `initrd`. Duplicate keys at any depth fail validation.
The receipt hashes the exact profile bytes used to select the inputs.
Every input must be
a root-owned regular file (not a symlink), not group- or world-writable, and
on the data mount. Linked inputs (the kernel, the initrd and `shared-ro`
drives) must be world-readable, because the VMM user reads them in place.
There are 1–4 drives and exactly one root drive, listed first. `boot_args`
is printable ASCII, at most 1,024 characters, and includes `console=ttyS0`.
vCPUs are 1–8, RAM is 128–16,384 MiB, marks are 1–8
`[name, literal]` pairs, and the deadline is 5–600 s (default 60).
Both names and literals must be unique.

The audit asks for three images. Use one profile per image:

| Image | Root drive | Ready mark |
|---|---|---|
| Linux minimal | The `boot_smoke.py` BusyBox root, built once and pinned. This removes the per-run `mkfs` that the existing 100-cycle figure includes | `M0_GUEST_READY` |
| Ubuntu product image | The pinned release N `linux-minimal` image, as `clone` | A literal that the image prints on the serial console once userspace is up (for example a systemd target line). Record the literal and its source in the report |
| Desktop | The pinned `linux-desktop` image, as `clone` | As above. This is boot to a guest-ready line, not to a usable display. Display readiness comes from the latency client below |

Use `shared-ro` only to isolate the page-cache effect of the root image. The
product boots each machine from a fresh reflink clone (`clone`). A clone is a
new inode, so it has no page cache of its own, and a cached product boot only
gains from the kernel, initrd and binaries.

### Receipt (`m0-boot-timing/v1`)

The receipt is written to `/var/lib/agents-cloud/reports/bt-<12 hex>/receipt.json`
and printed on stdout. Keep the receipt and console logs private. Serial
capture writes `<sample-id>.serial.log` beside the receipt. Failure before
capture starts can leave a sample without a log.

- **Run fields** include `run_id`, `pairs_requested`, `passed`,
  `tool_sha256`, `started_at`, `finished_at` and `cleanup_verified`.
  Check `error` for run failures and `cleanup_error` for a problem
  verifying or removing the run directory. Even if every sample cleaned
  up successfully, a remaining run directory fails the run.
- **Host:** hostname, SMBIOS UUID, kernel, the first CPU's vendor, family,
  model, stepping and microcode, `hypervisor_flag`, `MemTotal`, `nested`.
  The two original lab VMs remain nested even if the CPU flags omit
  the hypervisor bit. The tool records `parent_cache_controlled=false`
  because it controls only this node's cache. Use the independent
  [host inventory](lw18-preinstall-inventory.md) to classify hardware.
- **Inputs:** the runtime pins, and the profile (path, SHA-256 and every
  input digest).
- **`samples[]`:** `kind`, `prepare_seconds`, `drop_seconds`, `residency[]`,
  `cache_state_verified`, `resident_after_ready`, `marks_seconds`, `marks_in_order`,
  `teardown_seconds`, `completed`, `valid` and `cleanup_verified`.
  Check `error` and the `cleanup_errors` list when present. Measurements
  for stages the sample never reached can be absent.
- **`summary`:** per kind, the count of valid and invalid samples, and
  count/min/p50/p95/max (nearest rank) of preparation, teardown and each
  mark.
- **`limitations`:** the limits below.

### Limits

- On a nested lab, `drop_caches` empties the node's cache, not the parent's.
  The parent still caches the guest disk, so a nested "cold" sample is cold
  only for the node. The receipt says so (`parent_cache_controlled=false`).
  Real cold figures need dedicated hardware (LW18).
- The cache drop is node-wide: it evicts every process's clean page cache,
  and it is the tool's one effect outside its own jails, namespaces and
  cgroups. Run it on an otherwise idle node.
- Marks are first-seen times of complete serial literals. Console buffering
  in the guest adds an unmeasured delay. The guest kernel's own timestamps
  can be added as a mark literal if the image prints them.
- The tool admits only the two pinned labs. A dedicated host needs a reviewed
  `lab_identity.py` pin first. This change adds no pin: the owner has not
  approved lab03 or a second host.

### Suggested LW7 invocation (nested, after LW1)

```sh
sudo python3 /opt/agents-cloud-lab/harness/boot_timing.py \
  --profile /opt/agents-cloud-lab/harness/profiles/linux-minimal.json --pairs 20
```

Deliver `boot_timing.py` together with `lab_identity.py`. Pin the profile
files in the run's source inventory like every other harness input. Twenty
pairs per image keep the run under about 15 minutes for the minimal image.

## Interaction latency (`interaction-latency-client`)

Build it statically on the builder (`CGO_ENABLED=0 go build -trimpath -o
interaction-latency-client ./scripts/lab/interaction-latency-client`) and run
it on the operator machine that runs the browser fixtures. It reads one JSON
line on stdin, so the password never appears in argv:

```json
{"origin": "https://<cp>", "ca": "/path/ca.pem", "email": "<operator>", "password": "<from the run's secret store>",
 "project": "<id>", "machine": "<id>", "mode": "terminal", "samples": 200, "warmup": 3, "interval_ms": 200}
```

`mode` is `terminal` or `desktop`. Bounds: 1–2,000 samples, 0–100 warmup
samples (default 3), and an interval of 20–10,000 ms (default 200). Only
these keys are accepted. The origin must be `https://host[:port]`, and TLS
1.3 is verified against the given CA.

A failed receipt write returns a nonzero exit code even after successful
measurements. Discard partial output.

**Terminal.** The client creates a terminal session (24×80) and takes a
control ticket. It requires version 1 text replies for the created session
and the agent epoch observed at open, including the final close reply.
The client checks the request digest format only. It cannot reconstruct
the private request behind the browser gateway.
It attaches with `shapebox-terminal-v1`, clears the line
(Ctrl-U), and then for each sample sends one printable byte (`a`–`z`, in
turn) as an `input` frame. It then polls `read` frames back to back until
that byte comes back. The input acknowledgement and echo polls share
a five-second deadline. A separate drain has five seconds to confirm
quiet output. Each read must start within retained output and advance the
cursor by exactly the number of decoded bytes, at most 4096. A missing
offset or a gap ends measurement without counting that read as an echo
or as quiet output. The receipt includes these fields.

- `latency_ns`: from just before the input frame to the read response that
  holds the echo;
- `ack_ns`: the input frame's round trip;
- `polls`, `last_poll_ns`: how many reads it took, and how long the last one
  took. The last read's round trip bounds the resolution, because the
  protocol has no push.

The client clears the line every 40 samples and closes the session at the
end. The shell must echo input.

**Desktop.** The client creates a `control` desktop session, takes a ticket
and attaches with `shapebox-desktop-v1`. It completes RFB 3.8 (None
security inside the authenticated stream, shared ClientInit, Raw encoding
only) without client-side pacing. Before sampling, the initial updates must
cover the entire screen and the stream must then stay quiet for 150 ms.
Both steps share a 30-second settling window. Overlapping rectangles count
each pixel only once. Each sample moves the pointer between two
points 240 px apart on the centre line. The client refuses displays
narrower than 241 pixels because they cannot support that separation. One incremental update request is
always outstanding. A sample requires a nonempty rectangle and complete
pixel data within five seconds of starting the pointer write. The
[deadline tests](../reports/m0-interaction-deadlines-2026-12-14.md)
cover late updates. The receipt includes these fields.

- `latency_ns` measures from just before the PointerEvent to the complete
  four-byte header of the first qualifying FramebufferUpdate. Its type
  byte must be read at or after the start of the pointer write and a
  rectangle must reach within 32 px of the new position. If the client
  read the type byte before the write, the update still counts toward
  traffic even when the remaining header bytes arrive afterward.
- `complete_ns`: when that update's pixels were fully read;
- `updates` counts updates consumed up to and including the pointer hit.
- `rfb_cycle` spans the move, sleep interval and following quiet check.
  `elapsed_ns` uses the client monotonic clock. `updates` counts complete
  framebuffer updates consumed in this cycle, including empty and unrelated
  updates. `update_bytes` includes the four-byte update headers, twelve-byte
  rectangle headers and raw pixels. The client attributes a queued update
  to the cycle that consumes it.

This relies on the VNC server drawing the cursor into the framebuffer, which
it does because the gateway allows no Cursor pseudo-encoding. If the image
does not do that, every sample fails with "no update touched the pointer",
and the run records that. On every exit path the client revokes the desktop session
(`DELETE` on the session), because a session outlives its socket and counts
against the machine's limit of four live sessions until it expires. The result is
`session_revoked`, and a failed revocation fails the run. The receipt's `display` block holds the geometry,
bits per pixel, bytes read and update count.

**Receipt (`m0-interaction-latency/v1`).** Printed on stdout. It holds:
`completed` and `stage`; the origin, project, machine and session id; the Go
version and platform; the request; `samples[]`; and `summary` (count,
min/p50/p90/p99/max in ns, nearest rank, warmup samples excluded). It also
holds `method` and `limitations` text. Desktop receipts now include
`complete_summary` with the same ranks computed independently from
`complete_ns`. Report these alongside the header times in `summary`.
Divide each nanosecond value by 1,000,000 for milliseconds.
Partial summaries cannot establish a baseline. Receipts omit the password,
cookies, the CSRF token, tickets, terminal bytes or pixels. Exit status: 0
when complete, 1 on a failure after configuration, 2 on a configuration
refusal.

**Limits.** Each sample is client-observed over the whole product route:
client network, gateway, node, guest-agent relay and guest. Browser rendering
and display refresh are not included. The network from client to gateway is
not separated, so record where the client ran. The gateway paces the desktop
stream at 2 MiB/s, so large concurrent updates delay the measured frame. Run
desktop samples on an otherwise idle desktop.

### Review saved terminal samples offline

Use the same client build that wrote the receipt. Supply the planned count
of measured samples from the independent run plan. For the 200-sample
example above, use

```sh
./interaction-latency-client --check-terminal-receipt 200 < terminal.json
```

This mode never contacts the gateway. It reads one completed terminal
receipt up to 1 MiB and prints only `count`, `p50_ns`, `p95_ns` and `p99_ns`
using nearest rank without warmups. At 200 samples, p95 and p99 select
the 190th and 198th sorted observations. Exit 2 means invalid arguments.
Exit 1 means the receipt failed review or the output could not be written.
Retain the original receipt privately for investigation.

The [checks](../../scripts/lab/interaction-latency-client/review.go)
require the current method and limitations, the expected count and warmup
sequence, positive acknowledgement and final poll timings within each
five-second sample, consistent summary ranks and enough elapsed time for
all samples and intervals. A backwards wall clock correction can invalidate
this last check even with valid monotonic samples. Echo times plus the sleep
after each sample, including warmups and the last sample, must total less
than the requested one-hour terminal lifetime. The full receipt window
can exceed an hour because it includes login before terminal creation.

Compare the origin, machine, client path, interval and warmup settings
with the run plan separately. Confirm provenance and the captured client
exit status before publishing a baseline. This review cannot authenticate
the receipt, prove echo attribution or establish an owner-approved SLO.

### Review saved desktop samples offline

Use the client that captured the receipt and the planned number of
measured samples. For 200 measurements, run

```sh
./interaction-latency-client --check-desktop-receipt 200 < desktop.json
```

The same input size and exit codes apply as for terminal review.
The output contains two sets of nearest ranks, `header` and `complete`.
Each gives the measured count, p50, p95 and p99 in nanoseconds.
The reviewer excludes warmups from both distributions and checks the
saved summaries against the raw samples. Use the complete time to
describe arrival of the last pixel byte in the update. Browser paint
time and display refresh remain unmeasured.

For a traffic baseline require `rfb_traffic` in the review output. The
reviewer sums the measured cycles and divides each total by the sum of
their durations in seconds. The output includes those totals,
`updates_per_second` and `update_bytes_per_second`. Both rates exclude
setup and warmups. Keep the requested interval, geometry and pixel depth
with the results. Earlier receipts without cycles give latency ranks only.
Mixed receipts fail review.

These rates describe RFB traffic during paced pointer movements. One
update may cover only a few pixels. Browser frame rate requires separate
paint measurements. Network bandwidth requires independent byte counters
covering both directions and transport overhead. The run-wide
`display.bytes_read` includes setup and other server messages and has
no corresponding measurement interval.

Review requires confirmed session revocation, a valid display format,
at least one setup update and enough bytes for a full initial frame
and each pointer hit. Each measured or warmup cycle must fit the Raw
encoding limit of 65,535 rectangles per update. Each rectangle can cover
at most the full display, even when rectangles overlap. The elapsed window must accommodate all pixel
completion times, the intervals and each 150 ms quiet period including
the first and last. That minimum must fit within the 30-minute desktop
session limit. The login may expire earlier. Check the client clock,
server identity and run plan separately. A consistent receipt cannot
prove that the pointer caused an update.

### Optional browser canvas capture

For a separate Chromium measurement, call the
[canvas helper](../../scripts/lab/m0_canvas_fps.mjs) from an operator
Playwright script in the checkout root. Use an already connected desktop
page. Keep the same visible canvas and workload throughout startup, warmup
and sampling. Record the workload, client location, browser version,
headless setting, viewport, display geometry and background activity with
the receipt. Leave pinned acceptance drivers unchanged.

```js
import {measureCanvasFPS} from './scripts/lab/m0_canvas_fps.mjs';

const receipt = await measureCanvasFPS(page, 10000);
console.log(JSON.stringify(receipt));
```

The helper starts a local canvas stream and feeds a detached muted video.
It waits up to ten seconds for a frame. A static desktop may need a
visible change during startup before the first frame arrives. The
helper allows one second of warmup after the first callback, then
samples for the requested 1,000 to 60,000 ms. It stops the track on
completion or error. No pixels leave the page through the helper.
A hidden tab, replaced canvas or interrupted stream invalidates the run.
Use a separate outer timeout for a frozen browser.

The `m0-canvas-capture/v1` receipt reports the difference between the
latest `requestVideoFrameCallback` presented-frame counters at the two
boundaries. Divide `presented_frames` by `elapsed_ms / 1000` for
`capture_fps`. A callback may cover several submitted frames, and
callback delay can shift observations across either boundary. An idle
canvas can give zero. Such a result provides no evidence of an active
workload. Capture adds overhead and can combine changes. This measures
the browser's canvas capture path only. Keep the result separate from
RFB update rates, physical screen refresh, visible paint timing and
guest rendering speed.

## Validation

```sh
python3 -B -m unittest discover -s scripts/lab -p test_boot_timing.py
go test -race -count=1 ./scripts/lab/interaction-latency-client
node --test scripts/lab/m0_canvas_fps_test.mjs
```

The Python tests use a fake jailer, a fake `fincore` (residency comes from a
fake page cache that the fake jailer fills and the cold drop empties), and
fake `cp` and `ip`. The Go tests use a fake echoing shell, a fake RFB server
over `net.Pipe`, and an `httptest` TLS gateway that implements login, session
creation, tickets and both attach protocols.

The [Chromium test](../../scripts/lab/m0_canvas_fps_test.mjs) loads the
vendored noVNC display from local files through Playwright routing with
network access disabled. It exercises synthetic drawing, idle capture
and canvas replacement. This supplies no installed performance baseline.
