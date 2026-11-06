# Disk-idle full checkpoint smoke

`checkpoint_smoke.py` is one bounded experiment inside `agents-cloud-m0-01`. It builds on `boot_smoke.py` helpers and the typed Go `lab-runtime` driver. It does not operate on a pre-existing tenant VM, load uploaded snapshots or implement general recovery.

Prerequisites: first-boot harness setup, pinned kernel/runtime/BusyBox inputs, static guest-agent binary, and `/opt/agents-cloud-lab/lab-runtime` built from the current reviewed Go sources. Keep this script, `boot_smoke.py` and `artifacts.json` together. The same exclusive lock prevents overlap with boot smoke runs. Minimum free XFS space is 4 GiB; each runtime uses one vCPU and 256 MiB guest RAM, with 768 MiB VMM memory and 64-process cgroup limits. The source exits before the restore runtime starts.

```sh
python3 /opt/agents-cloud-lab/harness/checkpoint_smoke.py \
  --guest-agent /opt/agents-cloud-lab/guest-agent
```

The experiment:

1. Creates an isolated source jail/namespace with fresh root/data ext4 disks and the guest agent. There is no virtual network interface.
2. Reads guest kernel boot identity and verifies its markers on both disks over vsock, then runs guest sync while disk writes are idle. A separate shell process increments an atomic counter in tmpfs every 100 ms; its PID, kernel process starttime, and counter value are recorded before pause.
3. Uses the Go driver to pause and create full RAM/device state. While paused, reflinks both disks into the same checkpoint generation.
4. Hashes and fsyncs all artifacts, publishes a local manifest with atomic rename, and fsyncs containing directories. The manifest records byte counts, disk order/paths, runtime/kernel/CPU configuration and boot identity.
5. Tests the pre-load integrity gate against eight disposable corrupt copies: a bit flip and truncation of each memory/state/root/data artifact. Every copy must fail length/SHA256 validation; none is loaded by Firecracker. Then terminates and reaps the source, verifies its cgroup is empty, then prepares a different jail/namespace/cgroup. Writable restored disks are clones; memory/state are read-only hardlinks to protected checkpoint files.
6. Loads memory/device state while paused, resumes, opens fresh vsock connections and checks the same kernel boot identity and root/data markers. It verifies memory inode retention and unchanged memory digest. The counter must retain its PID and kernel starttime, never move backwards from the recorded pre-pause value, and advance after restoration within five seconds. This tests continuing process state without introducing disk writes.
7. Stops the restored runtime before releasing its memory backing files. Scoped cleanup runs in reverse order and retains backing files if runtime termination cannot be verified.

Receipts and serial logs go to `/var/lib/agents-cloud/reports/ck-<id>/`; the sanitized manifest is copied there. RAM/device/disk payloads are deleted after normal cleanup, including failed experiments, and are not committed to Git. SIGKILL or machine failure may leave run resources: inspect and reconcile them manually; do not invoke broad cleanup or rerun an ambiguous snapshot. No resource is automatically resumed from a leftover manifest.

This verifies only a same-host, same-stack, disk-idle candidate with a running tmpfs counter. Guest sync plus vCPU pause is **not proof of general in-flight I/O draining**, application consistency or external side-effect safety. No concurrent disk-writer workload, VMM corruption-parser testing, injected transaction failure matrix, guest clock correction, cross-host fencing, authenticated remote durability, retention/GC system or 100-cycle gate is implemented here. Keeping memory file permissions read-only is not confidential computing; the lab administrator remains trusted. A passing result advances M0-07/08 evidence but cannot close them.


## Serial cycle qualification

Run `python3 /opt/agents-cloud-lab/harness/checkpoint_cycles.py --guest-agent /opt/agents-cloud-lab/guest-agent --cycles 100` for up to 100 fresh serial experiments. Reserve the lab for this run: a separate runner lock prevents overlapping cycle runners, while each child takes the existing boot harness lock. Do not run other lab harnesses between cycles.

The first cycle performs all eight corruption negatives; later cycles explicitly skip those repeated negatives. Every cycle must pass checkpoint, process continuity, disk identity, and cleanup checks. The runner stops on the first unexplained failure and never retries. Each child has a 180-second limit followed by up to 20 seconds for SIGTERM cleanup and a final kill/reap bound. A forced kill may retain resources requiring manual reconciliation.

All child reports and per-cycle stdout/stderr remain under `reports/`; the runner atomically fsyncs its receipt after each successful cycle and on failure. It compares namespace, lab-cgroup, and run-directory inventories before/after every cycle, rejects more than 1 GiB filesystem growth (receipts/logs legitimately consume space), and records initial/final available memory, slab and unreclaimable slab bytes. Memory readings are observational and do not establish absence of kernel memory leaks. Runner, harness, helpers, artifact manifest, guest-agent and driver SHA changes before or after any cycle abort the run. Each child also verifies pinned runtime, kernel and BusyBox digests. Phase durations use monotonic wall time; some phases include filesystem preparation or validation, so they are operational timings, not isolated VMM latency benchmarks. A 100-cycle pass is evidence for this exact same-host candidate, not general recovery readiness.

Optional clock qualification: add `--sync-clock` with a guest agent advertising
`clock-sync-v1`. This deliberately sets only the source guest wall clock one hour
behind before checkpoint. After restore, the harness records independent guest
`date` skew, requires the intentional skew to remain visible, then sends current
host time over vsock and requires measured skew within three seconds. Receipts
contain the source acknowledgement, restored pre-correction observation and
post-correction observation. The default cycle profile performs none of these
clock operations. No outer or parent clock is modified.
