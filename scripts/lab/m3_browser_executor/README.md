# Lab-only M3 browser executor staging

This operator tooling is restricted to the existing Mac UID501/Colima environment; it is not a portable product deployment or an actual M3 acceptance result. It stages the repository scripts/lab adapter/companion bytes admitted by stage.py's SHA256 pins (the original private package used c6c46dd7 bytes; neither stage.py nor validate.py records a source commit, so bind provenance through the runbook's pinned hashes and merge commit), fixed UID501 browser image, owner-bound paths and stdio-v1. No actual origin/session configuration exists yet. `config.template.json` is a template; copy to config.json only after filling reviewed real paths. No invented scope/user/project IDs are required by this wrapper. The workflow runner's separate config carries actual API-generated identities.

Executable: executor.py --serve. Pin executor.py SHA256 in the runner's version2 browser_executor_sha256 field after final review; pin all companion files/config separately in the operator delivery inventory. Set browser_protocol=stdio-v1. No argument overrides, environment-driven mount expansion or broad HOME/Docker-socket mount is supported.

Config must be private0600 beside the executor under private0700 directory, owned by UID501. Exact fixed origin is https://127.0.0.1:PORT; suggested18443 only after guest/Mac/container port checks. Public CA must be0600 under0700; each of three distinct selected profile directories is0700 with0600session.json; work_dir is a distinct0700 directory. Paths must be absolute/canonical, nonoverlapping, without commas/newlines; no symlinks or broad HOME/root mounts. Sessions are mounted readonly; only work_dir is writable. Choose a new empty work_dir matching the workflow runner's --work-dir; the runner must create it before BrowserWorker launches. CA/profile paths and origin from phase requests must exactly match configured mounts before any actual browser API work.

Container setup initializes temporary NSS and imports public CA before Chromium, binds its own127.0.0.1:PORT TCP bridge to fixed host.docker.internal:PORT, then starts actual adapter serve(). Native wrapper stdout is protocol only. Entry bounds bridge sockets128 and connect timeout15s; adapter bounds frames5, frame bytes4096 and lifetime3600s. Wrapper bounds aggregate stdout40KiB/stderr8KiB and lifetime3610s. Image fixes2CPUs/768MiB/128PIDs, readonly root, dropped caps, no-new-privileges, tmpfs and no TTY. Host route and exact guest SSH tunnel must already be independently verified; this wrapper doesn't create either.

Lifecycle: a separate-session guardian creates one random named+labelled container, then writes a ready receipt. Wrapper attaches/starts that exact name. The guardian owns the read end of a pipe whose write end is held only by wrapper, so even runner-style process-group SIGKILL closes ownership. Guardian verifies exact name/random label before forced removal; writes an exclusive0600cleanup receipt under an operator-only control directory beside the staged executor, never mounted into the container and independently checks container absence. It has a3650-second maximum lifetime. Creation timeout is explicitly uncertain/error, never a cleanup success claim. Normal wrapper success requires guardian exit0, exact receipt version/name/reason and typed non-error absence flags. Configured mounts may not intersect the staged executor directory or its ancestors; the browser cannot forge control receipts through its writable phase directory. Guardian survives local worker group death by design; it is bounded and handles only its exact container. An actual Docker daemon outage can prevent proving cleanup; inspect the receipt and do not claim success in that case.

Synthetic validation.json also proves container access to operator control paths is absent and a forged receipt in the writable phase directory is ignored. It covers actual adapter EOF and malformed frame, synthetic-adapter five sequential frames, actual runner-style SIGKILL cleanup and mode rejection before container creation. The fake adapter exists only inside deleted test copies; shipped entry uses BrowserAdapter. These tests do not log in, create machines or qualify the guest. An additional exact-wrapper test passed Node and Chromium normal TLS through this entry bridge/NSS setup against a local ephemeral server, with cleanup verified. Earlier separate m3-route-plan TLS probe covers native Node/Chromium same-origin CA route, with publicCA-only NSS and temporary cleanup. Real origin/session scopes and runtime product flow remain pending.

The local wrapper does not install dependencies. Existing Docker colima context and pinned image must remain available. The original private operator package remains frozen evidence. This repository copy adds reproducible staging without duplicating the existing adapter source.


## Repository staging and verification

Run `python3 scripts/lab/m3_browser_executor/stage.py --output /ABS/PROTECTED/NEW-executor` under an existing owner-only0700 parent. The output must not exist. This copies the two existing scripts/lab adapters only if their reviewed SHA256 pins match, plus the executor, guardian, entry and validation harness. It writes config.template.json and staging-manifest.json, never config.json, keys, users or sessions. Preserve the manifest and review the exact repository revision. Fill actual configuration only after origin, sessions and work directory are known; review/pin config bytes before use.

For bounded local synthetic validation on the supported Mac, run `python3 /ABS/PROTECTED/NEW-executor/validate.py`. This uses the already installed pinned Docker image, never downloads dependencies. It generates temporary test-only CA material and empty synthetic session files under the staged private directory, runs seven checks, removes fixture material and writes validation.json. The positive protocol test substitutes an explicitly fake adapter only in its temporary copy; actual adapter EOF/refusal and actual wrapper Node/Chromium TLS are separate checks. It does not contact a guest or create application accounts/machines. Docker must be healthy; cleanup uncertainty is a failure rather than permission to continue.


Repository checks: `python3 scripts/lab/m3_browser_executor/test_stage.py -q` and `python3 scripts/lab/m3_browser_executor/test_guardian.py -q` cover source-pin admission and narrowly handled auto-removal races with foreign-label/error refusals. Actual Docker replay remains the staged validate.py command above. If a test fails cleanup, validation-failure.json retains the diagnostic receipt before deleting synthetic session/CA fixtures. A creation timeout is an uncertain failure even if the container is later absent.

Absence is never inferred from a generic “No such” substring: only exact Docker missing-container/object diagnostics for the owned name qualify, with no extraneous output (inspect may return its canonical empty array). Pending-removal diagnostics must bind the inspected container ID, or the exact owned random name that Docker 29.x reports instead (seen with server 29.2.1 on 18 November 2026); in both cases absence of both the owned name and the inspected container ID is verified afterwards, and a name that disappears while that ID still exists refuses. Docker 29.x `rm -f` exits 0 for a missing container; that exact diagnostic counts as already gone, not as `removed`. Unrecognized daemon/filesystem errors remain failures.

## Memory probe (opt-in, supported Mac only)

`python3 scripts/lab/m3_browser_executor/memory_probe.py [--output NEW.json]` runs
two scenarios from the repository checkout, not from a staged copy.

- **Workflow.** The real executor, guardian, entry and adapter run all three
  phases against `memory_probe_fake.mjs`, a loopback synthetic control plane
  that serves the shipped dashboard. It passes when there is no cgroup OOM
  event or kill and the non-reclaimable peak (anon + shmem + kernel) stays at or
  below 600 MiB, under the 768 MiB limit. `memory.peak` is reported as well.
- **Renderer kill.** One renderer is SIGKILLed once the initial phase reaches
  `desktop_control`. It passes when the adapter records `browser_process_killed`
  with that stage and an error text within 10 s of the kill, and the guardian
  proves cleanup.

The fake's desktop models the actual image: no Alt+F2 launcher (no
`xfce4-appfinder`), a dock Terminal launcher, Ctrl+Alt+T, and keys lost unless a
terminal window has focus. The adapter's Chromium desktop tests
(`scripts/lab/persistent_workflow_browser_desktop_test.mjs`) reuse it with
slow, absent and unfocused terminals.

The probe creates only its own labelled containers, through the guardian. It
uses a new private directory under HOME and removes it afterwards, and it
contacts no guest.

Exit codes:

- 0 means both scenarios passed.
- 1 means an executor regression.
- 2 means the shared Colima VM lacked memory: the adapter's admission refused
  the run, or the VM's global OOM killer killed executor processes. Free VM
  memory and rerun.

See the runbook section "Executor memory and the shared Colima VM".
