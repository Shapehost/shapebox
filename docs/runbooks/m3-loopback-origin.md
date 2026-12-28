# M3 loopback origin and account preparation

Suggested single origin: https://127.0.0.1:18443, subject to fresh port-availability checks on guest, Mac and browser container. Server certificate SAN must contain IP127.0.0.1. TLS stays end-to-end through TCP forwarding; no reverse-proxy headers, public DNS, certificate-ignore switch or Mac trust installation. The guest CP and node agent can use the same guest-loopback origin. Mac native vmctl/Node reach the Mac loopback SSH listener. UID501 Docker gets a private loopback bridge on the SAME port that pipes bytes to host.docker.internal:18443. All HTTP Origin/cookie/WS checks therefore see the identical origin, not host.docker.internal.

## Proven local route

The [sanitized route receipt](../reports/evidence/m3-loopback-route/result.json) records a bounded synthetic test using an ephemeral Mac-loopback TLS server and the existing UID501 image75e9e26c... . Native Node with explicit public CA passed. Container127loopback TCP bridge reached host.docker.internal/Mac127loopback; normal Chromium rejected the untrusted CA, then passed only after importing the public CA to its tmpfs NSS database. After completion, explicit checks confirmed the temporary key directory absent, the Mac listener closed and the named container absent. This establishes local Colima routing, not the guest tunnel, product origin or browser workflow. Initial /var/folders bind failed because Colima does not share it; final proof used a new private directory under the operator tools directory. Do not bind private server/CA keys into the browser.

## Guest forwarding prerequisite (after network cleanup only)

Read-only discovery on 17 November confirmed OpenSSH installed, ssh.socket listening on port22, DHCP192.168.122.45 and no listener on18443. The public host key was captured through UUID-pinned QGA. Direct sshd -t failed because /run/sshd was absent; the socket-activated unit declares that runtime directory. These observations do not prove login, effective forwarding restrictions or a passing SSH configuration check. See [retained discovery evidence](../reports/m3-guest-ssh-discovery-2026-11-17.md). Lab02 access remains QGA-only for this project, with no project guest SSH key installed. Recheck exactUUID, boot, address, host key, configuration and ports after cleanup; do not install or alter sshd during network acceptance.

If guest sshd already exists and a scoped account is approved, use a project-owned nonprivileged forwarding account (suggested ac-m3-forward, /var/lib/agents-cloud-m3-forward) and a NEW task identity on the Mac. Preserve existing users/config. Export the guest public host-key fingerprint via trusted exactUUID QGA and pin it in a task-only known_hosts file; never TOFU/disable checking. Restrict authorization to local TCP forwarding to127.0.0.1:18443, no shell, PTY, agent, X11, userrc or remote forwarding. `restrict` disables forwarding: a key line needs explicit `port-forwarding` plus `permitopen="127.0.0.1:18443"`; server Match rules must also constrain `AllowTcpForwarding local`, `PermitOpen 127.0.0.1:18443`, `PermitListen none`, `PermitTTY no`, `X11Forwarding no`, `AllowAgentForwarding no`, `ForceCommand /usr/bin/false`. Verify support with the installed sshd version, `sshd -t` and effective `sshd -T -C ...` before a scoped reload. Account password/PAM policy must permit key auth without enabling password login. Do not assume command restrictions constrain -N forwarding; test allowed and denied destinations explicitly. If sshd absent, this is a reviewed separate prerequisite, not a reason to expose CP on a broader interface.

Use isolated task SSH configuration for the guest identity rather than ~/.ssh/config wildcard, which would accumulate the shared server IdentityFile. The parent retains its existing identity/config. Example templates (not currently runnable):

```
# task-guest-ssh.conf, mode0600; GUEST_IP is freshly verified
Host m3-lab02-forward
 HostName GUEST_IP
 User ac-m3-forward
 IdentityFile /ABS/PRIVATE/m3-forward-key
 IdentitiesOnly yes
 UserKnownHostsFile /ABS/PRIVATE/m3-guest-known-hosts
 StrictHostKeyChecking yes
 ProxyCommand ssh -W %h:%p root@192.168.50.141
 ExitOnForwardFailure yes
 ServerAliveInterval 15
 ServerAliveCountMax 3
```

Run foreground under an owned local supervisor and retain PID/start/command; no daemonized forgotten tunnel:
`ssh -F /ABS/PRIVATE/task-guest-ssh.conf -N -T -L 127.0.0.1:18443:127.0.0.1:18443 m3-lab02-forward`

No -g or wildcard bind. Guest CP listens127.0.0.1:18443 only. Parent is just the authenticated jump transport; no new parent listener/firewall rule/service. Cleanup closes only the owned local tunnel, removes only the task guest key/account/Match fragment after proving no active owned connections, validates sshd again and preserves receipt fingerprints/commands. Retain persistent CP resources until separate installation cleanup is authorized.

## Persistent CP and secret generation

Prepare a new protected project directory and new CP service identity/database; do not reuse the disposable smoke DB or another app's account. Root should inspect existing PostgreSQL auth before selecting local socket versus loopbackSCRAM. Generate random DB role/database names and password locally via the standard secret mechanism, storing protected0600 files only; creation must use trusted-admin stdin/client parameters without passwords in arguments, shell history or stdout. Database/schema creation is infrastructure setup; auth/project/machine tables must only be managed by normal product migrations/APIs. CP/bootstrap applies embedded checksum-verified migrations. Do not print connection URLs or use SQL row seeding.

Use distinct serverTLS CA/key, node-issuerCA/key and Ed25519 PKCS8 execution signing key; the TLS leaf has IP127.0.0.1 SAN and serverAuth. Only public serverCA goes to Nodeca_file/isolated Chromium NSS. Private files belong to actual CP service user,0600 under0700 directories. Stage keys at deployment time, not now. Skeleton control-plane.json below matches internal/config.Config fields but is intentionally not a live config; files/DB do not exist yet:

```json
{
 "listen":"127.0.0.1:18443",
 "external_origin":"https://127.0.0.1:18443",
 "database_url_file":"/ABS/PRIVATE/database-url",
 "tls_cert_file":"/ABS/PRIVATE/server.crt",
 "tls_key_file":"/ABS/PRIVATE/server.key",
 "node_ca_cert_file":"/ABS/PRIVATE/node-ca.crt",
 "node_ca_key_file":"/ABS/PRIVATE/node-ca.key",
 "execution_signing_key_file":"/ABS/PRIVATE/execution-signing.key",
 "dev_loopback":false
}
```

Start the reviewed CP service with --terminal-relay --desktop-relay --file-stream-relay. Bootstrap once with `vmctl bootstrap --config ABS --token-file NEW_PRIVATE_TOKEN --ttl 15m`. Use the ordinary setup form to redeem its token and create initial admin/project; protect input and don't screenshot/log tokens or passwords. Expiry uses documented same-token renewal only while no admin exists. Log in through normal vmctl --password-stdin with separate private state directories.

## Ordinary-user roles and actual generated IDs

Admin inventories first: `vmctl user admin-users`, `admin-projects`. All commands include exact origin,CA and admin state flags. Provision at least three distinct ordinary sessions plus separate owner identity as needed: operator, viewer, foreign. User-create --request STABLE_KEY --spec-stdin reads0600 {email,password}; choose task-scoped explicit addresses at setup time, do not send email. User-create is one-shot; ambiguous outcome requires inventory/login check, never blindly recreate. IDs come from actual receipts; never fill invented32hex values.

Create target project with a separate enabled owner; assign operator and viewer through `member-set --project ACTUAL_PROJECT_ID --user ACTUAL_USER_ID --spec-stdin` with exact roles. Create the foreign project with its own valid owner and give the foreign user membership there only. Keep an enabled owner on each project; operator/viewer cannot be their only project owner. Verify `session` for all three returns platform_admin=false and exact distinct userIDs; `projects` must show exact operator/viewer roles and no target membership for foreign. Persist each session in its own0700 directory with0600session.json, preserve stable request receipts and do not seed SQL.

Template/artifact/node IDs are also API-generated. Wait for newly built desktop artifacts and qualified installation. Issue the expiring node ticket only when installation is ready, preserve reserved_node_id and bind it to nodeconfig/runtime trust. Use full runtime handoff from docs/runbooks/m3-persistent-workflow-preparation.md (fixed61002serviceidentity, capacities/reserves, reconciliation flags and three relays). Do not convert heartbeat into qualification.

## Browser handoff

Use the [current executor pins](#current-executor-pins) and the UID 501
image with Docker ID
`sha256:5f2150c2ee9f28aff40b0e85a3fa2d9555fd2bccf31677ea69ac947e74011b07`.
Check the image ID in the selected Colima context before staging.
Keep the executor's resource limits and isolation settings. Initialize
NSS in tmpfs before Chromium starts and import only the public CA.
Node separately reads the mode 0600 `ca_file`. Mount selected inputs
read-only at their exact absolute paths. Only the UID 501 work directory
needs write access. Never mount HOME or the Docker socket.

Stage `snapshot_recovery_browser.mjs` with `persistent_workflow_browser.mjs`.
Bind the container bridge only to `127.0.0.1` and forward raw TCP on the
configured port to `host.docker.internal` (port 18443 in the example).
Bound the number of sockets and close them
on adapter exit. Send diagnostics to stderr and reserve stdout for stdio-v1.

The November [100-cycle attempt](../reports/network-hundred-cycle-d03d-failure-2026-11-17.md)
and [subsequent teardown](../reports/retained-d03-installation-teardown-2026-11-17.md)
are historical. The attempt stopped after 12 cycles. For a new window,
confirm the authorized forwarding account, guest IP, host key, effective
SSH restrictions and login. Check the control-plane identity, database
and TLS files, API-issued user, project, template and node IDs, and
desktop build and qualification. Test the wrapper against the deployed
origin before claiming an installed workflow.

Private plan/probe inputs remain in `m3-route-plan-20261117` under the operator tools directory. Config template validation checks field names against `internal/config/config.go` and exact HTTPS origin/listener equality. SSH account restrictions and effective server configuration still require verification on the actual guest; the template is not a tested guest deployment. The later read-only discovery above did not create accounts, databases or actual sessions.


The [prepared runtime package](../reports/m3-browser-trust-preparation-2026-11-17.md#frozen-local-runtime-package-prepared) is bound to source `c6c46dd74bcda147dfb7bf3f66421db4ad0c6db6`, not a moving integration head. Use its exact binary/source manifest pins when staging the proposed configuration; this link grants no delivery or runtime acceptance.


## Staged executor implementation

The lab-only [executor staging tool](../../scripts/lab/m3_browser_executor/README.md)
now supplies the stdio-v1 wrapper, pinned adapter copies, isolated NSS/loopback
entry and a bounded cleanup guardian. It does not create a live configuration or
actual sessions. Stage into a new protected directory and retain its generated
manifest; configure the exact reviewed origin, CA, three profile directories and
workflow work directory. Root must review the wrapper revision and all staged
hashes before use. The original private operator package remains unchanged.

The [synthetic validation receipt](../reports/evidence/m3-browser-executor/result.json)
records actual adapter EOF/refusal, five sequential frames using a synthetic
adapter, exact-wrapper Node/Chromium normal TLS, unsafe CA-mode refusal and
runner-style process-group SIGKILL cleanup. A separate-session guardian owns the
exact random container name/label and is notified by owner-pipe closure, so the
runner's SIGKILL cannot bypass that bounded cleanup. Final container absence is
required for success; Docker failure is uncertainty, not acceptance.

Repository staging replay initially reported a conservative cleanup failure;
the original temporary failure detail was not retained, so no exact cause is
asserted. The guardian now explicitly handles Docker auto-removal winning between
inspect and remove, while still requiring final absence. Controlled tests reject
unrelated removal errors and foreign labels. Failure receipts are retained by
the validation harness for future diagnosis. Final actual-container validation
passed all seven checks; three staging and five guardian tests also passed.
Python compilation, Node syntax checking and diff whitespace checks passed.
Actual product sessions, guest routing, desktop artifacts and M3 acceptance
remain separate unfinished gates.

### Executor pins for the step-3 rerun

Use the [current executor pins](#current-executor-pins) for new drills. Historical PR #435 covered one live desktop attachment per machine (head
`9ddd9295`, merge `8d9d1d77`; adapter `e6c1c60d…`, `stage.py` `10c4c857…`).
Verified from the files at the merge commit and unchanged at `811f3e57` (PR #433
merge).
[Rerun 6](../reports/m3-lab02-step3-rerun6-2026-11-18.md) failed at
`viewer_gateway_refusal`. The control plane allows one live desktop attachment
per machine across every session and mode (`internal/machines/desktop_ticket.go`).
The adapter attached the viewer while the operator's control stream was still
attached, so the viewer's ticket was refused. The fix changes the adapter, the
adapter pin in `stage.py` and the synthetic control plane
(`memory_probe_fake.mjs`), which now enforces the same rule and the product's
ticket and session limits:

- the operator releases control before the viewer attaches;
- the operator attaches control again for `desktop_revocation`;
- an attach that follows a release waits 4 s, because the gateway releases an
  attachment up to ~3 s after the stream closes;
- only a socket the gateway upgraded and dropped before any byte (the untyped
  busy refusal) is retried, once, 5 s later, and only after a release. An upgrade
  rejection, a refused ticket or a refused first attach fails at once;
- a refused ticket stays unconsumed for 30 s and a session holds at most two, so
  a retry that would need a third waits for the older one to expire.

`executor.py`, `guardian.py`, `entry.mjs` and `validate.py` are unchanged, so the
runner's `browser_executor_sha256` stays `88d9aa3e…`. The table below holds the
new adapter and `stage.py` rows. The synthetic control plane is not staged and
has no row: at the merge it is `memory_probe_fake.mjs` `2286bdfd…` (with
`memory_probe.py` `61e458e8…`, unchanged), and `memory_probe.py` exited 0 on this
adapter during review. These are local results only: the real guest has not run
this adapter. Before the next rerun, restage from `8d9d1d77` or later into a new
directory, check these bytes, rerun `validate.py` and run `memory_probe.py`.

Previous pins: desktop control readiness and crash signal, PR #417 (head
`9ea7919c`, merge `78718e18`; adapter `0387f262…`, `stage.py` `6156fa6e…`),
verified from the files at the merge commit and unchanged at `930cfc6a` (PR #415
merge). Rerun 6 ran these pins and failed at `viewer_gateway_refusal`. Step-3 rerun 4 timed out in the adapter's first desktop
check (`desktop_control`, `browser_timeout`) with no error text. The adapter
pressed Alt+F2, typed `xfce4-terminal`, waited a fixed 2 s and typed the control
marker. The desktop image (`build-desktop-rootfs.sh`) does not install
`xfce4-appfinder`, which Xfce's default Alt+F2 binding runs. So that path
probably opened nothing, and its keystrokes reached no window. This change
rewrites only the adapter and its `stage.py` pin. `executor.py`, `guardian.py`,
`entry.mjs` and `validate.py` are unchanged. The adapter now:

- opens a desktop terminal by bounded attempts, one per path: Ctrl+Alt+T
  (`exo-open --launch TerminalEmulator`; `exo-utils` is installed), then the
  default panel's dock Terminal launcher at 1280×800 point (568, 776), then the
  old Alt+F2 launcher, used only if a launcher window appears;
- waits until a new window appears in the noVNC framebuffer and settles, clicks
  inside it, and only then types the marker. A window is a connected changed
  region of at least 8% of a 64×40 grid, compared against an idle baseline
  whose noisy cells (clock, cursor) are masked. There is no fixed wait;
- passes `control_input` only when the dashboard terminal reads back the exact
  marker (fail closed; otherwise it moves to the next path). After all three
  attempts it fails as `desktop_control_unobserved`. Each attempt writes a fresh
  random marker path, so a late write from an earlier attempt cannot satisfy a
  later check. It types desktop lines only while the noVNC canvas has focus. A
  capture-phase key observer fails desktop control at once if any desktop
  keystroke reaches the dashboard terminal, where the shell could write the
  marker itself;
- starts Firefox from that verified desktop terminal as the desktop user. It
  then polls (60 s bound) for the UID 1000 content process with Seccomp mode 2;
- keeps the control stream alive during these waits with the renewal stage's
  update request, because the gateway closes a stream after 60 s without a
  client message;
- races each phase's browser work against a crash signal. A renderer crash, an
  unexpected page close or a browser disconnect fails the phase at once as
  `browser_process_killed`, and the abandoned work cannot reach a later stage.
  Before this change, a renderer killed during `desktop_control` left a
  Playwright call hanging until the probe's outer bound;
- adds to every failure record the step, a sanitized error text of at most 600
  characters with no cookie, ticket or password, a screenshot and, in desktop
  stages, a noVNC framebuffer PNG. Screenshots mask `#preview-ticket` and
  password inputs (the adapter fills neither). Work abandoned after a crash
  cannot write evidence. See
  [diagnostics](#executor-memory-and-the-shared-colima-vm).

The viewer refusal, renewal, revocation and cross-project stages are unchanged.
These are source and local-test results only: the real guest desktop has not
run this adapter. Whether Ctrl+Alt+T or the dock launcher opens a terminal on
the guest is first observed on the next lab run, in the failure record's
`desktop.attempts` or the passing receipt.

Previous pins: executor memory diagnostics, PR #396 (head
`7df174ce`, merge `f5240336`; adapter `8dc5b595…`, `stage.py` `afa2bdc3…`). The second step-3 run (07:21–07:36
UTC on 18 November) failed because the Colima VM's **global** OOM killer killed
the executor's browser. It was not the container's 768 MiB limit, and not an
adapter leak. See [Executor memory and the shared Colima VM](#executor-memory-and-the-shared-colima-vm).
This change rewrites only the adapter (`persistent_workflow_browser.mjs`) and
the adapter pin in `stage.py`. `executor.py` stays `88d9aa3e…`, so the runner's
`browser_executor_sha256` is unchanged. Every other row is as before. The
adapter now:

- refuses a phase before Chromium starts when the VM cannot fund the container,
  or when `/proc/meminfo` cannot be read (fail closed; deletion is never refused);
- fails a phase on any renderer crash or browser disconnect, even when every
  named check already passed;
- writes `<phase>-browser-progress.json` (stage plus memory) so the record
  survives a kill;
- writes the failure record before it closes the browser;
- sends the cross-project upgrade probe with exactly the supplied CA
  (`rejectUnauthorized` explicit, so `NODE_TLS_REJECT_UNAUTHORIZED` cannot disable it).

That probe previously used Playwright's Node-side `context.request`, which does
not trust the private CA. It would have failed every live `cross_project` stage.
The review commit `7df174ce` changed the adapter; the table rows below are the
hashes at merge `f5240336` (unchanged at `e1dbbac3`, the #394 merge).

Previous change: adapter upload-stage fix and signal audit, PR #390 (head
`14b4ecce`, merge `a135272e`). The previous adapter pin
`78f7619e…` (merged through PR #384, head `57f2468c`, merge `5edcf403`) waited
for `Upload committed.` after a browser upload, a text the dashboard shows only
on the Check status path; it failed the first step-3 run and must not be
restaged. The same change binds every machine-row action to the request
generation, and `stage.py`/`validate.py` no longer record the stale private
package commit `c6c46dd7…` in `staging-manifest.json`/`validation.json`; the
pinned hashes and merge commit here are the provenance. Restage from the merged revision with `stage.py`, rerun the staged
`validate.py`, and check these bytes in the staged directory and its
`staging-manifest.json` before the workflow uses it. The runner's version 2
`browser_executor_sha256` is the `executor.py` pin.
The earlier [synthetic validation receipt](../reports/evidence/m3-browser-executor/result.json)
records the previous guardian `a7dbb855…` and is historical only.

| File | SHA-256 |
| --- | --- |
| `scripts/lab/m3_browser_executor/executor.py` | `88d9aa3e6bb465fef1f1d05905a42dcc12e1d556a351819d578dcb52088bcdf3` |
| `scripts/lab/m3_browser_executor/guardian.py` | `a49b122ccb912f8b2a60408c3615907421093d8e281d2c5f06997f44a58c178a` |
| `scripts/lab/m3_browser_executor/entry.mjs` | `4983f4e0ce87535058cd35981baaaa01be12e031d982466ac52598d1920717b9` |
| `scripts/lab/m3_browser_executor/validate.py` | `bfedf6b10550e844c7398c578d5964aae1663f149850543a9ad6702075b0cc1a` |
| `scripts/lab/m3_browser_executor/stage.py` | `10c4c85738175d69365abb7213aa5d8a0dac096375d941cee22c1d310b92098d` (was `6156fa6eb44a4a53e81a874f7fdc2825d10d819f7fd424cfaf74deaaa6592e72`) |
| `scripts/lab/persistent_workflow_browser.mjs` | `e6c1c60da590ebf7fdac3f4e4d6fdbfe4a759d8fc077669fe6cca48241a428ac` (was `0387f2622fcee84661038ad457b427ac872d99d72b62c0972825261aef9b63db`) |
| `scripts/lab/snapshot_recovery_browser.mjs` | `3d51bd4905bc5d7e17cc0806ed2fdd8d959f5f4a02d513f55adb1b90df828441` |

**Use on 18 November:** the previous pins (PR #384: adapter `78f7619e…`,
`stage.py` `cade3449…`, `validate.py` `d6405aae…`, other rows as above) were
restaged and validated (7/7), then used for the
[step-3 run](../reports/m3-lab02-step3-run-2026-11-18.md). That run failed in the
adapter's browser file stage: the adapter waited for `Upload committed.`, but the
dashboard shows `Transfer verified.` after a successful upload. PR #390 fixed the
adapter and replaced those three pins.

**Rerun at 07:21–07:36 UTC on 18 November:** the PR #390 pins (adapter
`f63aaf9a…`, `stage.py` `86a0136b…`, other rows as above) were restaged
from `bc40b917` into a new directory. Every hash matched, the manifest had no
`adapter_source_commit`, and `validate.py` passed 7/7. The single
[rerun](../reports/m3-lab02-step3-rerun-2026-11-18.md) then failed in the
`initial` browser phase. The Colima VM's global OOM killer (not the container's
`--memory 768m` limit) repeatedly killed executor processes, and the container
exited 137 after 392 s, before any browser file stream opened. PR #396 changed
the adapter and `stage.py` pins (`executor.py` unchanged); see
[Executor memory and the shared Colima VM](#executor-memory-and-the-shared-colima-vm).
Restage and revalidate before another run.

**Rerun 3 at 09:27–09:31 UTC on 18 November:** the current pins (adapter
`8dc5b595…`, `stage.py` `afa2bdc3…`, other rows as above) were restaged from
`0e9a482c` into a new directory. Every hash matched and `validate.py` passed 7/7.
The VM gate below was met (about 3.0 GiB available, PSI `full avg10` 0,
`memory_probe.py` exit 0). The single
[rerun 3](../reports/m3-lab02-step3-rerun3-2026-11-18.md) failed in the `initial`
phase at `file_browser` with no memory pressure. The node's mTLS certificate
rotation cancelled every relay while the first browser download's `prepare` was
waiting, and the CP returned `503` after 15 s. The executor pins are not
implicated. Before another run, reviewers decide between a product fix and a
start-after-rotation gate (compare the node's `certificate_expires_at` with the
expected run length; rotation happens 15 minutes before expiry).

**Rerun 4 at 11:02–11:06 UTC on 18 November** used the same executor pins and
the runner pin `cdfef15d…`. They were restaged from `5c7ba1bd` into a new
directory. Every hash matched and `validate.py` passed 7/7. The run was on
release `f0544afa` (#407 is not deployed) and started under the operator rotation
gate, 1 min 52 s after a rotation. The single
[rerun 4](../reports/m3-lab02-step3-rerun4-2026-11-18.md) failed in the
`initial` phase at `desktop_control` (`browser_timeout`). It had no rotation and
no memory pressure. It got past `terminal_persistence` and `file_browser`. The
first `memory_probe.py` run exited 1: a renderer killed during `desktop_control`
left a Playwright call hanging, so no failure record was written. A second run
exited 0. Both findings are recorded in that report for review before another
run. PR #417 addresses both.

### lab02 QGA payload and operator helper pins

The QGA payload rows were merged in PR #415 (head `bac5c82d`, merge
`930cfc6a`) and verified against the files at that merge commit; they are
unchanged since. The operator helper rows were pinned at the merge of PR #420
(head `3a3ebc0a`, merge `994be8a2`), which made the helpers rerun-agnostic, and
verified against the files at that merge commit.

The rerun-gate and persistent-M1 change
([report](../reports/m3-rerun-gates-m1-live-machine-2026-11-18.md)) changes
these files:

- `operator_config.py`, `vm.sh`, `gate-watch.sh`, `rotation-watch.sh` and `run.sh`;
- `operator.conf.example` and the test file.

It also adds `operator/m1_live.py`, `operator/node_revoke.py` and the read-only
payload `observe-revoked.sh`. Those rows were pinned at the merge of PR #426
(head `cabcd0ef`, merge `40619bb8`), after its review fixes, and verified
against that merge. At the time these files stayed unchanged:
`sampler.sh`, every observe payload and both `m1-restart-*` payloads. The
restart payloads needed no change for the live-machine procedure. Each prints
the lab02 `date -u` time just before `systemctl restart`, which is the time
`m1_live.py` needs, and `m1-restart-node.sh` already leaves the helper running
while a VMM runs.

The scripts that rerun 4 sent or ran are committed in
[`scripts/lab/m3_lab02_qga/`](../../scripts/lab/m3_lab02_qga/README.md). Check a
file against this table before any later use; a changed file needs review and a
new pin first. The observe payloads are read-only and run as root on lab02
through the UUID-pinned QGA runner. The two `m1-restart-*` payloads are
mutating (unit restarts only). Each was sent once, in rerun 9's follow-on B on
19 November ([report](../reports/m3-lab02-step3-rerun9-2026-11-19.md)).

The operator helpers below replace the rerun-4 copies, which hard-coded that
run's directories and let `vm.sh` pass any `vmctl user` action. Those bytes
(`vm.sh` `ca6a9b4e…`, `gate-watch.sh` `699b26c3…`, `rotation-watch.sh`
`f9156b07…`, `sampler.sh` `86e0b0ad…`, `run.sh` `83e11e15…`) stay at merge
`930cfc6a` as rerun 4's provenance and must not be used again. The new helpers
take every run-specific path from one validated config file, and `vm.sh`
allows only the read-only actions and the confirmed single-machine `delete`
listed in [the helper README](../../scripts/lab/m3_lab02_qga/README.md).

| File | SHA-256 |
| --- | --- |
| `observe-state.sh` (read-only) | `e53b9aa926738e4a51e1cc8b0b27b59106e4e7f65c5b266355150ab921c2de5c` |
| `observe-settled.sh` (read-only) | `9d8c364b44857c679d716ba22eeca1a662b86969740b69f1702aef32de55926f` |
| `observe-tunnel-closed.sh` (read-only) | `449c3b7fa847b96525ffff86f9ba26d53df74a61817e1ce06691391a85f775bb` |
| `observe-window.sh` (read-only; `SINCE`/`UNTIL` prepended) | `0204a62f256c00944c2d78bba2a23f17346cdbcf13bb8a55075522b3df3c3d1e` |
| `m1-restart-cp.sh` (mutating; sent once, rerun 9 B) | `723440945c2006aa77a3649b8dcec1accd014e69c3431b6c6162ad2a398014cf` |
| `m1-restart-node.sh` (mutating; sent once, rerun 9 B) | `d46d41bca01e448e7120f69ce81c34e7bf42a18ad7f316fd0b69454200c69b35` |
| `observe-revoked.sh` (read-only; `SINCE` and optional `DB` prepended; changed: reports the node agent's stop behaviour, #472) | `387de0ff00fe0afac2d2c6ed37f8513eb49761495c3128a69bf7e96984520d44` |
| `observe-terminal.sh` (read-only; `MACHINE`/`SINCE`/`UNTIL` and optional `DB` prepended; changed: `node_inventory` readiness, qualification times, coalesced-validation comment) | `6f4de6adb06aebf77463a75756d4f9fbe63d41a56d065bf7f92372d3a41877a0` |
| `operator/operator_config.py` (read-only validator; changed) | `93c2f8da87fea7a65998c772c57f841ce0bc8377f9e3a06898275554ad34c356` |
| `operator/vm.sh` (allowlisted `vmctl user`; changed: M1 `create`) | `dfb02c50356934338e8db8338ea056cee7f25801aab381efd98fc3adc5e380a0` |
| `operator/gate-watch.sh` (read-only; changed: memory-headroom gate) | `32129e780cc2fb697bde64b3c0a02396c6dda140f18c1ad062e77923aa1f0ea2` |
| `operator/rotation-watch.sh` (read-only; changed: `rotation.current`/`.last`) | `3b6881fee15f02b41303475ba5e8599ee0c23aff10f8c3ff91fb5ebd46dd4670` |
| `operator/sampler.sh` (read-only) | `b6b39c070afcf2527de76c51434caaf15cb6cad8aa1b591b8a6dce17b58245ba` |
| `operator/run.sh` (one runner invocation; changed: start conditions) | `037478d4fa12692b10577737d9d22c0007dd104106f7ba780952a72cc3fe96f6` |
| `operator/m1_live.py` (follow-on B; new) | `3dd6b742d1e770794c687dda0bef834ab4c9811bc4517d96ccd260d3ab24e2f5` |
| `operator/node_revoke.py` (step C, irreversible; run once, rerun 9 C, node `fb235e48`) | `37e9833738dbcc009a4fb0f0c7f3e961fb5dc82b56eafaec17b620e05a56849c` |
| `operator/operator.conf.example` (template, not executed; changed) | `a41c2ef30d3f9203742b1a91c1fbd6c71d68c0e2e27cbf7f89245b6907fd11b0` |
| `observe-service-cgroups.sh` (read-only; nothing prepended; changed: owned set = the r2 tool's `ownedCgroups`, object store reported separately) | `53d38607395aeda0eba3a4a3b95de58e568edf3444355e45eff9cdfa477c1db0` |
| `scripts/lab/test_m3_lab02_operator_helpers.py` (changed: `observe-revoked.sh` behaviour and `observe-terminal.sh` readiness/qualification tests; G12 R1, #508: the cgroup parity test reads `ownedCgroups` from `spec.go` `Use()`; #1115 uses a simulated watcher clock) | `21ad1c4ad978b2d3e302b331022c2f0880037e2cb8e15fcbf82f5fee690b3bcb` |

The terminal cold-restart diagnosis
([report](../reports/m3-rerun8-terminal-cold-restart-diagnosis-2026-11-19.md))
adds the read-only payload `observe-terminal.sh` and its tests. Its row and the
test file's row were pinned at the merge of PR #444 (head `15a78c3a`, merge
`0ef22cd9`), after its review fixes, and verified against the files at that
merge commit; every other row is unchanged. The replaced test file bytes
(`44c9bd36…`) stay at merge `40619bb8`.

The [fresh-cycle runbook](m3-lab02-fresh-cycle.md) review (PR #452) adds an
optional `DB=ac_m3_<12 hex>` to `observe-terminal.sh`. With the old database kept
by the step-4 teardown (H2 = `keep`), two `ac_m3_` databases exist; the payload
then reads the one named in the fresh installation's `cp-prepare` receipt
(`database.name`). Without `DB` it still requires exactly one. Its row and the
test file's row were pinned at merge `a28fd4d6` of PR #452 (head `917b7760`) and
verified against the files at that merge commit. The bytes sent
once for rerun 8 (`observe-terminal.sh` `3eacb8c4…`, test file `335485db…`) stay
at merge `0ef22cd9` as that observation's provenance.

The teardown cgroup fix ([fresh-cycle B.2r](m3-lab02-fresh-cycle.md#b2r-rerun-after-the-refused-19-november-plan))
adds the read-only payload `observe-service-cgroups.sh` and its tests. It prints,
for the CP, node and helper units, `systemctl show` (`MainPID`, `ControlGroup`,
`ActiveState`, `NRestarts`, `Delegate`), the main process's `/proc/<pid>/cgroup`,
`PPid`/`Uid`/`Gid`, argv, exe path and exe SHA-256, every cgroup in the unit's
tree with its `cgroup.procs` (one identity line per member), every process in a
cgroup the teardown treats as owned, and the three runtime cgroup roots. It reads
no environment, configuration or secret and writes nothing; each list is bounded.
Its row and the test file's row were pinned at merge `fefb1350` of PR #460
(head `f813b25f`, after its review fixes) by the fresh-cycle P-2b pins PR and
verified against the files at that merge commit. The replaced test file bytes (`daea3884…`) stay at merge
`a28fd4d6`.

Those bytes (`observe-service-cgroups.sh` `0c4f5f45…`, test file `144adffc…`)
were sent once, in the B.2r window of 19 November, and stay at merge `85718976`
as that observation's provenance. They must not be sent again. Their owned-process
pattern matched any cgroup naming `agents-cloud`, so it also counted lab02's
pre-existing object store and printed `owned_processes=4`
([report](../reports/m3-lab02-fresh-teardown-2026-11-19.md#object-store-provenance-and-the-corrected-observation)).

The revised payload counts as `owned_processes` only the cgroups of the r2
tool's `ownedCgroups`, each with its subtree. It prints the object store as a
fourth unit section, with its argv and exe SHA-256, and counts every other
`agents-cloud`/`user-999.slice` process as `other_processes`. Both counts stay
complete past the print bounds. It reads each process's cgroup from the `0::`
line, as the tool does. The two rows were pinned at merge `19c343e8` of PR #463
(head `e4ad09fb`, after its review fix) by the fresh-cycle P-2c pins PR, and
verified against the files at that merge commit.

The lab-tooling maintenance after #471 and #472 changes three rows. They were
pinned at merge `f01b9f1d` of PR #476 (head `b2275dbb`, after its review fixes)
by its pins PR, and verified against the files at that merge commit:

- `observe-revoked.sh` now reports which stop behaviour it saw, as
  `node_agent_behaviour=`, and refuses neither: `stopped_on_revocation`
  (releases with #472: the stop line, `revoked.json` `0600` naming the node,
  the unit `inactive` with `NRestarts=0`) or `exited_until_start_limit`
  (earlier releases, such as the 19 November node: exit 1 until the start limit
  leaves the unit `failed`), otherwise `unclassified`. It reads the exit lines
  from `requested_at` (`SINCE` − 35 s) and adds the marker and node-unit lines.
  The heartbeat count, its window and its refusals are unchanged. Because the
  older release's exit line follows any refused control-plane request, its
  label also needs a node-agent binary without the #472 stop line, and the
  control plane's `nodes.revoked_at` (one read-only `SELECT`; optional `DB`
  prepended as for `observe-terminal.sh`) before every exit line and before
  systemd's start-limit line. An operator stop or a crash loop for another
  reason stays `unclassified`. The marker's free-text fields print only as
  printable ASCII without spaces.
- `observe-terminal.sh` reads the NODE row from the `node_inventory` view
  (`inventory_state`, with the raw `stored_state` next to it) and adds a
  QUALIFICATIONS section with the issue, acceptance, validity and retirement
  times. Its metrics comment now describes coalesced validation (#471).
- The test file covers both.

The replaced bytes stay at merge `92e441b4` as provenance: `observe-revoked.sh`
`55d85cab…` (sent once, in rerun 9's step C), `observe-terminal.sh` `b1953f7b…`
(never sent) and the test file `3f3b61d1…`.

The replaced #420 bytes (`operator_config.py` `0c118315…`, `vm.sh` `6a2323b2…`,
`gate-watch.sh` `e5fb4c70…`, `rotation-watch.sh` `88bcf5e0…`, `run.sh`
`076822e7…`, `operator.conf.example` `de1d7288…`, test file `a473348c…`) stay at
merge `6a1076a5` as the rerun-5 provenance and must not be used again.

Guardian lifecycle/ready/cleanup files are isolated in an operator-only directory that is never mounted into the container. The wrapper requires guardian exit0 and exact typed receipt identity; synthetic testing confirmed the container cannot access that directory and a forged cleanup file in its writable phase directory is ignored. The original private wrapper predates this correction and must not be used for live acceptance.

Docker absence parsing accepts only exact recognized missing-container/object messages naming the owned container; inspect may also return its canonical empty JSON array. Filesystem errors, foreign names and extraneous output refuse. A pending-removal response must name the exact container ID from the prior ownership-verified inspection. Socket admission reserves both ends before accepting a connection, preserving the 128-socket cap. The final seven synthetic checks passed on this tightened revision.

#### How to run rerun N with the operator helpers

1. Check every helper above against its pin, in a clean checkout of the
   reviewed revision. Run the helper tests there (they use only fakes and take
   about 3.5 minutes) under the interpreters the helpers use (`/bin/bash` 3.2,
   `/usr/bin/python3` 3.9):
   `/usr/bin/python3 -B -m unittest discover -s scripts/lab -p test_m3_lab02_operator_helpers.py`.
2. Create a **new** `0700` rerun directory (`LOG_DIR`), stage the [executor](#current-executor-pins)
   in a fresh private `STAGE_DIR`, verify the package, run its `validate.py`,
   and write a new `0600` runner config naming `STAGE_DIR/executor.py` and the
   pinned vmctl. Never reuse a directory from an earlier rerun.
3. Copy [`operator.conf.example`](../../scripts/lab/m3_lab02_qga/operator/operator.conf.example)
   into `LOG_DIR` as `operator.conf` (`0600`) and fill in all required keys. For a [dedicated VM](#dedicated-colima-profile) set the optional profile too.
   `WORK_DIR` must not exist yet; `RUNNER_SHA256` is the
   [merged runner pin](#current-runner-pins). The gate and slot
   values are reviewed settings: keep the example's `3 × 60 s` at
   `2048 MiB`, `some avg60 < 1.00`, and the `900 + 900 + 600 s` slot unless the review
   says otherwise. `M1_REQUEST` is new for every rerun, for example
   `m3-rerun6-m1`; `m1_live.py precheck` refuses a name vmctl already holds.
4. Set `C=<absolute path of operator.conf>` and `H=<checkout>/scripts/lab/m3_lab02_qga/operator`.
   Validate it: `/usr/bin/python3 -I $H/operator_config.py --helper run $C`.
   Any `refused:` line stops the run.
5. Sessions and node: `$H/vm.sh $C <role> session`, `$H/vm.sh $C admin nodes`,
   `$H/vm.sh $C admin node-maintenance-plan --node <id>`. Start
   `$H/rotation-watch.sh $C &` and keep it running until the run ends. `run.sh`
   needs its live poll and a rotation it observed.
6. At a rotation (a new line in `LOG_DIR/rotation.log`), start the memory gate:
   `$H/gate-watch.sh $C` (exit 0 = `GATE_READINGS` consecutive passing
   readings). With the defaults, the gate opens about 2 minutes after the
   rotation at the earliest.
7. Run the workflow once: `$H/run.sh $C`, from a shell whose `docker` reaches
   the engine the gate measured (`run.sh` compares `docker info` name and
   MemTotal with the gate pass). It refuses before claiming
   anything in three cases: the gate pass is older than 300 s or names another
   engine, or now is not
   inside the slot (60 s to `START_SLOT_S` after the observed rotation, with
   the expected end at least `ROTATION_MARGIN_S` before the next predicted
   rotation). If it refuses, wait for the next rotation and repeat steps 6–7
   with the same config. Once `run.sh` has started, a second `run.sh` on the
   same config refuses, because `WORK_DIR` and `LOG_DIR/run.started` exist. A
   retry needs a new rerun directory and config.
8. Settle with ordinary product commands only:
   `$H/vm.sh $C operator machines --project <p>`, and if a run machine
   remains, `$H/vm.sh $C operator delete --project <p> --machine <m>
   --request <rerunN-settle-delete-…> --confirm <m>`, then
   `$H/vm.sh $C operator operation --project <p> --operation <o>`.
9. The report records the helper and config hashes (`LOG_DIR/run.pins`, which
   also holds the start decision and the gate pass) next to the QGA payload
   hashes.

**Residual memory risk.** The gate shows headroom at the start only. Another
project can still allocate VM memory during the run; nothing reserves it. The
adapter's own admission check runs unchanged at each phase start
(`768 − current + 256` MiB). It refuses a phase with `host_memory_unavailable`.
The adapter's progress records and the sampler log the VM's `MemAvailable` and
PSI throughout. A run that dies from a global OOM is a **failed run**, never a
pass and never a reason to retry in the same directory. `GATE_MODE=strict` adds
the old container-presence rule (an explicit allowlist) for runs that must
also exclude other workloads.

#### Persistent M1 follow-on B: one live machine across restarts

Only after `run.sh` exited 0 with a complete, cleaned and accepted
`WORK_DIR/result.json`, and with the same `operator.conf`. Every product call
goes through `vm.sh`. Every lab02 call goes through the UUID-pinned QGA
runner, with the payloads pinned above. `M=/usr/bin/python3 -I $H/m1_live.py $C`.
Each step records `LOG_DIR/m1/<step>.json` once, with its own outcome. Stop at
the first `fail`, except that delete and settlement always run.

1. `$M precheck` — the run passed, `M1_PROJECT` has no live machine, and
   `M1_NODE` is ready, drained and holds no retained disk, and vmctl holds no
   request record for `M1_REQUEST-create`/`-delete`. It refuses
   (exit 2, nothing recorded) otherwise.
2. `$M create` — one `vm.sh <M1_ROLE> create` of `M1_TEMPLATE` with
   request `M1_REQUEST-create`. On a vmctl error, nothing is recorded, and the
   same command is an exact idempotent retry (`vm.sh` re-checks the inventory
   unless vmctl's record already holds the server's answer). `$M delete` needs a passed
   create (it deletes the recorded machine ID). If create is recorded as
   `fail`, read the project with `vm.sh … machines` and settle any machine
   with the ordinary confirmed `vm.sh … delete` (step 8 above).
3. `$M running` — the create operation succeeded, and the machine is
   `running` with `runtime_current` on `M1_NODE`. It is the only live machine.
   The snapshot records its identity, generation, assignment and
   `runtime_started_at`.
4. Send `m1-restart-cp.sh` via QGA. Take the `date -u` line printed just
   before `systemctl restart` as `T_CP`. The payload's before and after `vmm`
   lines must show the same VMM PID. Then run
   `$M rediscovered cp --restarted-at T_CP`. It passes only when the control plane shows
   a machine observation and a node heartbeat at or after `T_CP + 1 s` (the
   `date -u` line is truncated and printed before the restart), with an
   unchanged machine ID, node, generation, assignment and runtime start, still
   `running` and current.
5. Send `m1-restart-node.sh` via QGA. With the VMM alive, it prints
   `helper_restart=skipped_live_vmm`. Take its restart time as `T_NODE` and run
   `$M rediscovered node --restarted-at T_NODE`.
6. `$M delete` — the existing confirmed delete of exactly the created
   machine (request `M1_REQUEST-delete`).
7. `$M settled` — the deletion operation succeeded, the machine is `deleted`,
   and the maintenance plan has no machine, `runtime_drained` and 0 retained
   disks. It writes `LOG_DIR/m1/b.result` (`pass` only if every step passed).
   Then send `observe-settled.sh` via QGA: expect `no_vmm`, an unchanged
   `identity.json` node ID and no `reboot-required`.

The report records each record's outcome separately, together with the QGA payload outputs.

#### Persistent M1 step C: node revocation (irreversible; performed once, rerun 9)

Revocation ends node `M1_NODE`'s identity permanently. There is no un-revoke.
A revoked host can only re-enroll with a new ticket and a **new** identity, which
the M3 rules forbid as a way to hide a failed check. It is a separate, explicitly
reviewed step after B, never part of a rerun task by default.

- **Preconditions:**
  - `LOG_DIR/m1/b.result` is `pass` and `settled.json` passed;
  - `observe-settled.sh` showed `no_vmm`;
  - live reads show `M1_PROJECT` with only deleted machines, and `M1_NODE`
    ready with an empty, drained plan and no retained disk;
  - nothing else depends on the node. Step 4 teardown and the M5 work need a
    new installation afterwards.
- **Product command:** the CLI has it. `vmctl user node-revoke --node N --confirm N`
  wraps `POST /v1/nodes/{id}/revoke` (administrator, exact Origin and CSRF), the
  dashboard's Revoke control. It is in release `f0544afa`'s vmctl. The gap
  "Node revocation had no `vmctl` subcommand" is listed as closed in
  [known gaps](../operator/known-gaps.md#closed-since-the-first-draft). The
  pinned helper runs it with the admin profile and the configured connection,
  at most once per rerun:
  `/usr/bin/python3 -I $H/node_revoke.py $C revoke --node N --confirm N --acknowledge-irreversible`.
  It is deliberately **not** in `vm.sh`.
- **Evidence:**
  - `node_revoke.py $C verify` records `revoke-verify.json`: the node reads
    `Revoked`, and over 120 s (four heartbeat intervals) its `last_heartbeat`
    does not advance, so heartbeats are refused;
  - `observe-revoked.sh` via QGA, with `SINCE` = `requested_at` + 35 s (UTC;
    the payload refuses a window shorter than 90 s on lab02's clock, so send it
    at least about 2 minutes after the revoke), shows
    on the host:
    - `heartbeats_accepted_since=0`;
    - no established node relay connection to `:18443`;
    - the same `identity.json` node ID (identity is not recreated);
    - how the agent stopped, as `node_agent_behaviour=`. A release with #472
      (merge `92e441b4`) gives `stopped_on_revocation`: the journal line
      `node revoked by control plane; stopping`, `revoked.json` (`0600`, naming
      the node) in `DATA/service-agent/`, and the node unit `inactive` with
      `NRestarts=0` and no restart loop. Do not use `ExecMainStatus=77` as
      evidence: systemd may report `0` after a successful exit. An earlier
      release, such as the 19 November node, gives `exited_until_start_limit`:
      `node agent failed: control-plane request failed`, exit 1, restarts until
      systemd's `Start request repeated too quickly` leaves the unit `failed`
      (systemd 257 shows `Result=exit-code`). Because that exit line follows
      any refused control-plane request, the label also needs a node-agent
      binary without the #472 stop line and `cp_revoked_at` (the control
      plane's `nodes.revoked_at`) before every such line. When the host holds
      more than one `ac_m3_` database, prepend `DB=` from the `cp-prepare`
      receipt, as for `observe-terminal.sh`. Either label passes when the
      heartbeat evidence holds. `unclassified` is not itself a failure; record
      the printed counts and unit state for review.
  - The control plane refuses the revoked certificate for relays and heartbeats
    (its relay refusal snapshot refreshes within 10 s). The observable proof
    that the certificate is no longer accepted is the frozen `last_heartbeat`
    with `heartbeats_accepted_since=0`, and on a release with #472 the agent's
    stop line, which it logs only after a verified `node_revoked` answer.

Step C was performed once, in rerun 9 on 19 November, against node `fb235e48`
(release `85718976`, before #472). The payload sent then (`55d85cab…`) had no
`node_agent_behaviour=` line; the report records the shape the revised payload
calls `exited_until_start_limit`: exit lines, `Start request repeated too
quickly` at 12:48:42, unit `failed` with `NRestarts=5`
([report](../reports/m3-lab02-step3-rerun9-2026-11-19.md)). There is no
un-revoke; a later step C needs a new installation.

### Runner pin: detached package install

Step-3 run 3's `apt-get install hello=2.10-3build1` exec took 29.8 s against
the fixed 30 s guest-exec bound. The runner now starts the install as one
detached guest `systemd-run` job and polls it with short execs (600 s bound,
exact-version check, no retry). The guest-exec bound itself is unchanged. See
[the detached install](linux-user-workflow.md#executable-persistent-user-acceptance)
for the mechanism and the new `package_install` result fields.

Use the [current runner pins](#current-runner-pins) for new drills. Historical hashes below were verified from the merged revision (PR #409, which includes the review fix that treats only `dpkg-query` exit 1 as absent):

| File | SHA-256 |
| --- | --- |
| `scripts/lab/persistent_user_workflow.py` | `cdfef15d6016f452ea0e27113b826d61448db5e45f247625142b9bdcb41e37c3` (was `7c3f2d0d29cbdd4ac7e3a847b0b27277b58ddb2766ca4589235b9cf1bd61f4f8`) |
| `scripts/lab/test_persistent_user_workflow.py` | `d46aea076cfb81e714065ac4d3093e6ea1e87fcc08bdc601e28f90a0d498f792` |
| Merge commit | `d627f3fbdb46d3eb7338c2e47e7cc16577279f7e` |

The historical runner imported `desktop_fixture.py`
`c827366b8145f9fcc12d8e8649d904e7cf6ee97a175664aef66d8824bb12fa27` and
`file_stream_browser_fixture.py`
`368a643fcaed409dfff6e3bea7e78a039aa8db3b1f83795690abd397995fa2b5`. These
hashes document the earlier run only. For a new run, verify the
[current runner pins](#current-runner-pins) and run the test suite under
the same interpreter that will run the workflow. Preserve previous
receipts with their original hashes.

### Executor memory and the shared Colima VM

The executor container runs in the `default` Colima VM: 4 GiB (3.8 GiB usable),
6 CPUs and **no swap**. Unrelated containers (databases with large tmpfs/shm,
Go builds, test binaries) share that VM. The container's `--memory 768m` caps
the executor, but nothing reserves VM memory for it.

**Failure of 18 November.** The VM kernel journal shows the facts. Each kill of
an executor process, from 07:27:03 to 07:32:10 UTC, was a global OOM
(`constraint=CONSTRAINT_NONE, global_oom`, memcg `ffda8bbe…`):

- renderers at `oom_score_adj` 300, each with only 7–35 MB anon;
- helpers at `oom_score_adj` 200;
- finally node (`MainThread`) at 07:32:10, which matches the Docker `die` with exit 137.

Unrelated postgres and Go `compile` processes were killed in the same minutes.
There was no memcg OOM. Chromium raises its renderers' and helpers'
`oom_score_adj` itself, so they are the VM's first victims whichever container
exhausts the VM. A Docker `--oom-score-adj` cannot prevent that. The adapter
kept its stage only in memory and closed the browser before writing its failure
record, so nothing was recorded.

**Measured executor footprint.** `scripts/lab/m3_browser_executor/memory_probe.py`
runs the real executor, guardian, entry and adapter against a loopback synthetic
control plane that serves the shipped dashboard. It covers all three phases and
every browser stage, with 64 KiB transfers and a 1280×800 raw RFB desktop.
Results:

- Non-reclaimable memory (anon + shmem + kernel) peaked at 383–484 MiB.
- `memory.peak` was 632–723 MiB (666 MiB on the final run); the rest is reclaimable page cache from the
  Chromium image files.
- `memory.events` showed `max`=0 and `oom`=0.
- The memory curve stays flat across phases and during the 41 s desktop
  renewal. Each phase's probe page is closed, and nothing is retained per stage.
- No trace or video is recorded, and screenshots go straight to disk.
- Playwright passes `--disable-dev-shm-usage`, so Chromium's shared memory
  lives in the `/tmp` tmpfs (at most about 95 MB in use, out of 256 MiB).
  The 128 MiB `/dev/shm` stays unused.
- `--disable-gpu` did not reduce the footprint and was not adopted.

**The 768 MiB cap is kept.** The legitimate peak is under it with about 285 MiB
of headroom for non-reclaimable memory, and memcg reclaim absorbs page cache.

In the same tests, a probe run on the busy VM lost three renderers to a global
OOM (`oom`=0, `oom_kill`=3). The adapter recorded that failure within seconds,
classified `browser_process_killed` and naming its stage.

With the desktop readiness change, the probe's synthetic desktop models the
image: no Alt+F2 launcher, a dock launcher and Ctrl+Alt+T. The renderer-kill
scenario now kills a renderer once the phase reaches `desktop_control`. It
requires the failure record within 10 s of the kill. On 18 November that took
0.26–0.29 s. The workflow scenario passed with a non-reclaimable peak of
459.3 MiB, using Ctrl+Alt+T in both running phases with no lost keystroke.

**Before a live step-3 run:**

1. The default VM is shared with other projects. In headroom mode their
   containers are logged. `gate-watch.sh` (above) requires `GATE_READINGS`
   consecutive readings with `MemAvailable` at or above
   `GATE_MEM_FLOOR_MIB`, which is never below 2 GiB. The executor's initial
   admission needed 959 MiB and its probe peak was 470 MiB non-reclaimable;
   the floor adds a margin for other projects growing during the run. Each
   reading also needs PSI `full avg10` 0.00 and `some avg60` below the
   configured bound. Run no builds or tests of your own in Colima during the run.
2. The adapter's own admission still requires `768 − current + 256` MiB at
   each phase start; it is unchanged.
3. Run `python3 scripts/lab/m3_browser_executor/memory_probe.py` on that VM. Expect exit 0.

Exit 2 means the VM decided the outcome: either the adapter's admission refused
the run, or a global OOM killed executor processes. Fix the VM; do not rerun the
lab workflow yet. On 14 December the owner authorized a temporary dedicated
Colima profile when resources permit. Keep the existing context unchanged.
Use the same dedicated engine for every reading, probe and browser phase.
Check the engine identity against the guest hostname and memory total.
Verify cleanup and remove only the temporary profile after testing.

**Diagnostics after any browser failure.** The run directory holds
`<phase>-browser-progress.json`, which is replaced at each stage and every 5 s.
It records the stage, the elapsed time, renderer crashes, the admission
decision, VM `MemAvailable`/PSI and the container's
`memory.current`/`peak`/`max`/`oom`/`oom_kill`.

It also records the current step within a stage (for example
`desktop_terminal_window`) and the crash source.

`<phase>-browser-failure.json` is written before the browser closes and adds
the classification:

- `host_memory_unavailable` — admission refused the phase;
- `browser_process_killed` — a renderer crash, unexpected page close or browser
  disconnect (`crash_source` says which);
- `desktop_control_unobserved` — no launch path produced the exact desktop
  control marker;
- `browser_timeout`;
- `browser_check_failed`.

The record also holds:

- `step`;
- `error`, sanitized and at most 600 characters. Cookie, ticket, token and
  password values and long non-hex tokens are redacted;
- `elapsed_ms` and `recorded_at`;
- `desktop.attempts`, with each launch path's masked-noise fraction, launcher
  and window observations and marker result;
- `screenshot`, the stage page saved as `<phase>-browser-failure.png`;
- in desktop stages, `framebuffer`, the noVNC canvas saved as
  `<phase>-desktop-framebuffer.png`;
- `capture_errors`.

Captures are bounded to 4 s each and skip a crashed or disconnected page.

`oom_kill > 0` with `oom = 0` means the VM, not the container limit, killed the
process. Deletion is never refused for memory.

## Dedicated Colima profile

For an approved temporary VM, use a unique profile and its matching Docker
context. Edit the existing gate settings in place in the private operator
config. The following example uses strict mode.

```text
COLIMA_PROFILE=sbbrw1214
GATE_MODE=strict
GATE_ALLOW_CONTAINERS=
```

Omit `COLIMA_PROFILE` to retain the original Docker selection and default
Colima SSH target. A named profile must use 1–56 lowercase letters, digits
or internal hyphens. The reserved name `default` and an empty value are
refused. These helpers neither create nor delete profiles.

Before the run, verify the VM has the reviewed executor image and the
private paths it needs. For the standalone memory probe and any separate
browser driver, select the same context in that process, for example
`env -u DOCKER_HOST DOCKER_CONTEXT=colima-sbbrw1214 python3 scripts/lab/m3_browser_executor/memory_probe.py`.
Do not switch the global Docker context.

The gate and sampler read the named VM with `colima ssh -p`. The gate
requires the engine name and VM hostname to equal `colima-sbbrw1214`
in this example, with equal memory totals. The run checks the measured
engine before claiming the directory. The runner, executor, guardian and
Docker event collector inherit the selected context. Sampling records
failures after launch without aborting an active workflow. Stop before
launch if the profile or its context is unavailable. Use fresh inputs
and repeat the gate after any profile change.

The current table updates the validator, gate, sampler, runner wrapper,
config example and helper tests for named profiles. Historical helper
bytes remain in their original revisions. The mock tests do not qualify
an installed run.

### Historical executor pins for PR 1123

PR #1123 merged at `c7d17fc83f9d50cd6c2dce5be01371d0ba34d20d`.
Keep these hashes for comparison with the earlier package.

| File | SHA-256 |
| --- | --- |
| `scripts/lab/m3_browser_executor/stage.py` | `e91b1c290b0377f79624f1f537cf98fae0a85fdf9e75fa3d7de5e4ce8160c5d5` |
| `scripts/lab/m3_browser_executor/executor.py` | `88d9aa3e6bb465fef1f1d05905a42dcc12e1d556a351819d578dcb52088bcdf3` |
| `scripts/lab/m3_browser_executor/guardian.py` | `77faf7c5b3852b430f82fbe9673f03ed63fb29a15a035521eaa8f06168709d27` |
| `scripts/lab/m3_browser_executor/entry.mjs` | `4983f4e0ce87535058cd35981baaaa01be12e031d982466ac52598d1920717b9` |
| `scripts/lab/m3_browser_executor/validate.py` | `bfedf6b10550e844c7398c578d5964aae1663f149850543a9ad6702075b0cc1a` |
| `scripts/lab/m3_browser_executor/README.md` | `55a3d8908c6fd2534b07ba6ad05cdde0ad876cb76a88852c797a2619697f7097` |
| `scripts/lab/persistent_workflow_browser.mjs` | `5704e972a6fc96500f4c4270e6a2cdb88a6b5cf553bb4901b6e20ec12a3dca7b` |
| `scripts/lab/snapshot_recovery_browser.mjs` | `f75c5ae94d0bc95f95cd89e853d5180f0e334b2023a168639bceb8c35ec9deab` |
| `scripts/lab/m3_browser_executor/memory_probe.py` | `f1d36bd5aa6306b4a7e685def004a70fb7c025ee7baa225e8caf129c4533fb2b` |
| `scripts/lab/m3_browser_executor/memory_probe_fake.mjs` | `5405a7deb9f7a882da2751f6c6c95ada2f1fcf95a73e2f6d29b8f776dfed0cab` |

### Historical executor pins for PR 1174

PR #1174 merge `667b6e2347c19117119a3347dd42d25f7c3d1917`.

| File | SHA-256 |
| --- | --- |
| `scripts/lab/m3_browser_executor/stage.py` | `e91b1c290b0377f79624f1f537cf98fae0a85fdf9e75fa3d7de5e4ce8160c5d5` |
| `scripts/lab/m3_browser_executor/executor.py` | `2b8dbde3efc1c257afce42518a82467d199c3407b1550deecad1730064918a99` |
| `scripts/lab/m3_browser_executor/guardian.py` | `77faf7c5b3852b430f82fbe9673f03ed63fb29a15a035521eaa8f06168709d27` |
| `scripts/lab/m3_browser_executor/entry.mjs` | `4983f4e0ce87535058cd35981baaaa01be12e031d982466ac52598d1920717b9` |
| `scripts/lab/m3_browser_executor/validate.py` | `bfedf6b10550e844c7398c578d5964aae1663f149850543a9ad6702075b0cc1a` |
| `scripts/lab/m3_browser_executor/README.md` | `55a3d8908c6fd2534b07ba6ad05cdde0ad876cb76a88852c797a2619697f7097` |
| `scripts/lab/persistent_workflow_browser.mjs` | `5704e972a6fc96500f4c4270e6a2cdb88a6b5cf553bb4901b6e20ec12a3dca7b` |
| `scripts/lab/snapshot_recovery_browser.mjs` | `f75c5ae94d0bc95f95cd89e853d5180f0e334b2023a168639bceb8c35ec9deab` |
| `scripts/lab/m3_browser_executor/memory_probe.py` | `a75c10e4945109ea076fb1752b3ef6d0f3f5749a0f1e1c1e31282bb70df0a2d9` |
| `scripts/lab/m3_browser_executor/memory_probe_fake.mjs` | `54613085aa649d66b6c8f22f64467a33aba7aa31b61f6169b18e7479cbdaeffe` |

### Historical executor pins for PR 1188

PR #1188 merge `b955ba9fb7aad05b7f89e3e72fa9395034b72480`. These hashes apply only to the
earlier W1 package.

| File | SHA-256 |
| --- | --- |
| `scripts/lab/m3_browser_executor/stage.py` | `c352724d45197845066471fe8d1cb4a93a5ec5b1e037ef0ec17465d8a6143239` |
| `scripts/lab/m3_browser_executor/executor.py` | `2b8dbde3efc1c257afce42518a82467d199c3407b1550deecad1730064918a99` |
| `scripts/lab/m3_browser_executor/guardian.py` | `77faf7c5b3852b430f82fbe9673f03ed63fb29a15a035521eaa8f06168709d27` |
| `scripts/lab/m3_browser_executor/entry.mjs` | `4983f4e0ce87535058cd35981baaaa01be12e031d982466ac52598d1920717b9` |
| `scripts/lab/m3_browser_executor/validate.py` | `bfedf6b10550e844c7398c578d5964aae1663f149850543a9ad6702075b0cc1a` |
| `scripts/lab/m3_browser_executor/README.md` | `55a3d8908c6fd2534b07ba6ad05cdde0ad876cb76a88852c797a2619697f7097` |
| `scripts/lab/persistent_workflow_browser.mjs` | `f2ff145c7b22cc8683924d1f38866113f1bbb32e29bb5fef86b63b07ae79aae8` |
| `scripts/lab/snapshot_recovery_browser.mjs` | `f75c5ae94d0bc95f95cd89e853d5180f0e334b2023a168639bceb8c35ec9deab` |
| `scripts/lab/m3_browser_executor/memory_probe.py` | `a75c10e4945109ea076fb1752b3ef6d0f3f5749a0f1e1c1e31282bb70df0a2d9` |
| `scripts/lab/m3_browser_executor/memory_probe_fake.mjs` | `3cb89ac21c52a57cfd7992c7d58437fbdf990ffa1a9c81182d9e7bf31d4e68c7` |

Two offline W1 packages matched byte for byte.

| Generated file | SHA-256 |
| --- | --- |
| `config.template.json` | `6e1d2ac12175fa6db46fd7886ba2f5cae37839c224271665477cc5bc883035e1` |
| `staging-manifest.json` | `c7376df032b38763524ee66bb373f3f94ed2f4f3f36514b96e729531529b0114` |

### Current executor pins

> **28 December publication hold.** The synthetic desktop server now
> converts its module URL to a filesystem path before reading dashboard
> assets. The table still records the previous source. Before staging,
> review all ten source files at the new merge, publish their digests
> and verify two fresh offline packages against the reviewed revision.

For the next drill, use these files from PR #1264 merge
`8e128dd4278543c2ade6931c96e0cae32364c23a`. Check all source hashes before staging.
Compare the seven staged files with the manifest, then repeat validation
in a fresh directory. The staging script and memory probe run from source.
These pins establish file identity only. They do not qualify a live session.

Run the [offline review](../../scripts/lab/m3_executor_review.py)
from the clean reviewed checkout. Git must already have the reviewed merge
and source blobs locally. The reviewer disables lazy fetching and refuses
missing history. Check all ten source files before running the staging
script. After staging, repeat
the review against the new package **before** running its validator or
adding any configuration. Use the canonical absolute path for `STAGE_DIR`.
Stop if any command fails.

```sh
merge=8e128dd4278543c2ade6931c96e0cae32364c23a
python3 -IB scripts/lab/m3_executor_review.py --merge "$merge"
python3 -IB scripts/lab/m3_browser_executor/stage.py --output "$STAGE_DIR"
python3 -IB scripts/lab/m3_executor_review.py --merge "$merge" --stage "$STAGE_DIR"
```

The last command requires the seven reviewed payloads, the template and
the manifest in a private directory with no other entries. It checks
the files at review time. Keep the directory private and repeat the
review on each fresh package. The runner publication check and live
drill prerequisites still apply.

| File | SHA-256 |
| --- | --- |
| `scripts/lab/m3_browser_executor/stage.py` | `4a4e66d65e6628e30e493737757fa558ef4d7ae3095cd34de4d24e7fc84cace6` |
| `scripts/lab/m3_browser_executor/executor.py` | `2b8dbde3efc1c257afce42518a82467d199c3407b1550deecad1730064918a99` |
| `scripts/lab/m3_browser_executor/guardian.py` | `77faf7c5b3852b430f82fbe9673f03ed63fb29a15a035521eaa8f06168709d27` |
| `scripts/lab/m3_browser_executor/entry.mjs` | `4983f4e0ce87535058cd35981baaaa01be12e031d982466ac52598d1920717b9` |
| `scripts/lab/m3_browser_executor/validate.py` | `bfedf6b10550e844c7398c578d5964aae1663f149850543a9ad6702075b0cc1a` |
| `scripts/lab/m3_browser_executor/README.md` | `55a3d8908c6fd2534b07ba6ad05cdde0ad876cb76a88852c797a2619697f7097` |
| `scripts/lab/persistent_workflow_browser.mjs` | `f2ff145c7b22cc8683924d1f38866113f1bbb32e29bb5fef86b63b07ae79aae8` |
| `scripts/lab/snapshot_recovery_browser.mjs` | `0a089b59b1710a73b1d3077c11d6e65cbee5974494068d7d947d525a62282ff3` |
| `scripts/lab/m3_browser_executor/memory_probe.py` | `a75c10e4945109ea076fb1752b3ef6d0f3f5749a0f1e1c1e31282bb70df0a2d9` |
| `scripts/lab/m3_browser_executor/memory_probe_fake.mjs` | `3cb89ac21c52a57cfd7992c7d58437fbdf990ffa1a9c81182d9e7bf31d4e68c7` |

Two offline W1 packages matched byte for byte. Check the template and
manifest against these SHA-256 values before creating a live configuration.

| Generated file | SHA-256 |
| --- | --- |
| `config.template.json` | `814ab1d20f40ef32aa093bb39fb060ed840ab63128b91dd359635e7969b87b28` |
| `staging-manifest.json` | `62d19cfc5f39f0d5617fea4ca965d94b99b85b45b0fbdf7283001f38a6bba853` |

### Current runner pins

Source merge `f27da48dd1e256c37c1f8c1171bf81b0ab0068bf` (#1216) includes reconnect
persistence, [guest device placement](linux-user-workflow.md#guest-storage-placement)
and the strict package installation deadline. The #1174 runner did
not perform those checks.

The browser fixture at `27954dc4d7ef900a76881f9b9c3044be4bc59fbc` also
requires positive integer generations. Before staging, fetch main and verify
`git merge-base --is-ancestor 27954dc4d7ef900a76881f9b9c3044be4bc59fbc origin/main`
and `git merge-base --is-ancestor 27954dc4d7ef900a76881f9b9c3044be4bc59fbc HEAD`.
Stop if either check fails.

Before staging, run `python3 -IB scripts/lab/test_m3_runner_pins.py --require-published`
from the reviewed checkout. Stop on any failure. The [offline check](../../scripts/lab/test_m3_runner_pins.py)
compares all six files with the current table and checks the runner
setting in the fresh-cycle runbook. Verify source ancestry separately with
`git merge-base --is-ancestor f27da48dd1e256c37c1f8c1171bf81b0ab0068bf HEAD`. The ordinary unit tests also run while publication is pending
and do not authorize staging.

Set `RUNNER_SHA256` to the first row and match `runner_sha256` in the
result. Check the two direct imports and their two indirect dependencies,
then run `python3 -B -m unittest discover -s
scripts/lab -p test_persistent_user_workflow.py` with the run interpreter.
Use the [current executor table](#current-executor-pins).
Require the [lifecycle and persistence evidence](linux-user-workflow.md#executable-persistent-user-acceptance).

| File | SHA-256 |
| --- | --- |
| `scripts/lab/persistent_user_workflow.py` | `8c7d41bf045426c350b3722d890a921f825d6a31902f3d9748953a35904e438e` |
| `scripts/lab/test_persistent_user_workflow.py` | `e9803cf5e6ecfd4456eb5eea3720dea462afd38a066ef446ef87d15e54d1b7b7` |
| `scripts/lab/desktop_fixture.py` | `c827366b8145f9fcc12d8e8649d904e7cf6ee97a175664aef66d8824bb12fa27` |
| `scripts/lab/file_stream_browser_fixture.py` | `0941c4aa45cf31dae3794253259f30b46baf37ab748da0bea1f55c16aad270fa` |
| `scripts/lab/browser_machine_fixture.py` | `88ac74f66019e2a16b9352c8d4721da0d27eb53a14511f39ea8c5233d4891c95` |
| `scripts/lab/linux_product_fixture.py` | `f35a8a37c95a0e844ca87c2437d2b68edd0e5c9ceaf252108434b894ad6fc0e4` |
