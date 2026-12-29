# Fresh installation of split node services

This fresh-install workflow passed the [isolated two-service lab](../reports/m1-service-split-2026-11-07.md). Generated units and an accepted plan alone do not prove enrollment or Ready. It installs an unprivileged inventory agent and a separate root helper on a fresh supported host. It does not migrate an existing inventory service.

## Prerequisites and review

Provision the service identity separately before planning: user and primary group `shapebox`, UID and GID 61002, home `/nonexistent`, shell `/usr/sbin/nologin`, and no supplementary groups. Verify both the name and numeric identity are unused before provisioning; do not repurpose a conflicting account. The product checks this identity and does not create or delete it. The isolated test harness creates and removes its own account only after absence checks; that behavior is not the product installer.

Read [preflight requirements](../node-installer-preflight.md), [node enrollment configuration](../node-enrollment-setup.md) and [service separation](../architecture/service-split.md). Prepare the pinned node-agent artifact, protected node configuration, pinned CA files and separate root-private enrollment ticket file. Use clean absolute paths with trusted root-owned ancestors. Select explicit memory/disk thresholds for this host; example values below are lab thresholds, not capacity guidance.

The outer service configuration embeds the existing installer configuration:

```json
{
  "installer": {
    "enable_service": false,
    "data_dir": "/var/lib/shapebox",
    "artifacts": [
      {
        "kind": "node-agent",
        "path": "/opt/shapebox-input/node-agent",
        "sha256": "REPLACE_WITH_VERIFIED_SHA256"
      }
    ],
    "min_memory_bytes": 1073741824,
    "min_disk_bytes": 4294967296,
    "node_config_file": "/etc/shapebox-input/node.json"
  },
  "helper_preflight_file": "/etc/shapebox-input/preflight.json"
}
```

Replace the artifact digest and paths with verified inputs. The helper preflight file is a separately protected file using the existing installer configuration schema. An optional `smoke_profile_file` enables the separately invoked trusted smoke operation; omit it to leave smoke disabled. Configuring a profile does not automatically run smoke or grant Ready.

## Plan, inspect, apply

Run as root with a new output path:

```sh
shapebox node service-plan --config /etc/shapebox-input/services.json --output /etc/shapebox-input/service-plan.json
```

Review the complete plan before applying: observed host and data directory, fixed account, source hashes, both unit texts, proposed paths, credential references and boot enablement. The plan is private mode 0600, exclusive and cannot overwrite an existing file. It contains no ticket contents or ticket hash. Protect the separate ticket source; do not paste it into a plan or report.

The file and standard output contain identical JSON with a final newline. The 16,384-byte limit includes that newline. Plans use two-space indentation when it fits. If indentation would exceed the limit, the installer writes the complete plan as compact JSON. It refuses to create the file if the compact form is too large.

Keep the original bytes for review, upgrade and teardown. Use a separate view for pretty printing. Reformatting changes the file SHA-256 even when the plan digest stays the same. Use the matching release reviewer for compact plans because older reviewers require indentation.

After the operator has reviewed the concrete plan, apply that exact file:

```sh
shapebox node service-apply --plan /etc/shapebox-input/service-plan.json
```

The installer uses `/opt/shapebox-services` for pinned releases and `/etc/shapebox-services` for protected configuration. It installs `shapebox-node.service` and `shapebox-helper.service`, starts helper then agent, and applies the explicit boot-enable policy. `enable_service: false` does not mean “do not start”; it leaves boot enablement disabled.

The data directory remains mode 0700. The installer reserves an empty root-owned host bind target at `/var/lib/shapebox-node` and refuses an existing target, so it cannot hide unrelated data. Only `DATA/service-agent` is owned by UID 61002 and bound into the agent service as `/var/lib/shapebox-node`. Systemd supplies credentials at exact paths under `/run/credentials/shapebox-node.service/`; the general file loader's protection requirements remain unchanged. Optional helper observations are reported separately and cannot promote Ready.

`shapebox-node.service` deliberately omits `RestrictSUIDSGID=` ([INS-42](../security/findings-register.md#ins-42)). systemd enforces that setting with a seccomp filter that fails every `openat2` with `ENOSYS`, because it cannot inspect the mode inside `struct open_how`. The agent opens its lock, journals and state records only with `openat2` beneath `/var/lib/shapebox-node` (SEC-86) and has no fallback, so under the setting it restart-loops (`openat2 /var/lib/shapebox-node/lock: function not implemented`) and `service-apply` reports the node service as not verified active. Do not add the setting back in a drop-in. The rest of the unit still bounds what it guarded against. The agent runs as UID/GID 61002 with an empty capability bounding set, so any set-user-ID or set-group-ID file it makes is for its own IDs, never root's, and `NoNewPrivileges=yes` keeps it from gaining privileges through any set-user-ID executable. Such a file in its state directory or private `/tmp` and `/var/tmp` is unreachable by path to other accounts: the state directory is below the root 0700 data directory, and the private `/tmp` and `/var/tmp` are below a root 0700 directory. It cannot be executed through a descriptor the agent passes out either. The unit sets `NoExecPaths=` for `/` plus the separate mounts `/` alone does not reach (`/var/lib/shapebox-node`, `/tmp`, `/var/tmp`, `/dev/shm`, `/dev/hugepages`, `/dev/mqueue`), which makes every writable mount of the unit `noexec`; a real-systemd test asserts this. `ExecPaths=` covers only the agent's own release binary, which `BindReadOnlyPaths=` keeps read-only. Where SELinux is not in use (Ubuntu's default is AppArmor), systemd also mounts the namespace `nosuid`. `ProtectSystem=strict` alone would leave `/run` writable here, because `ProtectKernelTunables=` and `ProtectControlGroups=` imply `MountAPIVFS=`; the unit therefore also sets `ReadOnlyPaths=/run` ([INS-45](../security/findings-register.md#ins-45)). The agent still connects to the helper socket below `/run/shapebox-helper` and reads its credentials, which a real-systemd test checks. Do not loosen these in a drop-in.

`shapebox-helper.service` and `shapebox-network.service` keep `/run` writable on purpose ([INS-45](../security/findings-register.md#ins-45)). They run as root with every capability and set no file-system sandbox (no `ProtectSystem=`), so there is no read-only file system for `/run` to escape from, and the helper writes below `/run`: its runtime directory `/run/shapebox-helper` with the socket, network namespaces in `/run/netns`, and the locks `/run/shapebox-helper-network.lock` and `/run/shapebox-fleet-identity.lock`. A static test requires `ReadOnlyPaths=/run` in every installed or shipped unit that sets `ProtectSystem=` and flags any of these two that gains a sandbox setting without review.

## Repeat, interruption and ownership

A completed matching installation may replay its recorded result after ownership and integrity checks. Existing foreign units, drop-ins or conflicting paths are rejected. An interrupted intent requires explicit recovery and fails closed; do not delete its journal to force a fresh run. Preserve the journal and inspect owned files and live services before deciding recovery. No automatic migration, rollback or uninstall is provided by this increment.

After apply, verify both services, actual agent UID/GID, enrollment, heartbeat identity and helper observations. Inspect the separately reported state rather than treating a running service as enrollment or readiness proof. Restart and repeat-apply behavior must be checked against the resulting evidence. Production deployment is a separate authorization decision.

The optional smoke profile has also passed [managed-helper lab acceptance](../reports/m1-managed-helper-smoke-2026-11-07.md), including service-stop cleanup and receipt replay after restart. Supply a protected, validated profile and preprovision its reserved cgroup parent as described in [the smoke contract](../architecture/helper-linux-smoke.md). This does not run automatically during installation or qualify Ready.

## Automatic qualification opt-in

Set `auto_qualification:true` and `helper_socket:"/run/shapebox-helper/helper.sock"` in the protected source node config only when supplying a pinned restricted-network smoke profile. The resulting service plan explicitly declares automatic challenged microVM execution. [Configuration, retry and recovery boundaries](../reports/m1-automatic-qualification-2026-11-07.md). Accepted Linux smoke is scoped evidence; the node remains Validating.

## Checkpoint resume-retirement policy (version 2)

To configure version-2 checkpoint resume retirement before the helper's first start, add this optional key to the service-install configuration:

```json
"resume_retirement_policy": {
  "version": 2,
  "historical_helper_sha256": "<installed node-agent sha256>",
  "historical_provenance_sha256": "",
  "historical_helper_path": "/opt/shapebox-services/releases/<installed node-agent sha256>/node-agent",
  "contract": "current-qualified-helper-before-start-v1"
}
```

`service-plan` writes the plan only if all of the following hold:

- the policy is a valid version-2 policy ([contract](../checkpoint-transition-launch.md#current-helper-retirement-prerequisite)); version 1 is refused;
- `historical_helper_sha256` is the pinned node-agent;
- `historical_helper_path` is that agent's content-addressed release path;
- `resource_envelope` is `true` with a `resource_policy`;
- `runtime` has a `qualification_reserve`, and a smoke profile is pinned.

`LoadPlan` and `service-apply` check the same conditions before any host change.

The policy appears in the plan's `config`, in the plan digest and in one added proposed action. The installer writes it unchanged into `helper.json`. After writing the files, it reads the policy back from the installed `helper.json`, before any service starts. It records what it read in `complete.json` and in the apply result under `resume_retirement_policy`.

Replay refuses with explicit recovery required in two cases:

- the receipt's policy differs from the plan's;
- the installed `helper.json` differs from the generated bytes.

Without the key, plan, `helper.json`, unit and receipt bytes are unchanged. Existing installations also keep replaying unchanged. Installation is neither qualification nor retirement admission.
