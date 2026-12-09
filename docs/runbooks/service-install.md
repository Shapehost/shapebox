# Fresh installation of split node services

This fresh-install workflow passed the [isolated two-service lab](../reports/m1-service-split-2026-11-07.md). Generated units and an accepted plan alone do not prove enrollment or Ready. It installs an unprivileged inventory agent and a separate root helper on a fresh supported host. It does not migrate an existing inventory service.

## Prerequisites and review

Provision the service identity separately before planning: user and primary group `agents-cloud`, UID and GID 61002, home `/nonexistent`, shell `/usr/sbin/nologin`, and no supplementary groups. Verify both the name and numeric identity are unused before provisioning; do not repurpose a conflicting account. The product checks this identity and does not create or delete it. The isolated test harness creates and removes its own account only after absence checks; that behavior is not the product installer.

Read [preflight requirements](../node-installer-preflight.md), [node enrollment configuration](../node-enrollment-setup.md) and [service separation](../architecture/service-split.md). Prepare the pinned node-agent artifact, protected node configuration, pinned CA files and separate root-private enrollment ticket file. Use clean absolute paths with trusted root-owned ancestors. Select explicit memory/disk thresholds for this host; example values below are lab thresholds, not capacity guidance.

The outer service configuration embeds the existing installer configuration:

```json
{
  "installer": {
    "enable_service": false,
    "data_dir": "/var/lib/agents-cloud",
    "artifacts": [
      {
        "kind": "node-agent",
        "path": "/opt/agents-cloud-input/node-agent",
        "sha256": "REPLACE_WITH_VERIFIED_SHA256"
      }
    ],
    "min_memory_bytes": 1073741824,
    "min_disk_bytes": 4294967296,
    "node_config_file": "/etc/agents-cloud-input/node.json"
  },
  "helper_preflight_file": "/etc/agents-cloud-input/preflight.json"
}
```

Replace the artifact digest and paths with verified inputs. The helper preflight file is a separately protected file using the existing installer configuration schema. An optional `smoke_profile_file` enables the separately invoked trusted smoke operation; omit it to leave smoke disabled. Configuring a profile does not automatically run smoke or grant Ready.

## Plan, inspect, apply

Run as root with a new output path:

```sh
shapebox node service-plan --config /etc/agents-cloud-input/services.json --output /etc/agents-cloud-input/service-plan.json
```

Review the complete plan before applying: observed host and data directory, fixed account, source hashes, both unit texts, proposed paths, credential references and boot enablement. The plan is private mode 0600, exclusive and cannot overwrite an existing file. It contains no ticket contents or ticket hash. Protect the separate ticket source; do not paste it into a plan or report.

After the operator has reviewed the concrete plan, apply that exact file:

```sh
shapebox node service-apply --plan /etc/agents-cloud-input/service-plan.json
```

The installer uses `/opt/agents-cloud-services` for pinned releases and `/etc/agents-cloud-services` for protected configuration. It installs `agents-cloud-node.service` and `agents-cloud-helper.service`, starts helper then agent, and applies the explicit boot-enable policy. `enable_service: false` does not mean “do not start”; it leaves boot enablement disabled.

The data directory remains mode 0700. The installer reserves an empty root-owned host bind target at `/var/lib/agents-cloud-node` and refuses an existing target, so it cannot hide unrelated data. Only `DATA/service-agent` is owned by UID 61002 and bound into the agent service as `/var/lib/agents-cloud-node`. Systemd supplies credentials at exact paths under `/run/credentials/agents-cloud-node.service/`; the general file loader's protection requirements remain unchanged. Optional helper observations are reported separately and cannot promote Ready.

## Repeat, interruption and ownership

A completed matching installation may replay its recorded result after ownership and integrity checks. Existing foreign units, drop-ins or conflicting paths are rejected. An interrupted intent requires explicit recovery and fails closed; do not delete its journal to force a fresh run. Preserve the journal and inspect owned files and live services before deciding recovery. No automatic migration, rollback or uninstall is provided by this increment.

After apply, verify both services, actual agent UID/GID, enrollment, heartbeat identity and helper observations. Inspect the separately reported state rather than treating a running service as enrollment or readiness proof. Restart and repeat-apply behavior must be checked against the resulting evidence. Production deployment is a separate authorization decision.

The optional smoke profile has also passed [managed-helper lab acceptance](../reports/m1-managed-helper-smoke-2026-11-07.md), including service-stop cleanup and receipt replay after restart. Supply a protected, validated profile and preprovision its reserved cgroup parent as described in [the smoke contract](../architecture/helper-linux-smoke.md). This does not run automatically during installation or qualify Ready.

## Automatic qualification opt-in

Set `auto_qualification:true` and `helper_socket:"/run/agents-cloud-helper/helper.sock"` in the protected source node config only when supplying a pinned restricted-network smoke profile. The resulting service plan explicitly declares automatic challenged microVM execution. [Configuration, retry and recovery boundaries](../reports/m1-automatic-qualification-2026-11-07.md). Accepted Linux smoke is scoped evidence; the node remains Validating.

## Checkpoint resume-retirement policy (version 2)

To configure version-2 checkpoint resume retirement before the helper's first start, add this optional key to the service-install configuration:

```json
"resume_retirement_policy": {
  "version": 2,
  "historical_helper_sha256": "<installed node-agent sha256>",
  "historical_provenance_sha256": "",
  "historical_helper_path": "/opt/agents-cloud-services/releases/<installed node-agent sha256>/node-agent",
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
