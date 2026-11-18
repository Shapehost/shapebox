# M3 persistent workflow preparation gap map

Source review at integration `c08bf48b` found no demonstrated runner defect in
`persistent_user_workflow.py` or its bundled browser adapter. This is a preparation
map, not installed acceptance. The original M3 exit requires software installation,
desktop reconnect, cold-start file persistence and another project's attach/ticket
denial; the full [workflow runbook](linux-user-workflow.md) remains authoritative.

| Required input | Current evidence and next action |
| --- | --- |
| Persistent installation | The current Linux network runner uses a disposable service-split installation. Complete its network gates and cleanup first. Plan a distinct persistent installation with dedicated database/state/trust and the fixed, available service identity; never repurpose an uncertain smoke installation or retained lab01 installation. |
| Desktop artifacts | Lab02's `candidate-YtRcg9uJ` is the minimal Linux candidate, not a desktop image. Locate retained desktop candidates read-only before building. Historical successful image `candidate-PLvTL2ch` is a discovery lead, not evidence that its embedded guest agent matches the next selected release. |
| Capacity and storage | Observe the selected node's available CPU, RAM, data mount and free space. Desktop example shape is 2 vCPU, 2048 MiB RAM +512 MiB overhead, 6144 MiB disk and 6144 MiB snapshot budget; qualification and system headroom are additional. Do not infer persistent capacity from a successful disposable run. |
| HTTPS and browser trust | Choose an explicit isolated origin and routing. CLI/Node preflight require a private mode0600 CA file; Chromium must independently trust the origin. A private CA with explicit routing is possible, but must be configured and verified. No HTTP fallback or certificate-ignore option is accepted. No public domain is assumed. |
| Identities | Obtain three distinct non-admin sessions through ordinary APIs: exact `operator` and `viewer` roles on the target project; `foreign` user belongs to a distinct project and not the target. Keep a separate owner on each project. Bootstrap owner credentials alone do not satisfy these exact roles. |
| Product transports | Persistent control plane must enable `--terminal-relay --desktop-relay --file-stream-relay`; installed helper/profile/artifact policy and accepted qualification must match the desktop artifacts and shape. Heartbeat or approved policy alone does not establish Ready. |
| Operator tools | Pin reviewed vmctl and executable `persistent_workflow_browser.mjs` hashes. Install/review Node, Playwright and Chromium dependencies separately. `AGENTS_CLOUD_PLAYWRIGHT_MODULE` may select an absolute installed module entry point; the runner does not install dependencies. |
| Package input | Select an initially absent package and exact version available from the desktop image's configured trusted APT sources. Installation runs once as a detached guest `systemd-run` job polled with short execs (600 s bound; see [the workflow runbook](linux-user-workflow.md#executable-persistent-user-acceptance)), so no single exec has to fit the 30-second guest-exec bound. It must actually succeed with an exact version match; no source update or automatic retry is performed. |

## First: root-operated read-only artifact discovery

Resolve the retained VM through the configured parent and verify its UUID before
any guest query:

```sh
ssh root@192.168.50.141 'virsh domuuid agents-cloud-m0-01'
# Must equal 7d884427-4524-4109-a73b-fc847229a72d.
```

Use a UUID-pinned read-only QGA invocation for that exact VM to run the following
payload. The existing lab02 upload/execution wrapper is pinned to a different UUID
and must not be repurposed by changing a VM name alone. Do not start services,
mount disks, run builders, change ownership or remove files in retained lab01.

```sh
hostname
cat /sys/class/dmi/id/product_uuid
find /var/lib/agents-cloud/desktop-images -mindepth 2 -maxdepth 2 \
  -type f \( -name build-manifest.json -o -name SHA256SUMS \) -print
```

Read only the selected manifests and checksum lists. Then hash the exact immutable
root/data/guest-agent files named by the selected candidate; compare the embedded
agent, desktop inputs and profile against the chosen next source/release. The
[historical desktop report](../reports/m3-desktop-integration-2026-11-14.md#corrected-image-r5-and-runtime-attempt-7)
records `candidate-PLvTL2ch` root
`ca85d2c41f4ad7b831c82cfd417b04b6ae315f6d4301b76041e71b4a860fa1cc`
and guest agent
`730cd3919c6d5eb185a69a12e4343b9031f52cf2b1ddb22a101c58b78d6d72bc`.
These historical pins are comparison inputs, not current qualification or license
to execute the retained VM's installation.

If reuse is incompatible, deliver reviewed `build-desktop-rootfs.sh`, its
`normalize-linux-ext4.py` dependency and a static amd64 guest agent to the selected
isolated build target, then use `build-desktop-rootfs.sh /ABS/STATIC_GUEST_AGENT`.
Its fresh candidate admission requires at least 12 GiB free data and 4 GiB
available RAM. Build admission is separate from persistent runtime capacity and
qualification. The builder uses pinned online snapshot inputs; the minimal Linux
builder's cache support must not be assumed to exist in this desktop builder.

The [2026-11-17 candidate provenance review](../reports/desktop-candidate-provenance-2026-11-17.md) confirms PL embeds an older agent and predates the enabled guest file-stream service. Preserve it as historical evidence; build a fresh candidate with the final reviewed release and qualify that combination. Saved desktop package archives currently have no supported cache-import path.

## Then: prepare the persistent installation and exact runner inputs

Use the corrected desktop builder that retains authenticated APT indexes; the
previously staged c6c46dd7 builder deletes them and cannot support the runner's
absent-package installation without a refresh. Preserve the frozen runtime
package, but pin and deliver the corrected builder separately before image
construction. See [the prerequisite correction and validation limits](../reports/desktop-apt-index-retention-2026-11-17.md).

1. Select verified release/development binaries and record their provenance.
   Establish the dedicated PostgreSQL secret, TLS configuration and node issuer
   using [control-plane setup](../control-plane-local-setup.md) and
   [node enrollment](../node-enrollment-setup.md). Keep the node CA private key off
   nodes. Retain installation configuration; do not seed machine or member rows.
2. Provision the required `agents-cloud` UID/GID61002 (non-login, `/nonexistent`
   home, no supplementary groups), protected service/profile inputs, selected
   storage/network resources and a short-lived ticket. Run `vmctl node service-plan
   --config /ABS/services.json --output /ABS/service-plan.json`, review its exact
   target, then `vmctl node service-apply --plan /ABS/service-plan.json` following
   [service installation](service-install.md). Verify identity and qualification;
   an existing journal or owned path is not permission to overwrite it.
3. Populate `examples/linux-onboarding/{artifact-policy,desktop-template,node-capacity,project-quota}.json`
   with observed pins, returned policy ID and fitting budgets. Use the documented
   `artifact-policy-register`, `node-capacity-set`, `project-quota-set` and
   `template-register` commands. Confirm template discovery for the ordinary user.
4. Use `user-create`, `project-create` and `member-set` from
   [project/member provisioning](project-membership.md). Log in each actual user
   through `vmctl user login` with protected password input and separate mode0700
   state directories. Verify returned IDs and roles, not just saved session files.
5. Prepare the complete mode0600 runner config from the existing runbook, with
   `version:2`, `browser_protocol:"stdio-v1"`, trusted HTTPS origin/CA, exact tool
   hashes, three profile state directories/user IDs, real project/template IDs,
   exact package/version and deadline. Session files must be mode0600. Do not put
   credentials in this document or Git. Ensure both Chromium and Node trust work.
6. Execute once with a new owner-private output directory:

   ```sh
   python3 scripts/lab/persistent_user_workflow.py \
     --config /ABS/PRIVATE/workflow.json --work-dir /ABS/PRIVATE/new-workflow-run
   ```

The runner retains a failed/uncertain machine and request journals. Resolve the
same request before any replacement run. A passing runner records normal API
Delete and browser closure; complete milestone evidence still requires separate
typed host resource/reservation/network cleanup and control-plane/node restart
rediscovery. No host, domain, capacity, credential or artifact availability is
asserted by this source review, and no remote actions were performed.

## Runtime configuration handoff after network cleanup

The service installer has fixed units, configuration and bind paths. “Distinct”
means a reviewed fresh installation after the prior installation's proven cleanup;
it does not mean running a second helper beside it with an invented UID. Refuse
foreign or uncertain `/etc/agents-cloud-services`, `/opt/agents-cloud-services`,
`/var/lib/agents-cloud-node`, service units and installation journals. Preserve
uncertain evidence and use the existing recovery procedure before proceeding.

Prepare these inputs in a new protected staging directory; paths below are
placeholders, not a preapproved lab02 configuration:

1. The TLS control-plane configuration also needs `node_ca_cert_file`,
   `node_ca_key_file` and `execution_signing_key_file`. The latter is a distinct
   protected Ed25519 PKCS8 PEM private key; do not reuse the TLS or node issuer key.
   Create it with `vmctl execution-key-init --key-file ABS_PATH` ([install](../operator/install.md#execution-signing-key)).
   Keep it on the control-plane side. Start the persistent process with the three
   relay flags above. Establish/reuse the intended administrator session through
   ordinary bootstrap/login; do not run a second bootstrap against an existing
   installation to manufacture users.
2. Issue the node ticket only when the staged installation is ready:

   ```sh
   vmctl user enrollment-ticket --pool lab --request persistent-desktop-enroll-v1 \
     --output /ABS/PRIVATE/new-node-ticket --ttl-seconds 600
   ```

   Supply the existing administrator connection/profile flags as documented in
   the workflow runbook. Retain the receipt's `reserved_node_id`; the secret is
   written only to the protected output. A replay preserves the reservation but
   does not return the secret again.
3. Bind that reservation in both `node.json`'s `expected_node_id` and the runtime
   trust document's `node_id`. The trust document's `public_key` is the signing
   key's 32-byte public key encoded as canonical unpadded base64url. It is not the
   PEM text, DER wrapper or a hash. Follow [runtime installation](../runtime-installation.md).
   In addition to the normal server/trust/ticket/state paths, use these node
   settings for this workflow:

   ```json
   {
     "helper_socket": "/run/agents-cloud-helper/helper.sock",
     "auto_qualification": true,
     "runtime_reconciliation": true,
     "lifecycle_reconciliation": true,
     "exec_reconciliation": true,
     "file_reconciliation": true,
     "terminal_relay": true,
     "desktop_relay": true,
     "file_stream_relay": true
   }
   ```

   This is an overlay, not a standalone configuration. Service apply rewrites
   protected credential paths and binds persistent node state; do not start a
   separate enrollment process against that state.
4. Extend the service-install configuration with `smoke_profile_file` and
   `runtime.trust_file`, plus `runtime.capacity` fields `uid_base`, `gid_base`,
   `vcpus`, `memory_mib`, `disk_mib`. Allocate unused guest identity ranges; these
   are distinct from service UID61002. Because automatic qualification is enabled,
   also supply `runtime.qualification_reserve` with `vcpus`, `memory_mib` and
   `disk_mib`. Use the verified desktop profile and actual host budgets. Include
   the [explicit node memory policy](../node-memory-policy.md); its runtime byte
   budget must cover fleet plus qualification memory. Do not copy the minimal
   Linux fixture's smaller capacity or the policy document's example unchanged.
5. Run the plan/apply commands above, then replay the **same completed plan** to
   verify installation and limits without reenrollment. Confirm the expected node
   identity, qualification and policy alignment through normal APIs before user
   Create. `enable_service:false` still starts both services; select boot
   enablement explicitly for the persistent installation. Neither flag substitutes
   for the separate restart/rediscovery acceptance gate.

Useful preparation can proceed in parallel with the network gate: review the
chosen desktop image provenance, build the protected input manifest without
issuing the expiring ticket, and qualify local Node/Playwright/Chromium trust.
Actual lab installation, enrollment and user workload wait for network cleanup.
No new runtime source defect or completed installation is asserted here.
