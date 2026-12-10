# Hetzner network test endpoint

Deployed and verified on 15 November 2026 following explicit user authorization to provision the cheapest suitable Hetzner instance. This server is a controlled HTTP witness for future sustained-network checkpoint tests, not a Firecracker host or independent snapshot store.

| Item | Verified value |
| --- | --- |
| Server | `ac-network-c3210b52`, ID `176202380` |
| Project | `16433854`, existing isolated test project; initially zero servers |
| Location and type | Helsinki `hel1`, CPX02: 1 shared vCPU, 1 GiB RAM, 20 GiB disk |
| Image | Ubuntu 24.04.4 LTS, x86_64 |
| Endpoint | `http://<server primary IPv4>/v1/exchange` (plain HTTP on port 80; the address is not published in this repository) |
| SSH | `ssh agents-cloud-network-test` on the operator Mac |
| Firewall | ID `12065988`; TCP 22/80 only from the verified lab/operator public IPv4 |
| Primary IPv4 | ID `162814919`, provider `auto_delete=true` |
| Service | `agents-cloud-network-endpoint.service`, enabled and running |
| Service bounds | Non-login `ac-net-fixture` user; 50% CPU, 128 MiB memory, 64 tasks, 128 file descriptors |
| Price at provisioning | Server €0.008/hour / €4.99 monthly cap net; IPv4 €0.0008/hour / €0.50 monthly cap net |
| Account quote including tax | €0.010648/hour; combined monthly cap €6.6429, excluding excess traffic |

The live provider catalog selected CPX02 in Helsinki as the lowest-priced available suitable type/location. No backups, volumes, load balancers or IPv6 allocation were added. The five existing servers in the default project were not targeted. Charges continue until the server and its billable IP are deleted; stopping the service or powering off the server does not constitute teardown.

The service runs the reviewed [network fixture](network-io-fixture.md). HTTP carries deterministic non-secret payloads authenticated in both directions with HMAC; it provides no confidentiality. The cloud firewall further restricts source addresses. A changed lab public IP requires a freshly verified firewall update, not disabling the firewall or tenant isolation policy.

## SSH trust and credentials

The ED25519 host key was generated locally for this server and supplied through the authenticated Hetzner API before the first SSH connection. Strict checking used that exact public key; no TOFU or changed-key bypass was used. Fingerprint: `SHA256:FtyXl8F44POykr5V7y5MNCxqgXlpTb667qcfYoc5BEA`. The temporary local private host-key copy was removed after verified deployment. The existing shared operator private key remains at its original path.

Provider bootstrap initially required a password change. A scoped reset on this newly created server restored command access; subsequent setup locked the root password and verified `PasswordAuthentication no`, `KbdInteractiveAuthentication no`, and key-only root login. Provider image cloud-init completed with no errors and only deprecation notices.

The runtime credential is owner-only at `/etc/ac-net-fixture/credential`, owned by `ac-net-fixture`. The private operator state directory is referenced by `/tmp/agents-cloud-hetzner-endpoint-state`; it contains the current credential and provider receipts outside Git. Do not print or commit their contents. The provider token stays in its existing project-scoped configuration location and was not uploaded to the server or lab.

## Acceptance and scope

At source `39659e7addb8042bea58acf8f1b5a29d0a657cc2`, the outer Ubuntu lab VM completed 20 exchanges of 32 KiB in each direction with the real public endpoint. The client used public mode with destination pinning, zero retries and one connection. Root and data ledgers were on distinct filesystem devices and matched at 7,668 bytes, SHA-256 `98811b3eb364dfd4fdbb5d783b30a61d68849c6252ea1c89371ec7a8209e7381`.

Both ledgers, client binary and temporary lab credential were removed after verification. The parent server's containers, running services and normalized firewall matched the retained baseline. The validation journal was archived on the dedicated endpoint; a fresh run and credential were prepared for the next test. The current run ID is in the deployment evidence; obtain its credential only from the protected local file.

This proves public endpoint deployment and outer-lab connectivity. It does not prove restricted microVM egress, networked warm restore, sustained traffic across checkpoints, arbitrary TCP survival, HTTPS, or off-host snapshot durability. Those remain separate gates. [Curated evidence and source-bound deployment configuration](reports/evidence/hetzner-network-endpoint/index.json).

## Operation and cleanup

Read-only checks:

```sh
ssh agents-cloud-network-test 'systemctl is-active agents-cloud-network-endpoint.service'
ssh agents-cloud-network-test 'systemctl show agents-cloud-network-endpoint.service -p User -p MemoryMax -p CPUQuotaPerSecUSec -p TasksMax'
```

For a consumed **failed** run, use the separate [failed-witness retirement procedure](runbooks/failed-network-witness-retirement.md). It requires exact terminal-client proof and private archive preservation before any fresh identity; do not fabricate successful acceptance for the completed-run driver. The archive phase was subsequently executed and independently verified for the consumed failed run, as recorded below; the later separately reviewed fresh activation is recorded below.

The server supports one configured run at a time. Before another fresh client starts, stop the service, archive the exact owned completed journal beneath `/var/lib/ac-net-fixture/archive/`, create a new owner-only state directory, rotate the credential through protected files, set a new run ID in the unit and restart. Never reset a journal under an active or uncertain client, and do not silently reuse an old run after a client process restart.

At the end of lab use, first retain sanitized results. Verify the exact server ID, name, labels and project against the protected creation receipt; then delete only server `176202380` through the project-scoped API or console. Confirm it is absent, and confirm Primary IPv4 `162814919` was automatically deleted. Delete the exact owned unattached firewall `12065988`; never bulk-delete project resources. Remove the dedicated SSH alias/public host-key file and protected local fixture credential after final verification. Record provider deletion receipts; a successful request alone is not proof that billing resources are gone.

## Failed witness archive verified

The coordinator executed reviewed archive source `716216a` after PR #200 merged into the network branch at `af39f317d2c42c4df46772665fe8bb28519c43d4`, then independently checked the endpoint through SSH. This agent read the sanitized local receipt `/Users/cristian/.local/share/agents-cloud-tools/witness-archive-716216a/verified-result.json` and its adjacent terminal evidence; `report.json` and the source package are preserved in the same directory. Remote reviewed source package: `/opt/agents-cloud-witness-archive-716216a`.

At the archive boundary the endpoint service was stopped. Consumed run `5ad656aafa6c8b5a0960ae1d41f24a7a` is archived at `/var/lib/agents-cloud-endpoint-transitions/failed-5ad656aafa6c8b5a0960ae1d41f24a7a`, preserving the complete journal state and ownership-lock inode. Committed sequence is 141; journal SHA-256 `bb54bed227b0708c4973a998ab060f903583128aade11b822cdbf305503aa25a`. The independent check confirms archived state matches the baseline, the private original credential copy matches, and active state is absent. No credential contents or credential digest are published. No new run ID or key was generated during archival; the later fresh transition is recorded below.

The fixed endpoint state parent retains device 2049 / inode 129809, now root-owned with group 988 and mode 0750, after the reviewed descriptor-bound hardening. Archive identity is preserved. Receipt phase SHA-256: `e5424cecfd7703cc1e1f32b36a6c82eb145ee9b325e6d96aa11b3f3beaa2bf95`. Original failed report SHA-256 remains `a8f0a4adb5462b062096cc59b7f13b3ae1c254287370d931dbbe1fcfddc19bc0`; terminal evidence SHA-256 is `0b98830afa2a8d3cf42113e8d119daa694115887fd7e94ea6ce2fe86fc6c84e6`.

The coordinator independently confirmed original controller QGA 65615 is missing and its process absent; original VMM PIDs 66049/66136 and owned cgroup inodes 22292/22341 are absent. No checkpoint artifacts were present under the exact retained e604 runtime root `/var/lib/agents-cloud/runs/managed-service-split-e604b665fb5a/runtime`. These are terminal-client containment observations, not deletion authority or CP accounting release. The original report remains failed, and e604 CP disk/storage cleanup remains unclaimed. The archived witness cannot be reused; any fresh activation requires a separately reviewed new identity and protected credential, preserving this archive. Stopping the endpoint service does not delete its cloud instance or end provider billing.

## Fresh witness active and unused

After the archived phase was independently verified, the coordinator prepared and activated fresh run `741cc689bc222f651edf76e8d7c9d2c7` using reviewed fresh-transition source `f6c5556` from PR #202, merged at `f5a0a1053281cc03b8b1793ae7c78b6cd2245cea`. The staged source package SHA-256 was `a7b0092143ef32a84d9070e75cd60bf7c70f28a46e0aac1fe631900366fbd561`. Preparation generated the new identity only after verifying the durable failed-run archive. The proposed unit diff was independently reviewed: only the run ID and protected credential path changed; the executable remained unchanged. Reviewed new unit SHA-256: `3eef7c8263ef190ed2403467da70583b08f275f02c94efa218525d57a817e114`.

Activation exited 0 at sequence 0. This agent subsequently read the independent sanitized receipt `/Users/cristian/.local/share/agents-cloud-tools/witness-archive-716216a/fresh-verified-result.json`: phase `active`, new run ID matches, observed sequence 0, service active, runtime PID 8355, exact executable SHA-256 `a1a5ae8eee3c0b1e9ea2d351286f1f1751ecd7b8587a35033a6c6c8ad3140ade`, and original archive preserved. The new state directory has device 2049 / inode 129899, ownership lock inode 129904 and journal inode 129905. These identify the observed fresh instance, not future liveness. Credentials and credential hashes remain private.

The previous consumed run `5ad656aafa6c8b5a0960ae1d41f24a7a` remains failed and archived at sequence 141. The new run is active but unused at this observation; no client exchange or reliability acceptance is established. Do not rerun activation, reset either journal or reuse the old run. A workload launch still requires its separate clean-lab/resource checks and reviewed disjoint installation; e604 CP disk/storage cleanup remains unclaimed.

Subsequent workload status: fresh741 was consumed by failed run `service-split-13345ca8d8d1`; it is no longer unused. [Terminal evidence](reports/network-741-terminal-failure-2026-11-16.md) records zero completed cycles and retained runtime after cleanup refusal. Preserve its witness state; do not reset/reuse it or infer terminal-client containment from controller exit alone.
