# Hetzner network test endpoint

Deployed and verified on 15 November 2026 following explicit user authorization to provision the cheapest suitable Hetzner instance. This server is a controlled HTTP witness for future sustained-network checkpoint tests, not a Firecracker host or independent snapshot store.

| Item | Verified value |
| --- | --- |
| Server | `ac-network-c3210b52`, ID `176202380` |
| Project | `16433854`, existing isolated test project; initially zero servers |
| Location and type | Helsinki `hel1`, CPX02: 1 shared vCPU, 1 GiB RAM, 20 GiB disk |
| Image | Ubuntu 24.04.4 LTS, x86_64 |
| Endpoint | `http://204.168.188.82/v1/exchange` |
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

For a consumed **failed** run, use the separate [failed-witness retirement procedure](runbooks/failed-network-witness-retirement.md). It requires exact terminal-client proof and private archive preservation before any fresh identity; do not fabricate successful acceptance for the completed-run driver. The procedure is prepared locally, not executed.

The server supports one configured run at a time. Before another fresh client starts, stop the service, archive the exact owned completed journal beneath `/var/lib/ac-net-fixture/archive/`, create a new owner-only state directory, rotate the credential through protected files, set a new run ID in the unit and restart. Never reset a journal under an active or uncertain client, and do not silently reuse an old run after a client process restart.

At the end of lab use, first retain sanitized results. Verify the exact server ID, name, labels and project against the protected creation receipt; then delete only server `176202380` through the project-scoped API or console. Confirm it is absent, and confirm Primary IPv4 `162814919` was automatically deleted. Delete the exact owned unattached firewall `12065988`; never bulk-delete project resources. Remove the dedicated SSH alias/public host-key file and protected local fixture credential after final verification. Record provider deletion receipts; a successful request alone is not proof that billing resources are gone.
