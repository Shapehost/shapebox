# Local helper observation boundary

`node-agent helper` runs a root-owned Unix-socket server for one fixed preflight observation. `node-agent doctor` is its typed client. This is a Linux-only transport increment; it does not install a service or perform VM lifecycle operations. The result always has `scope: observation_only` and `ready: false`.

Prepare a root-owned private helper JSON file and the existing [preflight configuration](node-installer-preflight.md). Every ancestor must be root-owned, free of symlinks, and not group/world writable; configuration files must be private regular files. The socket parent must already exist with mode 0700 or 0750. For a non-root client, use 0750 with the appropriate group traversal permission. The server creates a socket with mode 0660 and the configured GID; it refuses an existing socket path.

```json
{
  "socket_path": "/run/agents-cloud-helper/helper.sock",
  "allowed_uid": 1001,
  "socket_gid": 1001,
  "preflight_config_file": "/etc/agents-cloud-node/preflight.json"
}
```

The numeric identity is an example: use a deliberately provisioned service account. `allowed_uid` must be explicit. Group membership permits access to the filesystem path but does not authorize the request: the server checks Linux peer credentials against the exact UID, including for root callers. The client requires the connected server's UID to be root before sending HTTP.

Run the server as root with the protected configuration, then run the client as the configured UID:

```sh
node-agent helper --config /etc/agents-cloud-node/helper.json
node-agent doctor --helper-socket /run/agents-cloud-helper/helper.sock
```

The server reads its configured preflight input; callers cannot select a configuration or arbitrary path. Only `GET /v1/probe` without query or body is accepted. Observation has a 30-second deadline, the client a 35-second deadline and 64 KiB response limit. The client rejects redirects and incompatible response contracts. `doctor` returns a failure if the snapshot does not pass preflight. A passing snapshot remains an observation, including an explicit unverified reflink finding; it does not promote a node to Ready.

Shutdown removes only the server's owned socket. It does not replace an existing path or remove neighboring files. The current inventory-agent installer and systemd service do not deploy or consume this helper. Separate service integration, runtime commands, cancellation/reconciliation and smoke qualification are required before scheduling work through it.

[Actual Linux verification and retained failed attempts](reports/m1-local-helper-2026-11-06.md) cover allowed and denied UIDs, fake-server rejection before HTTP, fixed-path enforcement and cleanup.
