# Lab02 SSH prerequisite discovery

Read-only discovery on 17 November 2026 used the existing UUID-pinned QGA
channel for lab02 `cb9d447f-5fc1-4e42-9358-4db0d7925d83`, boot
`d7a1d856-0f6c-4926-9782-064907e41b68`. Both QGA commands, PIDs 16271 and
16364, exited 0. No accounts, keys, configuration, services or listeners were
changed. The original network test remained active; these observations do not
establish its result or authorize starting a concurrent installation.

| Observation | Result |
| --- | --- |
| OpenSSH server | Installed, `1:9.6p1-3ubuntu13.20` |
| Guest address | `192.168.122.45` on `enp1s0`, DHCP; rediscover before connection |
| SSH socket | Active/listening on IPv4 and IPv6 port 22; triggers `ssh.service` |
| SSH service | Inactive/dead at observation; configured `RuntimeDirectory=sshd`, mode 0755 |
| Proposed CP port | No listener on 18443 in this observation; recheck before binding |
| ED25519 fingerprint | `SHA256:YQ9qCagjb5uzCx5PDgekpGD+9oTsTR9D2jPYLJDSqF4` |
| Direct configuration check | `sshd -t` exited 255: `Missing privilege separation directory: /run/sshd` |

The public host key was obtained through the trusted QGA channel, not a first-use
network scan. Its original public-key bytes remain in the private discovery
receipt. No private host key was read. The active socket and unit's runtime
directory configuration explain why a listener can exist while the service and
`/run/sshd` are absent; they do not prove a successful SSH login or forwarding.
The failed direct configuration check is retained as failed, not relabeled as a
configuration pass.

After network completion and verified cleanup, follow the
[scoped forwarding procedure](../runbooks/m3-loopback-origin.md). Recheck the VM,
boot, address, host key and ports; configure the owned forwarding identity and
restrictions, validate the actual effective SSH configuration, and test allowed
and denied destinations. OpenSSH installation is no longer an unknown
prerequisite, but account provisioning, configuration validation, login,
end-to-end TLS and the ordinary-user M3 workflow remain unverified.

[Sanitized observations and original receipt hashes](evidence/m3-guest-ssh-discovery/result.json)
bind this report to retained local evidence under
`/Users/cristian/.local/share/agents-cloud-tools/m3-guest-readonly-discovery-20261117`
and `m3-guest-ssh-socket-discovery-20261117`. These are read-only observations, not
an application-health or workload-acceptance report.
