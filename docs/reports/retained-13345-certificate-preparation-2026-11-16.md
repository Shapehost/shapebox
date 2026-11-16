# Retained 13345 certificate recovery preparation

The coordinator executed the supported `certificate-recovery-prepare` command
against the original retained state using reviewed source `8136090`. Transient
unit `ac13345-cert-prepare-9ca6f3b107.service` exited 0. The original installed
identity remained unchanged. The command wrote its durable certificate-recovery
preparation journal into the original node state; it did not contact the control
plane or redeem a certificate. [Sanitized success output](evidence/retained-13345-certificate-preparation/success.txt).

| Binding | Value |
| --- | --- |
| Original node | `0b38d2d218d95f0aa2280c13c2e2f7a3` |
| Prior certificate DER SHA-256 | `2ecbac4281080799ab78e2ab61b85e1a56a9fb40b5cd2d972ade8c21351aaa37` |
| Prepared CSR DER SHA-256 | `424beb58a8193f19dab52cfec5879cba6178f084e81a75f814e621281940c0fe` |

No private key, CSR body, session cookie or recovery token is included in this
report. Preparation is a durable local mutation, distinct from the earlier
read-only mapping probe and from future administrative ticket issuance/redemption.

## Execution-path corrections

The first attempt, `ac13345-cert-prepare-c406e8daa9.service`, exited 203 because
the staged executable's parent path was not traversable by UID 61002. Its
[receipt](evidence/retained-13345-certificate-preparation/permission-failure.txt)
records unchanged identity. Only the new non-secret staging directory and its
`bin` child were subsequently made mode 0755; original installation parents were
not changed.

The second attempt, `ac13345-cert-prepare-fa79fc4708.service`, exited 1 because
`systemd-run` tried to resolve the private bind target before entering the service
mount namespace. Its [failure output](evidence/retained-13345-certificate-preparation/private-path-resolution-failure.txt)
is retained. The successful invocation used `/usr/bin/env` as the executable and
passed the absolute private-bound node-agent path as its first argument. No shell
was used. The staged `bin` directory was mounted read-only at the exclusive
`/run/<unit>.bin` path; original credentials and writable original state used the
previously reviewed mappings.

These failures are distinct from certificate rejection or failed control-plane
delivery. Neither failure changed the installed identity. The successful command
prepared exactly the existing node's recovery journal and did not enroll a new
node, rotate a certificate, heartbeat, requalify or dispatch ordinary lifecycle
work. Certificate issuance/redemption, installed retirement/disposal, reservation
release and warm-resume acceptance are not established by this preparation.
