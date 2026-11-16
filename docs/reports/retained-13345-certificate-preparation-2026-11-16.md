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

## Restricted control-plane startup and ticket issuance

The coordinator subsequently started scoped unit
`ac13345-recovery-cp-88f39ce4d7.service` in historical recovery mode using the
original server configuration, signer, TLS and `node_smoke_642d7318df07` schema.
The [startup receipt](evidence/retained-13345-certificate-preparation/control-plane-start.txt)
records disabled maintenance and the original loopback listener. Normal startup
migrations ran; the final database version requires the separate post-start
verification. Health returned 200 and the ordinary heartbeat route returned 403.

The existing authenticated administrator issued recovery ticket
`84b7ae7084f9c4188ab1773017e0a246`, bound to the prepared node and CSR, expiring at
06:48:23 UTC. The [issuance output](evidence/retained-13345-certificate-preparation/ticket-issuance.txt)
contains only metadata, not the token.

## Redemption refusal and successful exact retry

Unit `ac13345-cert-redeem-b066f3a3f2.service` exited 1 with
`protected recovery ticket required`; preserved state was equal and its
certificate did not change. [Refusal output](evidence/retained-13345-certificate-preparation/redemption-credential-failure.txt).
The command's `ReadSecret` boundary requires effective-UID ownership, private
permissions and a regular no-follow file. The refusal alone does not identify
which file predicate failed; it does establish that credential readability was
insufficient for the protected ticket read.

The coordinator copied the same ticket into a newly created UID61002-owned,
mode0600 file in original state:
`recovery-ticket-84b7ae7084f9c4188ab1773017e0a246.json`. The exact existing CSR and
request were retained. Unit `ac13345-cert-redeem-abba83e4f7.service` then exited 0:
preserved state remained equal, the node ID stayed unchanged and the certificate
changed. No replacement enrollment occurred. [Successful redemption output](evidence/retained-13345-certificate-preparation/redemption-success.txt).

The replacement certificate's SHA-256 fingerprint is
`6a299474103f43a2980135ea7055b049fda237c1fed932aa9b6e82dc47691fea`,
valid from 06:39:02 to 07:40:02 UTC on 16 November 2026. Its validity must be
rechecked before later delivery; this observation is not an indefinite credential
grant. Retirement/disposal, resource release and warm resume remain unexecuted
at this certificate-recovery checkpoint. Final CP state and shutdown observations
are separate verification steps.

## Final database and shutdown verification

The [final observation](evidence/retained-13345-certificate-preparation/final-verification.txt)
queried the original database successfully and verified schema version 49. The
same node retains reported generation
`35dd3742e7826ad9ce1d349b3d87a4ec569a104686565121fbbaccd010c69c1b`.
Qualification is now null and qualification epoch is 2, the expected invalidation
from explicit certificate recovery; this is not Ready qualification. The active
certificate fingerprint/expiry matches the new leaf and the exact recovery ticket
is consumed.

The ordinary node and helper services remain inactive with MainPID0. The scoped
recovery control plane was stopped and reports inactive, MainPID0 and success.
This closes the bounded certificate-recovery/startup/shutdown check only. No
retirement, quarantine disposal, resource-hold release or warm resume occurred.

The [parent after certificate recovery](evidence/retained-13345-certificate-preparation/parent-after.json)
matches the [original parent baseline](evidence/recovery-8136090/parent-before.json)
after excluding only `observed_at`: running containers, running services,
normalized firewall digest and VM UUID are identical. This is bounded preservation
evidence for those inventories and rules, not application-level functional testing.
