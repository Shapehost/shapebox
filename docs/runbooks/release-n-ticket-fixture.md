# Release N offline enrollment rehearsal

Run the [synthetic tests](../../scripts/lab/test_release_n_ticket_fixture.py) from a trusted checkout with Python 3.12. They use private temporary directories and a local pipe. No host configuration, network, enrollment service or root access is needed.

```sh
python3 -I -B scripts/lab/test_release_n_ticket_fixture.py -v
```

The [fixture](../../scripts/lab/release_n_ticket_fixture.py) accepts only a fixed public test vector. Never send issued credentials through this code or the [non-secret release uploader](release-n-staging.md). There is no command to receive, publish or apply a ticket.

## What the tests establish

- The [format 4 review](../../scripts/lab/release_n_lab02_install_v4.py) runs against synthetic artifacts. The rehearsal recomputes its digest against a separately retained review pin. The approval digest in that review covers the same-boot target. The reserved node must match the reviewed node. The result always has `applicable=false`.
- Synthetic attempt metadata includes the public ticket ID, reserved node ID, review digest, pending state and integer issuance and expiry times in Unix seconds. The 60–3600 second TTL and 32-byte unpadded base64url example follow the [issuer](../../internal/enrollment/store.go). The test constructs this metadata locally. It cannot authenticate the issuer, host, review pin or clock.
- Use one newly created anonymous pipe with a single reader, a non-inheritable descriptor and a trusted writer. Linux requires procfs. The receiver checks the attempt before reading and after completion. It waits for 43 bytes and EOF under one monotonic timeout, reading at most one extra byte. The pipe timeout excludes filesystem checks. A closed pipe alone cannot authenticate a sender.
- A separate empty scratch directory must be owned by the effective user with mode `0700` under the staging ancestor rules. A precreated entry, directory substitution or permission change fails review. The rehearsal leaves the directory untouched. Exclusive access is still required.

## Installed workflow still pending

The [protected handoff proposal](release-n-staging.md#protected-enrollment-handoff-proposal) still needs an authenticated just-in-time channel, authoritative attempt state, single-use confirmation, no-replace private publication, interruption recovery and tested retirement. The fixture accepts a simulated pending attempt again if supplied with another complete public test frame. It has no durable replay protection.

Account for all three locations in any future cleanup review.

| Stage | Path | Evidence |
| --- | --- | --- |
| Approved installer input | `/etc/shapebox-input/ticket` | [Offline layout](../../scripts/lab/release_n_lab02_install_v4.py) |
| Installed credential source | `/etc/shapebox-services/ticket` | [Installer copy](../../internal/serviceinstall/apply.go) and [config root](../../internal/serviceinstall/plan.go) |
| Unit credential | `/run/credentials/shapebox-node.service/ticket` | [Unit LoadCredential](../../internal/serviceinstall/units.go) |

Removing the installer input leaves the installed copy. The current unit explicitly loads that copy. Verify a reviewed change to the unit and successful restart with persisted node identity before retiring its source. Exclude all copies from backups and diagnostics. Reconcile ambiguous redemption with the issuer before any retry. The legacy `node.ticket` path and installed workflows remain unchanged.
