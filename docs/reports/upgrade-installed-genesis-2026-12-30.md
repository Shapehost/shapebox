# INS-01 first-grant observation on 30 December 2026

**One fresh Ubuntu 24.04 guest passed the installed observation and
cancellation checks.** An earlier attempt ended in refusal. Neither run
requested a grant, wrote an upgrade intent or changed the installed release.
INS-01 remains open.

## Inputs and scope

The [test-signed releases](upgrade-installed-pair-2026-12-30.md) and
publisher were unchanged. Each guest ran R1 on Linux amd64 with separate
XFS data storage. The control plane, PostgreSQL, enrollment and service
processes were local to each disposable guest. The test received the
original completion digest, the running generation, the active public
leaf and its enrolled fingerprint independently of the files under review.

| Input | Value |
| --- | --- |
| Test source | `17147d039d58b6c105f86fcce526757ebbbc229b` |
| Static test executable SHA-256 | `50030e80024c0e9a10314af86debe774ceb4d25d9b7558b2c774f23340f010cc` |
| Public pair review SHA-256 | `8c4781506789c54a055b51b08162f255e1201e82277fdc16bbafb17881ecafa6` |
| Installed R1 agent SHA-256 | `d170560dd653157ec3fc87de5bb0bc62863916e815ad0fdc699c80eb0922b1be` |

The verifier used the real service manager, live helper, fleet lock,
enrollment trust, pinned installation files and exclusive DATA lock.
Two distinct in-memory test signers answered four separate challenges
in issuer, inventory, inventory, issuer order. Each signer served only
the preselected initial installation and empty history. These fixtures
cannot establish independent custody or control-plane history in production.

## Results

The first attempt passed four checks. The fifth refused the final
genesis recheck after all four challenges. The installer replay succeeded.
The run did not measure identity metadata around the probe, so the exact
cause remains unknown. A node heartbeat can replace the identity file.
The verifier must refuse a change during its observation.

The second guest used the same executable. Its supervisor waited for a
fresh accepted heartbeat and ran the genesis check separately. The
identity device, inode, size and change time stayed fixed and the
control-plane sequence stayed constant through that check (1.545 seconds).
The check rejected a changed completion digest and a nonempty prior head.
It authenticated the empty history, verified the lease against the
installation and refused a second use. A competing descriptor could
not obtain DATA. Canceling the observer invalidated the evidence
synchronously. DATA stayed locked until close and could then be acquired.

The other four checks also passed. Linux readiness advanced from
heartbeat 1 to 2 and later to 4. Replay preserved both original
service invocations with zero restarts. The candidate stayed outside
the installed release directory. Both guests shut down and their
scratch disks were removed after result comparison.

| SHA-256 | Refused run | Passing run |
| --- | --- | --- |
| Result | `ed821252184ce41a4ebeef9569346e09e37e3b23c9ff29dd06a8388bd48edb54` | `934bde7caf933a17de4fd9cd44845e02a4a462f26ba3a7bd08e1ac36c13964c9` |
| Review | `03413ddb155893f170d90691eb03856f36b6f77ab9ee74f511c53e8663425864` | `24e660f393e27f18d96391d65f7ed7a9fa9cb5c183c23605ad92245d3ecc22db` |
| Cleanup | `60cd85b4a99c7ed67b7a5d60b9cb698f8bfd60756a4c33c9f558ec2df59d03cc` | `491ef40089074e59549537e9dc08df952cdbfcdbe22019d74e77d35d0c2acd43` |

See the [disposable procedure](../testing/upgrade-installed-helper.md#verify-the-first-grant-observation).
A live issuer still needs an authenticated operator, fresh control-plane
and node observations held through its transaction, and independent
witnesses. This test ends before issuance, staging, restart and settlement.
