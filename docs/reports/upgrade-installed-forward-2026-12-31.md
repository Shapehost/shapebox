# INS-01 installed node upgrade on 31 December 2026

**One installed class II upgrade from `v0.0.0-ci.4` to `v0.0.0-ci.5`
completed on Ubuntu 24.04.** The new generation qualified and the
control plane subsequently reported Ready. The paired test used the
[compatible signed builds](upgrade-rollback-candidates-2026-12-31.md),
a test publisher and separate disposable operator and installation
guests. INS-01 remains open.

## What ran

The Linux amd64 test binary came from
`24ecb53bccb79fb4b1affd01de7854611b5f5d7e` with the build tags
`integration ins01vm ins01cycle ins01eligible ins01launch`. The two
roles used the same measured binary and distinct guest identities.
The operator used the signed CLI. The observer checked the installation
against a fresh control plane at schema 118 and epoch zero. Each step
retained its original deadline. There were no user machines in the pool.

1. The source installation enrolled, started its two systemd services,
   passed the Linux microVM smoke test and reported Ready. The controller
   checked separate approvals for installation, policy, observation and
   the proposed authorization.
2. The worker paused and resumed around the history check. All eight
   database assertions passed during the 11,891 ms grant check. A
   separate proposal review established rollback eligibility before
   the launch reserved the installation.
3. The operator and installed controller independently supplied the
   same fresh coordination digest. The installer changed the executable,
   helper preflight and both unit files. The helper and node both had
   new invocations with zero automatic restarts.
4. The control plane accepted the new generation. The observer waited
   for the target qualification to finish before the installer compared
   the generation for completion. Both smoke receipts showed successful
   guest boot, block access, restricted networking, DNS, HTTP and TCP 443.
   The observed heartbeat sequences advanced from 5 to 6 to 7.
5. The operator logged out and the controller confirmed session
   revocation. Both guests exited with status zero after 250.307 seconds.
   An independent read of the stopped data disk matched the original
   plan digest, all 13 linked stage records and the exact 2,269-byte
   receipt. The receipt bound the original installation, authorization,
   two distinct generations, four files and ordered stage times. The
   19 selected evidence files passed a second digest check after cleanup.

## Evidence identifiers

| Artifact | SHA-256 |
| --- | --- |
| Signed pair review | `099ca84127880aac59255fe06de4771c565e32c721a48314aef197e99f6e55d7` |
| Source manifest | `2f2b4a293b977e2567cf0e88a5a9ff42bbb584f4f84fae2b99958e16859ebf26` |
| Target manifest | `edc4468d91b6d100e1db96a90ddca95bede6a7f9e2d00f89b38cc9077e3c0092` |
| Installed target executable | `1b726f8e7cb01f400ca61eaedb0ec66f90d940317d3f4bbb1e58bfc38ecf0ce9` |
| Operator CLI | `7d88f9b4ec4e4e45640c7e56bba91fac81d205f49e3ad8ba2048b0fe6905e314` |
| Tagged test executable | `648c9fa7037fa2d9868611d600a0878b1b9dad6c239a1f5e20a4454083a921e4` |
| Upgrade receipt | `29727e8434ee17f5aee521eb4ec03bccb3d23d73dffd71f6d61ad65485ff4411` |
| Result record | `fcd1480e104b3a7068a07ae4bf3da9c232a8b920ac352eb8f78c89a5d60cb131` |
| Evidence index | `f13a5344ae0293d123ef46e3fa995218660f2a6f7fb98ce6e683a4a78c67d326` |

## Limits and follow-up

The completion receipt reports `ready=not_claimed`. The separate
inventory observation established readiness. No production key, tenant
workload or shipping upgrade command was used. The test binary includes
a supervisor that coordinates access to the helper during qualification.

An earlier installation using the same signed pair stopped after
`node_verified`. Its target smoke ended at network configuration during
teardown. That run produced no completed stage or receipt. The next
revision added separate failure labels and passed in a fresh guest.
The reason for the earlier refusal remains unresolved. A separate
[installed rollback](upgrade-installed-rollback-2026-12-31.md) restored
the source before admission reopened. A
[second forward upgrade](upgrade-installed-forward-inventory-2026-12-31.md)
passed the fleet and process checks. Later installations exercised
[recovery after an abrupt guest reset](upgrade-installed-abrupt-reset-2027-01-02.md)
and [completion reporting with marker retirement](upgrade-installed-marker-retirement-2027-01-02.md).
The earlier refusal and supported operator tooling remain
[open](../security/findings-register.md#ins-01).
