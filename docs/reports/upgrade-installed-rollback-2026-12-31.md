# Installed rollback on 31 December 2026

A fresh installation of `ci.5` automatically restored the original
helper after a staged `ci.6` failed its generation check. Both roles
finished successfully and the test inventory advanced. This was one
class II rollback with no tenant workloads. INS-01 remains open.

The [signed candidates](upgrade-rollback-candidates-2026-12-31.md)
used a test publisher. The target deliberately returned HTTP 503
while its process remained live. This trial began on a separate
installation from the [forward upgrade](upgrade-installed-forward-2026-12-31.md).

## How to interpret the result

The installed launcher and operator ran on different disposable Linux
amd64 guests. They used the same test executable from
`a34788ad2c8d0126edfd625ec60f29d804b3c713` with the build tags
`integration ins01vm ins01cycle ins01eligible ins01launch ins01rollback`.
The operator used the signed CLI. The dedicated control plane was at
schema 118 and epoch zero.

1. The source enrolled, passed its Linux microVM test and reached Ready.
   All eight database checks passed in 11,821 ms. The two roles
   independently agreed on the fresh rollback request.
2. The installer reached `helper_started` and recorded `rollback_intent`
   before admission reopened. The operator confirmation matched
   heartbeat sequence 7 and the new service invocation. Both services
   had new invocations and zero automatic restarts. The helper cgroup
   inode was the only change in the generation inputs.
3. The restored installation qualified. Both smoke tests passed guest
   boot, block access, restricted networking, DNS, HTTP and TCP 443.
   The source files and retained target matched their expected digests.
   The pending marker, acknowledgement and rollback selector were absent.
4. After the installer exited, the supervisor checked the signed
   inventory, advanced its pin once and read back a different head
   with one historical proof. The operator logged out and the controller
   verified revocation. Both guests exited with status zero. The run
   took 272.433 seconds.
5. The stopped disks independently yielded the nine linked stages, the
   2,144-byte `rolled_back` receipt, both generation observations,
   the two inventory snapshots and their 128-byte pin. The operator
   archive matched the original registration, confirmation and health
   commitments. The 17 selected records, inventory pair and operator
   archive passed a further check after disposable storage was removed.

## Evidence identifiers

| Artifact | SHA-256 |
| --- | --- |
| Signed pair review | `6b18249c26608e0a581bc165d6572fa20679ca903d49209ff11abcd5d8c250e0` |
| Source manifest | `edc4468d91b6d100e1db96a90ddca95bede6a7f9e2d00f89b38cc9077e3c0092` |
| Target manifest | `54e8a6b291a6614221562ca455760b2961aec9209cfa050340b76c67d5436768` |
| Restored helper | `1b726f8e7cb01f400ca61eaedb0ec66f90d940317d3f4bbb1e58bfc38ecf0ce9` |
| Staged helper | `39e305f98593ad4cb4170cbf940f2a2db2ea4d25095d1b21b38a3c5aa0c1f583` |
| Operator CLI | `7d88f9b4ec4e4e45640c7e56bba91fac81d205f49e3ad8ba2048b0fe6905e314` |
| Tagged test executable | `66a78a193b8fcf50d4f6b917af0527358c45266366876d0690b5b409c533e4c5` |
| Rollback receipt | `07889cd7deb9e353d3404d532a02f97ec5278a86228993e85094c2dd152d0d0f` |
| Restored inventory | `e29048eb714261b4e8972730fe13f0d851610e4b9f9703724e1c09d5d4d3fb78` |
| Result record | `4e371ca9c772ee05edcca2a4c5fd68a7ed55e8a668b201b071ba416a2b3f7852` |
| Evidence index | `f8a1dd15cd0882328e81feae84a41eb2d9b7ee250dbdcf1e2793507fb4402d94` |
| Inventory index | `9280cca5d65dcfa8acfb39ae0d655a8ec7a049a5d09658c012f31698797550e9` |

## Limits and follow-up

In an earlier trial the receipt existed but inventory publication
refused because the service directory's change time moved during
review. The first mismatching stamp did not identify the writer.
The test supervisor now excludes cooperating execution workers for
the separate post-child review. It acquires that hold before the
first snapshot and keeps the original comparison and deadlines.
The node keeps its own lifetime lock throughout.

The signed test inventory records the upgrade history. The
[L10 rehearsal](../runbooks/resilience-drills.md#compare-a-class-ii-rollback-offline)
also needs independent fleet inventories and a duplicate-runtime
check. A [second installed rollback](upgrade-installed-inventory-2026-12-31.md)
supplied those observations. Repeatability, recovery after interruption, the supported
operator commands and production release qualification still require
separate evidence. See [INS-01](../security/findings-register.md#ins-01).
