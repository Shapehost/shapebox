# Installed rollback with fleet inventory on 31 December 2026

A second installed rollback restored the helper from `ci.5` and
qualified the node again. This time we also checked the fleet
inventory and running processes on both sides of the rollback.
The test used one cordoned node with no tenant workloads. The
[INS-01 finding](../security/findings-register.md#ins-01) remains open.

The [first rollback](upgrade-installed-rollback-2026-12-31.md) and
this one used the same [signed pair](upgrade-rollback-candidates-2026-12-31.md).
The test publisher signed both releases. The `ci.6` helper deliberately
returned HTTP 503 for the generation check while its process was live.
The launcher and operator ran on separate disposable Linux amd64 guests.
Their test executable came from `757c565fd7ce8dee8a4c60461f8b020216d948d6`
with a lab-only diagnostic overlay that recorded numeric checkpoints.
The signed release binaries were unchanged.

## Installed checks

- The fresh `ci.5` installation enrolled and qualified. The eight
  database checks passed in 11,809 ms. Both parties agreed on a
  single rollback request. The operator confirmed sequence 7 about
  3.93 seconds after `rollback_intent`.
- The restored helper matched the source digest. The retained target
  matched the staged digest. The only generation change was the
  helper cgroup inode. The nine linked stages and 2,144-byte
  `rolled_back` receipt matched the original files on the stopped
  installation. The signed inventory advanced once, retained the
  initial installation and included one historical proof.
- Both Linux microVM tests passed guest boot, block access, restricted
  networking, DNS, HTTP and TCP 443. Neither service restarted
  automatically. The operator logged out and the session was revoked.
  Both roles exited successfully. The run took 272.227 seconds.

## Fleet and process checks

The observer checked the control-plane inventory against the
authenticated maintenance plan before launch and after settlement.
The node, certificate, capacity and issuer stayed the same.

| Observation | Before | After |
| --- | --- | --- |
| Cordoned nodes with Ready inventory | 1 | 1 |
| Heartbeat sequence | 6 | 7 |
| Qualification epoch | 1 | 2 |
| Machines and checkpoints | 0 | 0 |
| Reservations across five categories | 0 | 0 |
| Helper processes in the service group | 1 | 1 |
| Node processes in the service group | 1 | 1 |
| Persistent and smoke workload processes | 0 | 0 |

An independent host scan bracketed the two launcher samples. The
service groups had one process each and the four systemd invocation
IDs were distinct. The workload groups had no children. The process
checks cover the observed intervals on this empty node.

## Offline comparison and retention

The [comparison procedure](../runbooks/resilience-drills.md#compare-a-class-ii-rollback-offline)
used the original receipt, generation records, operator confirmation,
issuer evidence and references to three independently checked reports.
The tagged Go assembler and the lab controller produced the same
7,857 bytes. The regular `lab-resilience-drill review-upgrade-rollback -`
command returned `comparison=consistent` and
`installed_acceptance=not_assessed`. The installed checks above and
the cleanup review supply the separate operational evidence.

The restricted evidence contains 39 control records, 17 installed
records, the signed inventory transition, seven fleet records and
the operator archive. The same comparison passed again after both
guests stopped and their temporary disks were removed.

| Artifact | SHA-256 |
| --- | --- |
| Test executable with diagnostics | `e92f27e33c1c3b384822eaeaae5f155ad42813f7de2255545cf13a064281d058` |
| Rollback receipt | `b01a1f680e5a6bfe40c4673affd95ab0223713a36922a2cfb2c75c2a917d06d4` |
| Signed inventory head | `15bf87a0c58efeb4615bd5bc33329199e4cef54ff56ea7f5195d30b58c439fd5` |
| Installed evidence | `293d409cb872c57aeb7eb2b1ddcee2a692062164a2b111d8d9c351a89a3d6853` |
| Inventory transition | `95e236588967e2e3706a372d86e8398b33df18ee7d03ac27223fe9db4c3dcfb4` |
| Fleet records | `d07b6c8af9dcef992a2f92e4228667000310654b1d9e8a83853ef936de1454fd` |
| Fleet before | `8213c8fce0a369a4d75ba729cd717414fb0a55a02c75bcaf591b4675a6ab0a8b` |
| Fleet after | `8cf18531bcda41f68990c5d98b95ba872a752c26a04f3d82c880c76d4685d663` |
| Runtime checks | `3619ced6f0752913e9575b2e9f6cceb8c399ed30fa6197ff5c926e57ef376242` |
| Comparison input | `3b293e397fafa97d1e8f22f246826dd76aac7d1fa78f001b34eed9534bf2f91a` |
| Comparison result | `02af7c627f35f896816b09f49fef093c274c2cdd4faf85a662b39b66f0915545` |

## Remaining work

Other trials stopped after intent, during admission or during the
restored smoke test. They remain failed attempts. Establish reliable
repetition and exercise recovery from interrupted installations. A
[second forward upgrade](upgrade-installed-forward-inventory-2026-12-31.md)
passed its independent inventory and process checks. This rollback
covers one L10 case. It does not qualify a production publisher or
the supported operator commands.
