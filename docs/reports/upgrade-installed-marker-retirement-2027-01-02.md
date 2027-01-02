# Installed upgrade marker retirement on 2 January 2027

A fresh test-signed ci.4 installation upgraded to ci.5. After the
control plane confirmed the same completion receipt twice, the installer
retired the local marker. The following heartbeat advertised no upgrade.
The receipt, original audit event and voided authorization stayed intact.

The [earlier run](upgrade-installed-reporting-2027-01-02.md) used the same
release pair and kept its marker after retry. This run used the installed
supervisor and isolated control plane at
`6a7d8a6d996042a4f55f67042877850d03baa18a` with the additional
`ins01retire` build tag. The signed node agent was unchanged.

## Installed observations

Both guests approved the same plan. All eight grant checks passed in
11,797 ms. The two generations passed Linux microVM qualification and
the block and restricted network checks. The hosts ran no tenant workloads.
The node stayed under maintenance. Each service had a new invocation
with zero restarts.

| Heartbeat | What the independent observer saw |
| --- | --- |
| 6 | The source was Ready. The inventory and maintenance plan agreed. |
| 7 | The new generation advertised a pending upgrade. The old grant was voided for `generation_changed`. |
| 8 | The control plane stored the exact 2,267 receipt bytes and one `node.upgrade.reported` audit event. The 278-byte terminal marker was still present. |
| 9 | The control plane matched the retained outcome on the enrolled node's authenticated retry. The installer retired the marker. The inventory still held the terminal report from this heartbeat. |
| 10 | Both the API and read-only database query showed no `service_upgrade` field. The receipt bytes, report time, audit sequence and audit details matched heartbeat 8. There was still exactly one report event. |

The journal completed at 10:27:44.636955680 UTC. Heartbeat 8 arrived
at 10:28:00.202343 UTC. The database recorded the report at 10:28:04.582059 UTC.
The retry arrived at 10:28:30.203624 UTC and the first heartbeat without
the marker arrived at 10:29:00.204888 UTC.

## Conditions for retirement

A separate inherited socket carried a fresh confirmation for the exact
retry. The [control plane](../../internal/httpapi/upgrade_report_ins01vm_linux.go)
had to finish the first inspection and read back the retained outcome.
The [exchange](../../internal/machines/upgrade_settlement_ins01retire_linux.go)
checked the two challenges, the original observation, sequence and
acknowledgement. The [installer](../../internal/serviceinstall/upgrade_ins01_retire_ins01vm_linux.go)
rechecked the protected intent on each side of the move while retaining
the original installation and process identities. A failure after a
filesystem change still fails the rehearsal.

After shutdown the independent reader verified the operator intent,
signature, 13 journal links and four installed file identities. The XFS
state had no pending marker or acknowledgement and the staging directory
was empty. The Go comparator accepted the eight original inputs including
the pre-retirement marker. Its pending-only variant refused the same set.

| Evidence | SHA-256 |
| --- | --- |
| Test executable | `b62108422d43039546f8b2341c7650b63b2e0917e5a7e18b1a8eb546e329aa9d` |
| Lab control plane | `62b52051dfbb0d9b71d703898ef7d47a696d50a62729ccba421a64b90cf083c0` |
| Completion receipt | `d56fdab9c7a1059c8c770498d8d02a1597987fee9f0629ee6f672f95b8429b5c` |
| Marker before retirement | `853738ff473d5d19bb9c077b1718fe5806ccc896ff67626fd9e80f0d397a5825` |
| Three heartbeat observations | `a1840e4c5039f57b0070b204b0b6a8ec880e425918190b6b6591c45f7930b41b` |
| Independent verification | `bf18c83c47b5891837ae077fb0d483a7b3bda08d2eada97a36f2014944f366d9` |
| Selected records | `e8501e69c8bb056f8048cce7b1702f967a194eb59614a1bd32f759c95d55da5c` |

## Limits

This result covers one supervised completion on an isolated Linux test
installation. The signed agent continues to leave settlement to the
installer. Standard builds do not enable this listener. The earlier
[reboot recovery](upgrade-installed-reboot-recovery-2027-01-02.md)
terminated before the pending heartbeat and kept a local `rolled_back`
receipt. Its reporting rules are unchanged. [INS-01](../security/findings-register.md#ins-01)
remains open for supported operator commands and recovery.
