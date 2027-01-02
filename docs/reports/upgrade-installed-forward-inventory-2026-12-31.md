# Installed forward upgrade with fleet and runtime observations

On 31 December 2026 a second disposable installation upgraded from
ci.4 to ci.5 with the same signed test archives as the
[first successful upgrade](upgrade-installed-forward-2026-12-31.md).
Both guests exited successfully after 257.588 seconds. The target
qualified. The control plane had no final report at the sampled heartbeat.

## What changed in this rehearsal

The private parent made two authenticated maintenance-plan GETs. The
first preceded the source read-only SQL transaction. The second followed
a fresh transaction after the installer returned. Once the guest guard
closed, the `ins01fleet` launcher at `8c93ee0bb` bound each response to
its SQL snapshot using the maintenance transition, heartbeat and
generation. The SQL snapshots also identified the installation and
issuer. The test compared the helper and node processes with the
launcher's observations.

| Observation | Before | After |
| --- | --- | --- |
| Snapshot time in UTC | 20:14:58.437859 | 20:15:31.427173 |
| Heartbeat sequence | 6 | 7 |
| Qualification epoch | 1 | 2 |
| Linux microVM inventory | Ready | Ready |
| Workload and reservation counts | All seven zero | All seven zero |
| Maintenance | Cordoned and drained | Cordoned and drained |
| Automatic service restarts | 0 | 0 |

For each sample the guest checked the configured Firecracker and jailer
executables by name and file identity in two process scans. It found
neither process. Both the persistent and smoke cgroups were empty and
unpopulated. Seven cgroup paths and their memory controls agreed across
the change. The new helper used a new cgroup. The four service
invocations were distinct. These are point-in-time observations.
There were no running tenant workloads.

The independent operator approved the same request as the installed
supervisor. Eight database checks passed in 11,791 ms. A Linux microVM
booted and passed block access, restricted networking, DNS, HTTP and
TCP 443 checks on each generation. The operator logged out and its
session was revoked.

## Receipt and control-plane state

The stopped disk contained the exact plan, 13 linked stage records and
a 2,268-byte class II receipt covering the new executable, preflight and
both units. The offline verifier checked the original authorization
signature against the observed issuer and matched the installation,
source generation and target manifest. The receipt recorded
`ready=not_claimed`. The control plane separately accepted the new
qualification at 20:15:29.654755 UTC.

The local four-field terminal marker recorded `completed`. Its 278 bytes
matched the stopped disk. The first target heartbeat still advertised a
pending upgrade. The source grant was voided for `generation_changed`.
The database had no final receipt, report hash, report time or
authorization state, and the audit log had no matching
`node.upgrade.reported` event. This fixture has no installed report
inspector. It cannot establish settlement or retire the marker.

## Independent comparison

After guest cleanup the Go comparison at `e8a7b0c5e` accepted the
original eight inputs. These were the two bound SQL records, two
original maintenance-plan responses, issuer record, runtime observations,
terminal marker and completion receipt. Altering each input separately
produced eight refusals. The result was `consistent` with
`InstalledAcceptance=not_assessed`. The verifier checks the retained
subset. Live approval, file contents, linked stages, grant authenticity
and the first qualification observation require their own checks.

The comparison uses test code in `cmd/shapebox`. The existing
[rollback comparison](upgrade-installed-inventory-2026-12-31.md)
continues to require rollback evidence. The two formats are distinct.
The following focused tests use generated inputs and require no lab files.

```sh
go test -race -count=1 -tags 'integration ins01vm ins01cycle ins01eligible ins01launch ins01fleet' \
  -run '^TestINS01(CompareForward.*|PeerForward.*)$' ./cmd/shapebox
```

| Evidence | SHA-256 |
| --- | --- |
| Test executable | `65df1972c1a1716c0df5f174c2428a77eed2dedb62c6700d1888ca20c20e3945` |
| Completion receipt | `5fade1003d5aaf0f5d47efd3d2f79aacd16813c71f8146143ee39d44dba3a02d` |
| Terminal marker | `2c1c259e71dd82946ff94c94750fb269b768592993e869ce1b763cccf710f33b` |
| Verification record | `36e2efbd4b63f37abb3d1378c1269e7920388ba6abd26d28112fd96ca0141e01` |
| Inventory evidence | `6fd9acc67e57a6156f81546fb107ca104c69d166269de227bd6a83b5f06c228c` |
| Source inventory | `7350db7a4e579b58f999e418858eda7d0f4e8494fcbbb932d4cb0f0bce3d9d4b` |
| Target inventory | `d4537785be0615ee8b28fb81503fa9141792915f451fcca4b2a1c1fb1b36aa6a` |
| Runtime report | `3b4a2d7df6a06064d7c64350761576a9c4d7395e3c914fb5c459bb395c728001` |
| Comparison input | `ca9d6508e66f97e2e1ff5350bc04b5b29a1c5608ea8a2774b4046f639d449b3c` |
| Comparison result | `2193446031c846e394501b4ed6363935dfae9a10d08284196e78d40701828398` |

## Remaining work

[INS-01](../security/findings-register.md#ins-01) remains open. This
rehearsal covers the forward inventory and duplicate-runtime checks on
one test fixture. A later [interruption after swap](upgrade-installed-interruption-2026-12-31.md)
confirmed the stopped state. Subsequent installed tests verified
[recovery after a controlled reboot](upgrade-installed-reboot-recovery-2027-01-02.md),
[recovery after an abrupt guest reset](upgrade-installed-abrupt-reset-2027-01-02.md),
[completion reporting and retry](upgrade-installed-reporting-2027-01-02.md)
and [supervised marker retirement](upgrade-installed-marker-retirement-2027-01-02.md).
The earlier intermittent refusals and supported operator tooling remain open.
