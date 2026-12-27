# Format 4 compatibility of pinned lab payloads, 15 December 2026

**Hold eleven payloads for format 4.** All fifteen shell files in the
five directories below matched the SHA-256 values in their seven runbooks
at `2d234e9d506026b3b94ff4f6340d4d3ebee87de9`. Eleven address an earlier
installation layout. An absent legacy unit can yield a refusal or a
misleading observation. A legacy unit that still exists could direct a
fault at the wrong service. No payload was executed or changed.

## What differs

The [installer](../../internal/serviceinstall/plan.go) uses
`shapebox-helper.service`, `shapebox-node.service` and
`/etc/shapebox-services`. The [unit definitions](../../internal/serviceinstall/units.go)
and [cgroups](../../internal/serviceinstall/memory.go) use the same names.
The [helper socket](../../internal/serviceinstall/apply.go) is
`/run/shapebox-helper/helper.sock`. The [diagnostic header](../../internal/localhelper/checkpoint_resume_diagnostic.go)
is `X-Shapebox-Failure-Cause`.

| Assignment and runbook | Pinned shell file and lines | Conflict on the candidate |
| --- | --- | --- |
| [L01H](../runbooks/ckp22-host-stack-drill.md) | [ckp22-observe.sh](../../scripts/lab/ckp22_lab02/ckp22-observe.sh) 50, 96, 526 | The state allowlist excludes the default data root. Even with the lab data override, the smoke profile and both unit probes use the earlier layout. |
| [L02](../runbooks/m3-fault-drivers-p1-s1-v1-n1.md) | [n1-node-partition.sh](../../scripts/lab/m3_fault_psvn/n1-node-partition.sh) 71 | The MainPID and cgroup membership checks refer to the legacy node. |
| L02 | [p1-guest-parser.sh](../../scripts/lab/m3_fault_psvn/p1-guest-parser.sh) 60 | The persistent VM leaf is derived from the legacy helper cgroup. |
| [L04](../runbooks/lw4-create-family-kills.md) | [lw4-ops10-observe.sh](../../scripts/lab/lw_lab02/lw4-ops10-observe.sh) 48, 106 | The cgroup and process probes used to compare metrics refer to the earlier helper. |
| [L05](../runbooks/checkpoint-fault-gates.md) | [lw5-helper-kill.sh](../../scripts/lab/lw5_lab02/lw5-helper-kill.sh) 90–93 | The unit, cgroup and smoke profile select the earlier helper. |
| L05 | [lw5-stale-grant.sh](../../scripts/lab/lw5_lab02/lw5-stale-grant.sh) 60–67, 223, 266 | The unit, cgroup, profile, helper config and socket differ. Even after correcting paths, the response lookup would miss the typed failure cause. |
| [L06](../runbooks/lw6-hostile-guest-network.md) | [lw6-net-observe.sh](../../scripts/lab/lw_lab02/lw6-net-observe.sh) 39 | Network observations read the legacy smoke profile. |
| [L07](../runbooks/lw7-oom-drill.md) | [lw7-observe.sh](../../scripts/lab/lw_lab02/lw7-observe.sh) 44–45 | Memory and unit observations address the earlier helper and node. |
| L07 | [lw7-memory-max.sh](../../scripts/lab/lw_lab02/lw7-memory-max.sh) 85–87 | The helper and cgroup used for memory limits differ. |
| [L09](../runbooks/object-store-provider-acceptance.md) | [lw9-store-partition.sh](../../scripts/lab/lw9_lab02/lw9-store-partition.sh) 110–111 | The node unit and its credential directory use the earlier name. |
| L09 | [lw9-upload-kill.sh](../../scripts/lab/lw9_lab02/lw9-upload-kill.sh) 65–66 | Both the unit and the node cgroup used for process attribution differ. |

The scan found none of these five literal references in
`lw4-mem-balloon.sh`, `lw5-dm-fsync.sh`, `lw7-cp-vmm-exit.sh` or
`lw9-store.sh`. These four still require review of inputs, target identity,
permissions and recovery. The scan omits full-line comments and cannot
recognize arbitrary computed names or establish that a line executes.
The table includes manual review of how the matching values are used.

## Reproduction and limits

From a clean checkout containing [the reviewer](../../scripts/lab/review_format4_payloads.py)
at `e9aca10bf`, run the commands separately.

```sh
python3 -IB scripts/lab/test_review_format4_payloads.py
python3 -IB scripts/lab/review_format4_payloads.py
```

The two tests passed on Python 3.9.6 and 3.12.13, including changed bytes,
missing or repeated pins and an extra file. The five existing pin suites
passed all 16 cases on Python 3.12.13. The reviewer returned **1** for
the eleven matches. Exit 2 indicates an incomplete comparison. Exit 0
means no known literal matches. The reviewer reads the checkout directly
and provides no installation or dispatch authorization.

For a new installation, prepare separate reviewed format 4 payloads and
publish their pins after merge. Keep historical inputs intact. In
particular, distinguish [the permitted lab data override](../../scripts/lab/release_n_lab02_install_v4.py)
from the installed config directory, and preserve the hashed identifiers
and baseline source in [hoststack](../../internal/hoststack/hoststack.go).
The missing sanction and stack-change payloads still block L01H. Each
installed assignment retains its own prerequisites and approval scope.

## L01H observer preparation

The [offline derivation](../../scripts/lab/ckp22_format4.py) at
`8c92db0cd` checks the original observer's full SHA-256 before applying
single-occurrence substitutions. It derives one read-only candidate per
[format 4 data layout](../runbooks/release-n-format4.md#bind-the-lab-data-mount).
Each candidate admits exactly one state directory. Both use the installed
Shapebox smoke profile and unit names. Neither accepts the M5 runtime
directory. The existing lab02 identity checks, database selection,
read-only SQL, stack hash domain and baseline source are unchanged.

The candidate requires a successful unit query with `LoadState=loaded`
and all four requested state and process fields. The JSON omits the
tail of a failed control-plane query. Treat the full observation and
any diagnostics as private. Even a complete observation can show an
inactive unit or a disagreement between the observer and control plane.
It does not establish health, freshness, host approval or stack sanction.

Run the Python checks with each interpreter in the trusted checkout.
Compare the output with the current rows below. The command-line tool
prints only the candidate digests and has no transport.

```sh
python3 -IB scripts/lab/test_ckp22_lab02_pins.py
python3 -IB scripts/lab/test_ckp22_format4.py
python3 -IB scripts/lab/ckp22_format4.py
go test -count=1 ./internal/hoststack
```

| Layout and revision | Candidate SHA-256 for comparison only |
| --- | --- |
| Default, 16 December `8c92db0cd` | `2a679b1ba0a9a6b88903cb76915ebbd400628b2b7437e295cc1b9122f6e1feff` |
| Lab XFS, 16 December `8c92db0cd` | `67e4d774b779d5e860a68f31dc043bc4156a5c9450dd09d0d52fccf37684637a` |
| Default, historical `a4dc92da9` | `b1d4a6c390e930f429c6fba3e8de0cc2c6526c90c98a3fcb66cb89daaf0a3b09` |
| Lab XFS, historical `a4dc92da9` | `a7a35acd0422d594f3b428deef5b144ea4f7401cb36a067ddfa6fb902aa4fa76` |

On 16 December, Python 3.9.6 and 3.12.13 produced identical current
digests and each passed all six fixture tests and four original pin tests.
The Go hoststack tests passed. The two new tests cover mountinfo parsing.
Both layouts preserved exact mount target matches when paths contained
Unicode separators, carriage returns or invalid UTF-8. On the default
layout, empty, truncated or malformed input caused a refusal and left
both artifacts' mount-point status unknown.

At `a4dc92da9`, the same interpreters agreed on the historical digests and passed all four
[fixture tests](../../scripts/lab/test_ckp22_format4.py). The tests used
a relocated tree, fake PostgreSQL and systemd commands, and synthetic
host inputs. Both layouts rejected the wrong root, host and user. A
matching baseline agreed with the control plane. A changed kernel
produced a disagreement against the unchanged report. Missing units and
a failed query produced refusals. The four original pin tests and Go
hoststack tests passed.

The eleven original mismatches above remain. These candidates have
[separate offline comparison pins](../runbooks/ckp22-format4-observer-pins.md).
Independent comparison of the source edits at merge `607396f94`
reproduced both 16 December hashes. See the [revised comparison](#l01h-report-presence-and-baseline-reads)
for the current candidates. No live inspection, stack change or sanction occurred.

## L04, L06 and L07 read-only observer candidates

The [offline generator](../../scripts/lab/lw_observers_format4.py)
accepts exactly three original observer names and SHA-256 values. It checks
the service contract, retains the lab02 hostname and SMBIOS gates and prints
only comparison digests. It does not derive fault actions.

| Observer | Candidate SHA-256 for comparison only |
| --- | --- |
| L04 OPS-10 | `8d5575c6a1be99173fd59f93a19104b9ef9dbe195a98184087612d25b2000f2e` |
| L06 network | `460debe64b91ab64b387c941af72b8b878371186c840415fc342de4ba3430a29` |
| L07 memory | `26cb149359aa17c2c0a9a12d2546fb84586f0acc498343ff7fc0dd27b4d5705e` |

On 27 December the revised L06 generator at `9aca0cf32` produced
`db565068d4e6401a4796bf6bba7c5f1aaa578a44a75205617e38231456ddd105`
in [hosted job 161034496391](https://github.com/Shapehost/shapebox/actions/runs/52080080666/job/161034496391).
The export test stopped because this report contained only the earlier
network digest above. The [updated comparison pins](../runbooks/lw-format4-observer-pins.md)
cover the revised limit and interface checks. Offline comparison only.
No dispatch is authorized.

- L04 samples the current helper unit and delegated cgroup. It refuses
  redirects and differing helper PIDs across samples. Nonfinite metrics
  appear as JSON `null` and cannot satisfy a comparison. A repeated
  metric with the same label text in either scrape causes refusal, even
  if the second reading would have satisfied the check. Each filesystem
  label must occur only once so that one path cannot mask another.
  At `60346d2b1` the fresh
  [installer](../../scripts/lab/release_n_lab02_install_v4.py) excludes
  `metrics_listen` from its exact node input fields. The [node](../../cmd/node-agent/main.go)
  only starts the listener when configured. Record **not configured** for
  OPS-10 on that input. Enabling metrics requires separate configuration
  review before the window, as specified in the L04 runbook. The
  [subsequent offline opt-in](../runbooks/release-n-format4.md#optional-ops-10-node-metrics)
  requires matching approval and node settings. The default stays off.
- L06 reads the current smoke profile, rejecting a final symlink and
  requiring a regular file of 1 byte to 1 MiB. Claim reads are nonblocking
  and require complete regular files of 1 byte to 64 KiB before hashing.
  Empty command output and malformed IP lists cause refusal. An empty
  route list is valid. The observer requires a single tap0 link with a
  positive interface index and a MAC address. It checks host and namespace
  conntrack readings as unsigned integers. It validates neighbour addresses
  and checks that any IPv6 address rows belong to tap0, with well-formed
  addresses and prefix lengths. Empty filtered address lists remain valid.
  The runtime still uses the existing namespace, nftables and veth prefixes.
- L07 reads the current helper cgroup and both units and journals. It
  requires loaded units with all requested properties present and nonempty.
  It refuses command output over 8 MiB while reading and applies a single
  20-second deadline per command to both output and exit. On overflow or
  timeout it stops only its own command. Missing OOM or memory statistics
  and duplicate counters cause refusal. The observer reads through EOF
  within each file limit. An empty or malformed swap inventory yields
  `unknown` and a refusal. A header with no device rows is a valid read.
  Boot IDs must have the Linux UUID format. Only limit files can report
  `max`. Current and peak usage require numeric values. A complete sample
  alone cannot prove service health or OOM recovery.

Reproduce from a trusted checkout.

```sh
python3 -IB scripts/lab/test_lw_lab02_pins.py
python3 -IB scripts/lab/test_review_format4_payloads.py
python3 -IB scripts/lab/test_lw_observers_format4.py
python3 -IB scripts/lab/lw_observers_format4.py
go test -count=1 ./cmd/node-agent -run '^Test(HelperPollDeltas|HelperPollLoop|RelayTrafficMetrics|CgroupAndFilesystemObservation)$'
```

All fifteen [fixture tests](../../scripts/lab/test_lw_observers_format4.py)
passed on Python 3.9.6 and 3.12.13 with identical candidate digests.
They used relocated files, fake commands and a loopback HTTP server.
The three historical pin tests, two inventory tests and selected node
tests passed. The eleven original findings remain. The
[offline comparison pins](../runbooks/lw-format4-observer-pins.md) record
independent review of all three host observers. Dispatch still requires
separate approval, publication and a matching installation. No live observation, configuration change or fault
injection took place.

## L07 control-plane exit observer

The [separate offline derivation](../../scripts/lab/lw7_cp_format4.py) checks
the historical SHA-256 of `lw7-cp-vmm-exit.sh`. This observer was outside
the eleven layout conflicts. Its comparison digest is
`f09315011d5b0fe342a3744ddeb38cc7bcdc121da457a0e5288267339afd2564`.

The candidate rejects repeated fixture IDs before querying PostgreSQL.
It keeps the host checks, database selection and read-only transaction.
It reports machine rows only when each requested ID occurs exactly once
and no other machine appears. The observer requires a UTC query timestamp
and checks every exit for a valid operation ID, a class from migration
0077 and ordered UTC timestamps before limiting the output to 16 rows.
Results pass through a pipe, and failures
omit raw database diagnostics. Keep successful observations private.
They include machine identities, reservation data, exit counts and up to
16 recent exits per machine. An exit record alone cannot prove recovery.

Reproduce in a trusted checkout.

```sh
python3 -IB scripts/lab/test_lw_lab02_pins.py
python3 -IB scripts/lab/test_lw7_cp_format4.py
python3 -IB scripts/lab/lw7_cp_format4.py
```

The six [fixture tests](../../scripts/lab/test_lw7_cp_format4.py) used a
relocated filesystem and fake database commands. They passed alongside
the historical pin tests on Python 3.9.6 and 3.12.13. No live database
or lab was contacted. The fourth [offline comparison pin](../runbooks/lw-format4-observer-pins.md)
covers this SQL observer. Dispatch still requires a separate pin and an
approved matching installation.

## Export private L04, L06 and L07 copies for offline review

The [exporter](../../scripts/lab/export_lw_observers_format4.py) accepts
the three expected digests on standard input. Prepare the comparison file
independently from the reviewed table above. Use one ASCII line per row in
table order, with the original filename, one space, the lowercase SHA-256
and a final LF on every line. The filenames in order are
`lw4-ops10-observe.sh`, `lw6-net-observe.sh` and `lw7-observe.sh`.
Do not pipe generator output into the check. That would compare the
candidate with itself.

From the trusted checkout, set `REVIEW_PARENT` to an existing, exclusively
controlled directory outside the checkout, owned by the reviewer with mode
0700. Use an absolute path for it and for `EXPECTED`, the retained comparison
file. Run as the reviewer.

```sh
python3 -IB scripts/lab/test_export_lw_observers_format4.py
exporter="$PWD/scripts/lab/export_lw_observers_format4.py"
(
  cd "$REVIEW_PARENT" && python3 -IB "$exporter" < "$EXPECTED"
)
```

All three hashes must match before creation. Only a fresh
`lw-format4-review` directory is accepted. The exporter checks its mode
0700 and verifies the exact three regular, single-link, mode 0600 copies
by reading them back before echoing the digest list. Accept only exit zero.
After a failure, disregard any partial output and retry in a fresh private
parent. The exporter never removes or replaces a destination.

These are non-executable review copies. This step neither publishes
dispatch pins nor changes the runbook sources. Keep the existing hold
until independent dispatch review and separate publication of the dispatch pins.

## Comparison recheck on 16 December

The two [CKP-22 comparison rows](../runbooks/ckp22-format4-observer-pins.md)
matched on Python 3.9.6 and 3.12.13. Both interpreters passed four original
pin tests, six relocated observer tests, two new comparison tests and the
four-row LW observer comparison. The Go hoststack suite passed.

The historical fixture inserts its resolved path into a shell pattern
and checks the state directory group against the invoking group. A path
with spaces failed shell parsing, including through a symlink. A scratch
directory inheriting another group failed the identity check. The rerun
used a private, space-free temporary parent with the invoking group.
No historical payload or fixture changed. All observations were offline.

## L01H report presence and baseline reads

On 17 December, the [generator](../../scripts/lab/ckp22_format4.py) at
`9b970b5a4d7beb58fd93fbf3dbd65d67e7a204ab` changed both [comparison
digests](../runbooks/ckp22-format4-observer-pins.md). The original
observer and its pins remain unchanged.

PostgreSQL projects both a missing host stack and an explicit JSON null
as null inside the node object. The revised query also returns a Boolean
indicating whether the field was present. Both generated read-only
transactions ran against a disposable PostgreSQL 16.16 database with
migrations through 0107. Each distinguished an omitted field, an explicit
null and an unbaselined report for a synthetic node with no machines.

In a separate [control-plane test](../../internal/machines/host_stack_integration_test.go),
`TestHostStackStoredNullIsNotAbsence` wrote JSON null directly to model
an invalid stored capability. Resume returned `host_stack_unverified`.
After a heartbeat omitted the field, a fresh resume request was admitted.
`TestHostStackGuardRefusesResumeAndShowsInMaintenancePlan`, the hoststack
unit tests and integration vet for machines also passed.

Python 3.9.6 and 3.12.13 produced identical digests per layout. Each
passed nine relocated fixture tests and six pin tests. Both layouts
accepted a leap day, rejected impossible dates and times, completed short
reads and reported an unverified stack when the baseline disappeared
after inspection. The host inputs, unit queries and database responses
in the relocated tests were synthetic.

L01H remains on hold. The [sanction candidate](../runbooks/ckp22-sanction-review.md)
still requires independent review and published pins. The stack-change
and restore tooling and installed evidence remain open. No live lab
host or retained baseline was used.
