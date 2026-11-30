# M5 W2‴ installation inputs (r4, gap G10): the tools that ran

The W2‴ installation (REV_S4 step 8) ran on lab02 in runbook part D on
2026-11-30 (`docs/reports/m5-lab02-w2ppp-2026-11-30.md`). It is a fresh
install from release A4 (`REV_S4` `1931f0d5`). This directory freezes the
exact bytes that r4 binds as `InstallM520261130` in `../../m5.go`; that
installation is `CurrentM5` (REV_S4 step 9, the success-path binding):

| File | SHA-256 | Bound to |
| --- | --- | --- |
| `m5_lab02_install.py` | `784d3044b9a551eece1a834a743ce9205ec27f962e274712be11d08b5b5669ca` | `ToolSHA256`: `TOOL_SHA` of the REV_S4 step-6b pins PR (the G3 row at #799's merge `254175f3`), sealed by W2‴'s `install-seal.sh` (79,280 B). Also the journal sequence (`m5ExpectedJournal`) and the `data-fs` and `node-prepare` receipt keys (`m5DataFSReceipt`, `m5NodePrepare`) |
| `test_m5_lab02_install.py` | `dfa26a4298da6c75727bbea649f331475abb7d37c7be0870ed8d9853a6cfd010` | `ToolTestSHA256`, at its pin (`254175f3`). W2‴ did not upload it, and r4's rule for it is `Optional` |
| `checkpoint_transition_handoff.py` | `407fc408beb5d655189a838c15af6aeaac7dfe65ca8b656f5ca92828f72b85ff` | `HandoffToolSHA256` (`HT`, sealed at W4‴ H.1; unchanged since the first install). Also the handoff receipt keys (`handoffReceipt`, `handoffConfig`) |
| `checkpoint_transition_delivery.py` | `ec0c353235ebdd73622ef86751b37d267cc01f45b504bf30b7af290e8a66b814` | `DeliveryToolSHA256` (`DT`, sealed again at W3‴ F.0; unchanged) |

`TestM5InstallInputsAreFrozen` requires each live file under `scripts/lab/`
to equal its copy here **byte for byte**, with no exception: step 9 ends the
REV_S4 step-6b allowance (the release-pin regions). A change to any of them
needs its own re-pin and a new frozen copy. The earlier copies are history:
- `../install-m5-20261127/` stays bound to `InstallM520261127` (W2″, torn
  down by M-C). It may differ from this directory only inside the G3 tool's
  release-pin regions (REV_S4 step 6b made no other change).
- `../install-m5-20261122/` stays bound to `InstallM520261122` (W2′, torn
  down by M-B). It may differ from `../install-m5-20261127/` only inside the
  release-pin regions and by exactly the two `m5REVS3Rewrites` of the test.
- `../install-m5-20261121/` stays bound to `InstallM520261120` (the first
  install, torn down by M-A). It may differ from `../install-m5-20261122/`
  only inside the release-pin regions.

W2‴ (D) filled the run values in `InstallM520261130`, and W1‴ filled the
release A4/B4 directories and helpers. Values that only later windows give are
listed in `M5Spec.Pending` and hold stand-ins:
- the proof's G4 record and the re-sealed delivery stage (W3‴);
- the handoff stage, run name and hashes (W4‴);
- the transition row counts (W5‴), held at `m5RerunSuccessTransition`.

`plan` and `apply` refuse while `Pending` is not empty. The r4 pin PR after
W5‴ fills these values (runbook M.0, "r4 pin PR checklist") and empties
`Pending`. M.1 then builds the binary twice from that PR's merge.
`TestM5PendingValuesAreTheOnlyStandIns` binds the spec to `Pending`.
`TestM5W2pppRecordedValues` binds it to the W2‴ and W1‴ reports.
