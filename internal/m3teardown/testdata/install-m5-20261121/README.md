# M5 installation inputs (r4, gap G10): the tools that ran

The M5 installation ran on lab02 in W2 (runbook part D, 2026-11-21,
`docs/reports/m5-lab02-w2-2026-11-21.md`). This directory freezes the exact
bytes r4 (`InstallM520261120` in `../../m5.go`) is bound to:

| File | SHA-256 | Bound to |
| --- | --- | --- |
| `m5_lab02_install.py` | `273c19d54d901aacd29976558852251e2fbe75d37c37bad07a6d04bdaaa604a3` | `ToolSHA256` (the G3 pin PR #527's bytes, sealed by W2's `install-seal.sh`); the journal sequence (`m5ExpectedJournal`), the `data-fs` and `node-prepare` receipt keys (`m5DataFSReceipt`, `m5NodePrepare`) |
| `test_m5_lab02_install.py` | `dc544891b713d1f51d4eb4e3f07da978d6af16ff2c88bdc99a5242d274fd7eff` | `ToolTestSHA256` (its pin; W2 did not upload it, and r4's rule for it is `Optional`) |
| `checkpoint_transition_handoff.py` | `407fc408beb5d655189a838c15af6aeaac7dfe65ca8b656f5ca92828f72b85ff` | `HandoffToolSHA256` (`HT`, sealed at W4 H.1); the handoff receipt keys (`handoffReceipt`, `handoffConfig`) |
| `checkpoint_transition_delivery.py` | `ec0c353235ebdd73622ef86751b37d267cc01f45b504bf30b7af290e8a66b814` | `DeliveryToolSHA256` (`DT`, sealed at W3b F.0) |

The run values from W2 (D) and W3/W3b (the delivery stage, the settled W3b G4
record) are filled in `InstallM520261120`. The values only later windows give
are listed in `M5Spec.Pending` and hold stand-ins: the proof's G4 record (W3c),
the handoff stage, run name and hashes (W4) and the transition row counts
(W5). `plan` refuses while `Pending` is not empty. The r4 pin PR after W5 fills
them (runbook M.0, "r4 pin PR checklist"), empties `Pending`, and M.1 builds
the binary twice from its merge. `TestM5InstallInputsAreFrozen` binds these
files; `TestM5PendingValuesAreTheOnlyStandIns` and `TestM5RecordedValues` bind
the spec to `Pending` and to the window reports.
