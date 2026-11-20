# SYNTHETIC M5 installation inputs (r4, gap G10)

**No M5 installation has run yet.** This directory freezes the inputs whose
*shape* r4 (`InstallM520261120` in `../../m5.go`) is derived from, at
integration `dc9a8800`:

| File | SHA-256 | Bound to |
| --- | --- | --- |
| `m5_lab02_install.py` | `b34e5e28aaba2ba73b0c16bf3226e7c7e9e92c4c93bdfd3a365d709331003f66` | `ToolSHA256`; the journal sequence (`m5ExpectedJournal`), the `data-fs` and `node-prepare` receipt keys (`m5DataFSReceipt`, `m5NodePrepare`) |
| `test_m5_lab02_install.py` | `02958584f78bc3cc7ebfd4325cb7803018d38759b509ab85779abdf69042c903` | `ToolTestSHA256` |
| `checkpoint_transition_handoff.py` | `407fc408beb5d655189a838c15af6aeaac7dfe65ca8b656f5ca92828f72b85ff` | `HandoffToolSHA256`; the handoff receipt keys (`handoffReceipt`, `handoffConfig`) |
| `checkpoint_transition_delivery.py` | `ec0c353235ebdd73622ef86751b37d267cc01f45b504bf30b7af290e8a66b814` | `DeliveryToolSHA256` |

Every run value in `InstallM520261120` (node ID, database and role names,
release A/B and candidate pins, loop device, receipt and handoff hashes, times,
CP account, forwarding IDs, the transition row counts) is synthetic and marked
`SYNTHETIC` there; `M5.Synthetic` is true, so `plan` refuses. After W2 (D),
W3/W4 (F, H) and W5 (I-K) a pin PR replaces them from the evidence, replaces
the tool copies here with the ones that ran (the G3/G7 pin PRs change their
hashes), sets `Synthetic` false, and the r4 binary is built twice from that
merge (runbook M.1). `TestM5SyntheticInputsAreFrozen` binds these files.
