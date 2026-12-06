# M5-H9 purge payloads (lab02) and the Mac helper

The purge of the secret files an r4 M5 teardown archived (M5-H9 = archive,
then purge). The procedure is
[M5-H9: purge of the archived secrets](../../../docs/runbooks/m5-lab02-installed-transition.md#m5-h9-purge-of-the-archived-secrets);
the lab02 tool is `cmd/lab-m5-purge` (`internal/m5purge`). Each lab02 payload
takes `TEARDOWN=m-a` (the M-A abandon teardown, anchors `m5-20261120`; its
part L ran on 22 November), `TEARDOWN=m-b` (the M-B abandon teardown of
the W2′ install, anchors `m5-20261122`, bound with its exact rows; its part
L ran on 24 November), `TEARDOWN=m-c` (the M-C abandon teardown of the W2″
install on r4's accept-loss route, anchors `m5-20261127`, bound with its
exact rows: no `lab-fs` in the data anchor, nothing of the lab filesystem
to purge; its part L ran on 30 November), `TEARDOWN=m-d` (the M-D abandon
teardown of the W2‴ install, anchors `m5-20261130`, bound with its exact
rows and two required lab files that plan lists and refuses without) or
`TEARDOWN=w6` (the W6 success-path teardown of the REV_S5 reinstall, the
W2⁗ install, anchors `m5-20261204`, bound with its exact rows; the archived
guest console tail `helper-console` is kept, not purged). While `PURGE_SHA` is `<pinned at merge>` (after a binding change,
before its pins PR) `purge-stage.sh WHAT=binary` and `purge-run.sh` refuse.

| Payload | Effect | What it does |
| --- | --- | --- |
| `purge-stage.sh` | mutating, refuses a rerun (`dirs`) | `WHAT=dirs`: creates `/opt/agents-cloud-lab/m5-purge-<archive>/purge-r1/` once the teardown receipt exists; `WHAT=binary`: seals the uploaded `lab-m5-purge` (pin `PURGE_SHA`, root `0500`, single link, alone in its directory, hash checked) |
| `purge-run.sh` | mutating (`apply` unlinks the planned files); `plan` writes only the tool's private plan | `ACTION=plan` (`MANIFEST_SHA`, `ANCHORS` from the teardown report; the anchors must be exactly the teardown's four, in r4's order) or `ACTION=apply` (`PLAN_SHA`) of the pinned binary, exec'd after its hash and mode checks |
| `purge-observe.sh` | read-only | `WHEN=before\|after`: lists the four anchors, `lab-fs` included when the teardown archived one (names, identities, sha256 of files, never contents; ticket hashes withheld; no directory sizes), with `class=` tags for the allowlisted secrets and `keep=guest-data` for the kept guest data; summarises every other recovery anchor stat-only and the teardown state by hash; ends with `secret_matches=<n>` |

`mac-secret-purge.py observe|plan|apply` (Mac, `/usr/bin/python3 -I`): part M,
the allowlisted, journaled purge of one installation's
`~/.local/share/agents-cloud-tools/m5-lab02-<name>/private` in place
(passwords, `bootstrap.token`, `node.ticket`, `m5-forward-key`,
`state-*/session.json`).

Tests: `scripts/lab/test_m5_lab02_purge.py` (payload refusals, relocated runs,
the observation's class table against the Go table's vectors, the Mac
helper) and `scripts/lab/test_m5_purge_pins.py` (the runbook's pin rows).
