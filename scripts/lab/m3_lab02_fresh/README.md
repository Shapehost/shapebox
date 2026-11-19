# lab02 fresh-cycle payloads and Mac helpers

Used only by [the lab02 fresh-cycle runbook](../../../docs/runbooks/m3-lab02-fresh-cycle.md):
step-4 teardown observation, the new signed release and desktop candidate, and the
fresh installation. They replace the private, uncommitted step-2 payloads under
`agents-cloud-tools/m3-lab02-20261117` and `m3-lab02-install-20261118`, which had
that run's paths and pins written in.

Every lab02 payload is sent once through the UUID-pinned QGA runner
(`qga.py <new-evidence-dir> < composed.sh`). The operator **prepends** the
`KEY=VALUE` lines named in the file's header; the composed payload is what is
sent, and the report records its SHA-256 next to the file's pin. Each payload:

1. validates every prepended value with a fixed pattern and refuses
   (`refused: …`, exit 2) before anything else runs;
2. checks root, the hostname `agents-cloud-m0-02` and the SMBIOS UUID
   `cb9d447f-5fc1-4e42-9358-4db0d7925d83`;
3. refuses an existing target instead of adopting it.

| File | Kind | What it does | Phase |
| --- | --- | --- | --- |
| `teardown-stage.sh` | mutating, refuses a rerun (`dirs`, `bindir`) | creates the teardown stage (`dirs`), or only `teardown-r2/` in the stage the refused 19 November plan left (`bindir`, which refuses any other content); seals the uploaded r2 binary (pin `TEARDOWN_SHA`, root `0500`, single link, hash checked) or the decision record (the tool's own rules) | B |
| `teardown-run.sh` | mutating (`apply`); `plan` writes only the tool's private manifest | `plan` (`REVOCATION`, `DATABASE`) or `apply` (`MANIFEST_SHA`) of the pinned r2 teardown, exec'd after its hash, mode and boot checks; never names a guarded path | B |
| `teardown-observe.sh` | read-only | independent post-teardown observation (`DB=keep\|drop`) | B |
| `teardown-fc2-stage.sh` | mutating, refuses a rerun (`dirs`) | fresh-cycle 2: creates `m3-teardown-20261119/teardown-r3/` (`dirs`); seals the uploaded r3 binary (pin `TEARDOWN_SHA`, root `0500`, single link, alone in its directory, hash checked) | fresh-cycle 2 teardown |
| `teardown-fc2-run.sh` | mutating (`apply`); `plan` writes only the tool's private manifest | fresh-cycle 2: `plan` (`DATABASE`; the revocation path is fixed to `revoked`) or `apply` (`MANIFEST_SHA`) of the pinned r3 teardown, exec'd after its hash, mode and boot checks; never names a guarded path | fresh-cycle 2 teardown |
| `teardown-fc2-observe.sh` | read-only | fresh-cycle 2: independent post-teardown observation (`DB=keep\|drop`, `CP_ID` from the plan's receipt-bound account) | fresh-cycle 2 teardown |
| `purge-stage.sh` | mutating, refuses a rerun (`dirs`) | H3′: creates `m3-purge-20261119/purge-r1/` once the 19 November teardown receipt exists (`dirs`); seals the uploaded purge binary (pin `PURGE_SHA`, root `0500`, single link, alone in its directory, hash checked) | H3′ purge |
| `purge-run.sh` | mutating (`apply` unlinks the planned files); `plan` writes only the tool's private plan | H3′: `plan` (`MANIFEST_SHA`, `ANCHORS` from the teardown report) or `apply` (`PLAN_SHA`) of the pinned `lab-m3-purge`, exec'd after its hash and mode checks | H3′ purge |
| `purge-observe.sh` | read-only | H3′: lists the four `m3-20261119` anchors (names, identities, sha256, never contents; ticket hashes withheld) with `class=` tags for the allowlisted secrets, summarises the retained `m3-20261118` anchors and the teardown state (`WHEN=before\|after`) | H3′ purge |
| `release-stage.sh` | mutating, refuses a rerun | creates the release delivery directory | C |
| `release-verify.sh` | mutating (stage only), refuses a rerun once extracted | authenticates and extracts the uploaded release; refuses any extra upload; the companion runs only after the bootstrap verified it; installs nothing | C |
| `desktop-stage.sh` | mutating, refuses a rerun | creates the builder upload directory | C |
| `desktop-admission.sh` | mutating (build stage only), idempotent | copies the release's guest agent into the stage; checks pins, teardown completion and builder headroom | C |
| `desktop-build.sh` | mutating, refuses a rerun (`build.started`) | runs the pinned desktop builder once | C |
| `candidate-verify.sh` | read-only | candidate verification and pin output | C |
| `install-stage.sh` | mutating, refuses a rerun | creates the tool directory (`WHAT=dir`) or the empty ticket target (`WHAT=ticket`) | D |
| `install-seal.sh` | mutating (tool directory only), idempotent | makes the uploaded tool and public key root `0400`; refuses any other file; checks the tool hash | D |
| `install-tool.sh` | `preflight` read-only; other steps mutating, one-shot (the tool refuses its own paths) | runs one install-tool subcommand with fixed arguments | D |
| `fetch.sh` | read-only (`bootstrap-token` output is secret) | prints the public server CA or the bootstrap token | D |
| `node-plan.sh` | writes only the plan file, refuses a rerun | installer preflight (stops on failure) and `service-plan` | D |
| `node-apply.sh` | mutating (product replay is idempotent) | `service-apply` of the reviewed plan (`ATTEMPT=apply\|replay`) | D |

Mac side:

- `tunnel-supervisor.sh <install-dir> <name>` — the owned foreground tunnel
  (`ssh -N -T -L 127.0.0.1:18443:127.0.0.1:18443`), logging to
  `<install-dir>/tunnel-<name>.jsonl`. Close it by killing the recorded
  `supervisor_pid`.
- `mac-secret-purge.py observe|plan|apply` — H3′ part M: the allowlisted,
  journaled purge of the retired 19 November operator secrets in
  `agents-cloud-tools/m3-lab02-install-20261119-retired` (passwords, bootstrap
  token, ticket copy, task SSH private key, `state-*/session.json`). It never
  moves files, and plan/apply refuse while any of those names is still in
  `m3-lab02-install-20261119/private` (H10). `/usr/bin/python3 -I` (3.9) only;
  it refuses otherwise.
- `bootstrap_redeem.py` — the single `POST /v1/bootstrap` redemption. Needs a
  Python with TLS 1.3 (uv `python3.12`), run with `-I` (it refuses otherwise); it
  ignores every proxy setting.

Tests: `/usr/bin/python3 -B -m unittest discover -s scripts/lab -p test_m3_lab02_fresh.py`
(about 40 s, no network, no root). Besides the value checks, they run each
mutating payload past its host check on a relocated temporary root with fakes
for the GNU-only and root-only tools, so every later refusal is exercised. Pins are in the runbook's
[pin table](../../../docs/runbooks/m3-lab02-fresh-cycle.md#pins-of-the-committed-fresh-cycle-files).
