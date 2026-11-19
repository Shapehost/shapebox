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

| File | Kind | Phase |
| --- | --- | --- |
| `teardown-stage.sh` | creates the teardown stage, seals the uploaded binary (`421c981e…`) or the decision record | B |
| `teardown-run.sh` | `plan` (`REVOCATION`, `DATABASE`) or `apply` (`MANIFEST_SHA`) of the pinned teardown, exec'd after its hash check; never names a guarded path | B |
| `teardown-observe.sh` | read-only | B: independent post-teardown observation (`DB=keep\|drop`) |
| `release-stage.sh` | creates the release delivery directory | C |
| `release-verify.sh` | authenticates and extracts the uploaded release; installs nothing | C |
| `desktop-stage.sh` | creates the builder upload directory | C |
| `desktop-admission.sh` | copies the release's guest agent into the stage; checks pins, teardown completion and builder headroom | C |
| `desktop-build.sh` | runs the pinned desktop builder once | C |
| `candidate-verify.sh` | read-only candidate verification and pin output | C |
| `install-stage.sh` | creates the tool directory (`WHAT=dir`) or the empty ticket target (`WHAT=ticket`) | D |
| `install-seal.sh` | makes the uploaded tool and public key root `0400`; checks the tool hash | D |
| `install-tool.sh` | runs one install-tool subcommand with fixed arguments | D |
| `fetch.sh` | prints the public server CA or (secret) the bootstrap token | D |
| `node-plan.sh` | installer preflight and `service-plan` | D |
| `node-apply.sh` | `service-apply` of the reviewed plan (`ATTEMPT=apply\|replay`) | D |

Mac side:

- `tunnel-supervisor.sh <install-dir> <name>` — the owned foreground tunnel
  (`ssh -N -T -L 127.0.0.1:18443:127.0.0.1:18443`), logging to
  `<install-dir>/tunnel-<name>.jsonl`. Close it by killing the recorded
  `supervisor_pid`.
- `bootstrap_redeem.py` — the single `POST /v1/bootstrap` redemption. Needs a
  Python with TLS 1.3 (uv `python3.12`).

Tests: `/usr/bin/python3 -B -m unittest discover -s scripts/lab -p test_m3_lab02_fresh.py`
(about 10 s, no network, no root). Pins are in the runbook's
[pin table](../../../docs/runbooks/m3-lab02-fresh-cycle.md#pins-of-the-committed-fresh-cycle-files).
