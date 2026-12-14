# Native ARM64 development Compose acceptance, 13 December 2026

**Passed** on the local Colima engine (Docker 29.2.1, Compose 5.1.3).
The [driver receipt](evidence/current-compose-2026-12-13/acceptance.json)
records the image IDs, Compose file digest and all three extracted ELF hashes.

The [documented build](../control-plane-compose.md#image-build) used
`linux/arm64`, the pinned Go 1.27.3 builder and source revision
`33816106943d793c8a633e9948ff77318dec9f99`. Concurrent changes to tests,
lab scripts and reports were outside the build inputs. The revision is a local
label. No registry signature was verified. The PostgreSQL 16.16 image was
selected by the digest recorded in the receipt.

All six [driver tests](../../scripts/lab/test_compose_acceptance.py) passed.
The [acceptance driver](../compose-acceptance-driver.md) then ran with
`--destroy-on-success` on loopback port 38443. It verified the ARM64 binaries,
fresh initialization, refusal of a second initialization, CA-verified HTTPS
bootstrap and login, and the initial project. Both services had 512 MiB and
one CPU each. PostgreSQL had no published port. The control plane used UID/GID
61003, a read-only root, dropped capabilities and loopback-only publication.

Both service containers were recreated on the same volumes. The authenticated
session and project survived. Teardown removed the project's containers,
networks and three volumes. Existing running container ID/name pairs remained
present and two unrelated containers appeared during the run. The temporary
image tag and private files, including cookies and credentials, were removed.

This run covers the development API and restart path only. Native amd64,
browser operation, node/KVM, production trust, upgrade, rollback and HA
require separate evidence.

## R8 step 12

**Passed** in a second, separate run of the
[Compose rename checks](../runbooks/r8-fresh-install-drill.md#12-compose-surface-15-min-any-docker-host-outside-the-window).
Before initialization, no container (including stopped containers), volume or
network had a `shapebox-dev` name prefix or matching Compose project label.
The loopback port was available. The fresh build used the same revision and
pinned builder above. The native platform was `linux/arm64` in place of the
runbook's amd64 example. The local image ID was
`sha256:7c1f907808f7a837ecbc3e265fb3532590e88c440b2e45dc1e793e1b34466049`.
The PostgreSQL image and Compose digest matched the first run.

The following transcript summarizes the commands and observed output. Each
Compose invocation used `-f packaging/compose.yaml` and the runbook's project
`shapebox-dev` and port 8443. The certificate destination was a new private
directory. The environment and service logs are represented by counts only.

| Command or check | Observed result |
| --- | --- |
| `env` matching `^agents_` case-insensitively | 0 before and after setting the Compose variables |
| `config --quiet` | Exit 0 |
| `config` matching `agents[-_ ]?cloud` case-insensitively | 0 |
| `--profile tools run --pull never --rm --no-deps initialize` | Exit 0, one-shot container `shapebox-dev-initialize-run-591c387aad73` removed |
| `up --pull never -d postgres control-plane` | Exit 0, PostgreSQL healthy |
| `ps --format '{{.Name}} {{.State}}'` | `shapebox-dev-control-plane-1 running` and `shapebox-dev-postgres-1 running` |
| `docker volume ls` filtered by project prefix | `shapebox-dev_config`, `shapebox-dev_database`, `shapebox-dev_database-secret` |
| `docker network ls` filtered by project prefix | `shapebox-dev_backend`, `shapebox-dev_frontend` |
| `exec -T postgres psql -U shapebox -d shapebox -Atc 'select current_database(), current_user'` | `shapebox\|shapebox` |
| `cp control-plane:/run/shapebox/tls.crt` to the private directory | Exit 0 |
| CA-verified `curl` to `https://localhost:8443/healthz` | HTTP 200 |
| `logs --no-color` matching `agents[-_ ]?cloud` case-insensitively | 0 of 58 lines |
| `down --volumes` after ownership checks | Exit 0, remaining project volume count 0 |

No containers, networks or volumes matched the prefix or project label after
teardown. The copied certificate, temporary logs, rendered configuration and
temporary image tag were removed. This result covers the Compose step only.
