# M1 development control-plane Compose validation — 2026-11-14

Status: image build and initial volume/database checks observed; application startup and browser/persistence acceptance remain pending. This report does not qualify production container distribution, HA, or completion of M1-03.

The tested Docker host is aarch64; the control-plane runtime image targets Linux amd64 and runs through emulation. Results must not be presented as native-amd64 host performance or a separately qualified arm64 runtime.

## Attempt ledger

The first image build at `23149b` passed but emitted a required-ARG/default warning. The pinned default build-image digest correction at source `9db74fd516e386922fa87444038dd1bf4ad1dae5` then built cleanly without that warning. The independently selected Go image remains pinned; the default is not a mutable tag.

Fresh initialization passed with only CHOWN added to the dropped capability set. A second initialization correctly refused the existing volumes. PostgreSQL16 became healthy with no database host port published. The control plane exited with database initialization failure; no successful application/browser startup is claimed.

Diagnosis confirmed that copying the CA file with `COPY --chmod=0444` left `/etc` mode0444 in the scratch image. Although Docker's `/etc/resolv.conf` file itself was0644, UID61003 could not traverse its parent. Go DNS fell back to `[::1]:53` and received connection refused. This is an image filesystem permission bug, not a reason to weaken protected secret ownership or run the application as root.

The explicit rootfs correction uses directories0755 and certificate0444. It rebuilt successfully and the control plane served while PostgreSQL remained healthy. A second gate then failed: with only an internal Docker network, requested host binding127.0.0.1:52318 was not published (`NetworkSettings.Ports` reported8443:null). No bootstrap had occurred. The Compose correction adds a normal frontend bridge only to the control plane, retaining its literal loopback binding and internal backend connection. PostgreSQL and bootstrap remain backend-only; initialization has no network. This gives the development control plane normal outbound access, not full network isolation. Host HTTPS/browser/persistence and final cleanup remain pending; the retry reuses the owned initialized volumes after the previous driver terminates. The eight existing local containers have been untouched so far; final before/after preservation evidence has not yet been supplied.

## API success followed by browser memory failure

After the frontend correction, actual HTTPS API bootstrap, single-use refusal, local recovery, old-session revocation, old-password denial and new-password login passed on image source `34f4bc`. The first browser load then failed: the control-plane container reported `OOMKilled: true`, exit137 under its 512 MiB cap on the aarch64 host running amd64 emulation. This failed combined attempt is not readiness evidence.

The Compose correction adds explicit Go GC targets (`GOMEMLIMIT`192MiB control plane,96MiB bootstrap,64MiB initializer) and `GOMAXPROCS=1`, with all hard container limits unchanged. These targets are not RSS limits. Argon2 parameters remain unchanged. The executor will recreate the owned stack with its existing database/configuration, verify recovery, and rerun browser acceptance plus bounded repeated API logins. Per-container peak-memory evidence is pending where available.

## Evidence handling and remaining gates

Qualification state contains protected runtime credentials. No account/token files or unreviewed operation logs are copied into this report. The executor will supply sanitized receipts and logs for final archival.

Acceptance still requires actual HTTPS bootstrap/login with explicit local certificate trust, private-file validation under UID61003, persistent sessions/data across restart, recovery boundaries, final scoped teardown and preservation of unrelated containers/networks/volumes. The bundle must retain loopback-only dashboard publishing and no published database port.

See the [Compose runbook](../control-plane-compose.md) for intended commands and destructive-volume-removal boundaries. Registry publication, production image signing/trust, upgrade/rollback/uninstall procedures and broader control-plane deployment remain open. OIDC, managed suspend/resume, independent-host/storage and the full M0–M7 goal remain separate work.
