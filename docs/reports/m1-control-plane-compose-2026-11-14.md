# M1 development control-plane Compose validation — 2026-11-14

Status: image build and initial volume/database checks observed; application startup and browser/persistence acceptance remain pending. This report does not qualify production container distribution, HA, or completion of M1-03.

The Docker host is aarch64. Initial runs used emulated Linux amd64. A subsequent image labelled arm64 was initially misclassified as native; extracted ELF inspection later proved its executable was also x86_64. No native-arm64 runtime result is established, and the cause of the emulated failures remains unproven.

## Attempt ledger

The first image build at `23149b` passed but emitted a required-ARG/default warning. The pinned default build-image digest correction at source `9db74fd516e386922fa87444038dd1bf4ad1dae5` then built cleanly without that warning. The independently selected Go image remains pinned; the default is not a mutable tag.

Fresh initialization passed with only CHOWN added to the dropped capability set. A second initialization correctly refused the existing volumes. PostgreSQL16 became healthy with no database host port published. The control plane exited with database initialization failure; no successful application/browser startup is claimed.

Diagnosis confirmed that copying the CA file with `COPY --chmod=0444` left `/etc` mode0444 in the scratch image. Although Docker's `/etc/resolv.conf` file itself was0644, UID61003 could not traverse its parent. Go DNS fell back to `[::1]:53` and received connection refused. This is an image filesystem permission bug, not a reason to weaken protected secret ownership or run the application as root.

The explicit rootfs correction uses directories0755 and certificate0444. It rebuilt successfully and the control plane served while PostgreSQL remained healthy. A second gate then failed: with only an internal Docker network, requested host binding127.0.0.1:52318 was not published (`NetworkSettings.Ports` reported8443:null). No bootstrap had occurred. The Compose correction adds a normal frontend bridge only to the control plane, retaining its literal loopback binding and internal backend connection. PostgreSQL and bootstrap remain backend-only; initialization has no network. This gives the development control plane normal outbound access, not full network isolation. Host HTTPS/browser/persistence and final cleanup remain pending; the retry reuses the owned initialized volumes after the previous driver terminates. The eight existing local containers have been untouched so far; final before/after preservation evidence has not yet been supplied.

## API success followed by browser memory failure

After the frontend correction, actual HTTPS API bootstrap, single-use refusal, local recovery, old-session revocation, old-password denial and new-password login passed on image source `34f4bc`. The first browser load then failed: the control-plane container reported `OOMKilled: true`, exit137 under its 512 MiB cap on the aarch64 host running amd64 emulation. This failed combined attempt is not readiness evidence.

The Compose correction adds explicit Go GC targets (`GOMEMLIMIT`192MiB control plane,96MiB bootstrap,64MiB initializer) and `GOMAXPROCS=1`, with all hard container limits unchanged. These targets are not RSS limits. Argon2 parameters remain unchanged. After recreation with these targets, API cookies persisted and browser static assets loaded without another OOM. A control-plane memory sample was 40.54 MiB of512 MiB; this is a point sample, not peak/RSS sizing qualification. Authenticated workspace loading then exposed `/v1/nodes`404 because the initializer had not provisioned a node CA. No full UI pass is claimed.

Correction `752caab` creates a fresh node CA and a separate execution signing key during initialization; it does not adopt or alter existing initialized volumes. A new fresh project/image build is underway. The first stack was stopped while retaining all three volumes, then recreated: an old session still returned200 with new container IDs. It was subsequently removed with scoped `down --volumes`, and its browser closed. All eight original container ID/name pairs remained unchanged.

Two test-client issues were corrected separately: Mac Python LibreSSL could not negotiate the service's TLS1.3 policy, so the executor used curl with the supplied CA and obtained200 without downgrading TLS; MozillaCookieJar ignored curl `#HttpOnly` cookie lines, so the private browser-handoff parser was corrected. Neither required a product security change.

## Emulated amd64 HTTP/2 failure and native-target retry

The fresh `752caab` CA-enabled configuration passed the API checks under amd64 emulation. Chrome HTTP/2 traffic then triggered a Go `SIGSEGV` unexpected fault involving `MIMEHeader.Add` / `http2.newWriterAndRequest`; exit status was2 and `OOMKilled` wasfalse. This is distinct from the earlier memory-limit failure. The cause is unproven; HTTP/2 and TLS policy were not disabled or weakened.

Compose now requires explicit `AGENTS_PLATFORM` (`linux/amd64` or `linux/arm64`) matching the built image. A native arm64 image is being prepared for the aarch64 Docker host. No native arm64 acceptance is claimed; the mislabelled/emulated follow-up is recorded below, and native amd64 Docker full-runtime qualification remains open. Earlier native Linux lab browser evidence concerns other revisions and does not substitute for this container runtime gate.

## Mislabelled arm64 follow-up and corrected architecture evidence

The image labelled arm64 used Go1.27.3 but did not contain an arm64 executable. Its initial authenticated HTTP/2 dashboard worked, but a subsequent sequential login probe exited2 with `OOMKilled: false`. The observed fatal error was `receive on synctest channel from outside bubble`, involving `database/sql` `Tx.awaitDone`; TLS also reported an invalid client finished hash. Cause is not established. This preserves a distinct failed emulated attempt and does not qualify or establish a native-arm64 failure, nor prove that emulation caused the observed fault. No HTTP/2/TLS or password-hashing protection is bypassed as an acceptance substitute.

The executor extracted ELF binaries from both `dev-arm64-af8` and the Go1.27.4 diagnostic image: `e_machine` was62 (x86_64), not183 (AArch64). The Dockerfile's `ARG TARGETARCH=amd64` default overrode automatic platform selection, while image metadata said arm64. The earlier native classification was invalid. Architecture correction `e98d9b6` adds exact ELF architecture guards for all three image executables. A fresh true-native build at that frozen source is underway; it is not an accepted native runtime yet. Actual executable architecture must be verified independently of image metadata before any native acceptance claim.

## Initializer concurrency correction

Reviewed correction `ef793f8` closes an initializer metadata race: it acquires the lock before checking whether the owned roots are empty and holds that lock throughout initialization. Deterministic concurrency race tests passed in 1.447s and vet passed. This source correction does not establish fresh native container/runtime acceptance; the final-source qualification remains pending.

## Evidence handling and remaining gates

Qualification state contains protected runtime credentials. No account/token files or unreviewed operation logs are copied into this report. The executor will supply sanitized receipts and logs for final archival.

Acceptance still requires actual HTTPS bootstrap/login with explicit local certificate trust, private-file validation under UID61003, persistent sessions/data across restart, recovery boundaries, final scoped teardown and preservation of unrelated containers/networks/volumes. The bundle must retain loopback-only dashboard publishing and no published database port.

See the [Compose runbook](../control-plane-compose.md) for intended commands and destructive-volume-removal boundaries. Registry publication, production image signing/trust, upgrade/rollback/uninstall procedures and broader control-plane deployment remain open. OIDC, managed suspend/resume, independent-host/storage and the full M0–M7 goal remain separate work.
