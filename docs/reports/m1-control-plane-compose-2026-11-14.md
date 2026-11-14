# M1 development control-plane Compose validation — 2026-11-14

Status: bounded native ARM64 development Compose acceptance passed at product `e98d9b6`. This does not qualify native amd64, production container distribution, HA or full M1-03 completion.

The Docker host is aarch64. Initial runs used emulated Linux amd64. A subsequent image labelled arm64 was initially misclassified as native; extracted ELF inspection later proved its executable was also x86_64. Those attempts established no native result; the final verified ARM64 qualification is recorded below. The cause of the emulated failures remains unproven.

## Historical attempt ledger

The first image build at `23149b` passed but emitted a required-ARG/default warning. The pinned default build-image digest correction at source `9db74fd516e386922fa87444038dd1bf4ad1dae5` then built cleanly without that warning. The independently selected Go image remains pinned; the default is not a mutable tag.

Fresh initialization passed with only CHOWN added to the dropped capability set. A second initialization correctly refused the existing volumes. PostgreSQL16 became healthy with no database host port published. The control plane exited with database initialization failure; no successful application/browser startup is claimed.

Diagnosis confirmed that copying the CA file with `COPY --chmod=0444` left `/etc` mode0444 in the scratch image. Although Docker's `/etc/resolv.conf` file itself was0644, UID61003 could not traverse its parent. Go DNS fell back to `[::1]:53` and received connection refused. This is an image filesystem permission bug, not a reason to weaken protected secret ownership or run the application as root.

The explicit rootfs correction uses directories0755 and certificate0444. It rebuilt successfully and the control plane served while PostgreSQL remained healthy. A second gate then failed: with only an internal Docker network, requested host binding127.0.0.1:52318 was not published (`NetworkSettings.Ports` reported8443:null). No bootstrap had occurred. The Compose correction adds a normal frontend bridge only to the control plane, retaining its literal loopback binding and internal backend connection. PostgreSQL and bootstrap remain backend-only; initialization has no network. This gives the development control plane normal outbound access, not full network isolation. At that checkpoint host HTTPS/browser/persistence and final cleanup remained pending; the retry reuses the owned initialized volumes after the previous driver terminates. The eight existing local containers have been untouched so far; final before/after preservation evidence has not yet been supplied.

## Historical API success followed by browser memory failure

After the frontend correction, actual HTTPS API bootstrap, single-use refusal, local recovery, old-session revocation, old-password denial and new-password login passed on image source `34f4bc`. The first browser load then failed: the control-plane container reported `OOMKilled: true`, exit137 under its 512 MiB cap on the aarch64 host running amd64 emulation. This failed combined attempt is not readiness evidence.

The Compose correction adds explicit Go GC targets (`GOMEMLIMIT`192MiB control plane,96MiB bootstrap,64MiB initializer) and `GOMAXPROCS=1`, with all hard container limits unchanged. These targets are not RSS limits. Argon2 parameters remain unchanged. After recreation with these targets, API cookies persisted and browser static assets loaded without another OOM. A control-plane memory sample was 40.54 MiB of512 MiB; this is a point sample, not peak/RSS sizing qualification. Authenticated workspace loading then exposed `/v1/nodes`404 because the initializer had not provisioned a node CA. No full UI pass is claimed.

Correction `752caab` creates a fresh node CA and a separate execution signing key during initialization; it does not adopt or alter existing initialized volumes. At that checkpoint a new fresh project/image build was underway. The first stack was stopped while retaining all three volumes, then recreated: an old session still returned200 with new container IDs. It was subsequently removed with scoped `down --volumes`, and its browser closed. All eight original container ID/name pairs remained unchanged.

Two test-client issues were corrected separately: Mac Python LibreSSL could not negotiate the service's TLS1.3 policy, so the executor used curl with the supplied CA and obtained200 without downgrading TLS; MozillaCookieJar ignored curl `#HttpOnly` cookie lines, so the private browser-handoff parser was corrected. Neither required a product security change.

## Historical emulated amd64 HTTP/2 failure and target retry

The fresh `752caab` CA-enabled configuration passed the API checks under amd64 emulation. Chrome HTTP/2 traffic then triggered a Go `SIGSEGV` unexpected fault involving `MIMEHeader.Add` / `http2.newWriterAndRequest`; exit status was2 and `OOMKilled` wasfalse. This is distinct from the earlier memory-limit failure. The cause is unproven; HTTP/2 and TLS policy were not disabled or weakened.

Compose now requires explicit `AGENTS_PLATFORM` (`linux/amd64` or `linux/arm64`) matching the built image. At that checkpoint an image labelled arm64 was being prepared for the aarch64 Docker host. No native arm64 acceptance is claimed; the mislabelled/emulated follow-up is recorded below, and native amd64 Docker full-runtime qualification remains open. Earlier native Linux lab browser evidence concerns other revisions and does not substitute for this container runtime gate.

## Historical mislabelled arm64 follow-up and corrected architecture evidence

The image labelled arm64 used Go1.27.3 but did not contain an arm64 executable. Its initial authenticated HTTP/2 dashboard worked, but a subsequent sequential login probe exited2 with `OOMKilled: false`. The observed fatal error was `receive on synctest channel from outside bubble`, involving `database/sql` `Tx.awaitDone`; TLS also reported an invalid client finished hash. Cause is not established. This preserves a distinct failed emulated attempt and does not qualify or establish a native-arm64 failure, nor prove that emulation caused the observed fault. No HTTP/2/TLS or password-hashing protection is bypassed as an acceptance substitute.

The executor extracted ELF binaries from both `dev-arm64-af8` and the Go1.27.4 diagnostic image: `e_machine` was62 (x86_64), not183 (AArch64). The Dockerfile's `ARG TARGETARCH=amd64` default overrode automatic platform selection, while image metadata said arm64. The earlier native classification was invalid. Architecture correction `e98d9b6` adds exact ELF architecture guards for all three image executables. The subsequent true-native qualification at that frozen source passed as recorded below. Actual executable architecture must be verified independently of image metadata before any native acceptance claim.

## Source correction and review

Reviewed correction `ef793f8` closes an initializer metadata race: it acquires the lock before checking whether the owned roots are empty and holds that lock throughout initialization. Deterministic concurrency race tests passed in 1.447s and vet passed. This source correction does not establish fresh native container/runtime acceptance; the subsequent native final-source qualification is recorded below.

## Accepted native ARM64 qualification

Final source review of `e98d9b6` found no blocking findings. The dev-compose initializer race tests passed in 1.447s with vet; eight ELF-guard cases passed. Final product source `e98d9b6` produced image `e4bbbbb6784dfcbfe836ea2446cd784b87ed599fd54f735e496186c103136e02`. [Extracted ELF evidence](evidence/m1-control-plane-compose/elf-architecture.json) verified all three executables as machine183 (AArch64), independently of image metadata.

[API qualification](evidence/m1-control-plane-compose/native-api.json) and [memory/authority checks](evidence/m1-control-plane-compose/memory-and-authority.json) passed, including ten sequential logins and authenticated nodes200. The memory observation was approximately62 MiB, with `OOMKilled:false`; it is a sample, not peak-memory sizing or a universal capacity guarantee.

[Actual browser checks](evidence/m1-control-plane-compose/native-browser.json) used HTTP/2 and a verified API-login cookie handoff into a private browser context, **not UI login-form entry**. The authenticated desktop1280×900 and mobile390×844 workspace rendered/reloaded without horizontal overflow; the container remained running without OOM or detected fatal logs. [Desktop](evidence/m1-control-plane-compose/native-desktop.png) and [mobile](evidence/m1-control-plane-compose/native-mobile.png) screenshots retain that bounded evidence.

[Cleanup and persistence](evidence/m1-control-plane-compose/native-cleanup.json) verified down/up with retained session and new container IDs, then removed the three owned volumes and owned networks/containers. All eight pre-existing container ID/name pairs were unchanged. The browser closed, and private account/session/token files were removed from all three owned qualification state directories.

Earlier failures and the invalid native classification remain preserved above. Only the final verified ARM64 execution is accepted; native amd64 Docker runtime qualification remains open. TLS/HTTP2 and password-hashing protections were not weakened to obtain acceptance.

## Evidence handling and remaining gates

Qualification state contains protected runtime credentials. No account/token files or unreviewed operation logs are copied into this report. Only the supplied sanitized receipts and reviewed screenshots are archived here.

The accepted scope is the supplied native ARM64 API, authenticated browser rendering, restart/persistence and scoped-cleanup evidence. UI login-form entry was not exercised by the browser handoff, and broader deployment/security qualification remains separate. The bundle must retain loopback-only dashboard publishing and no published database port.

See the [Compose runbook](../control-plane-compose.md) for intended commands and destructive-volume-removal boundaries. Registry publication, production image signing/trust, upgrade/rollback/uninstall procedures and broader control-plane deployment remain open. OIDC, managed suspend/resume, independent-host/storage and the full M0–M7 goal remain separate work.

Final AMD64 cross-build at unchanged product `e98d9b6` passed with all three extracted executables verified as ELF machine62. This verifies packaging/build architecture only; no native AMD64 runtime was executed.
