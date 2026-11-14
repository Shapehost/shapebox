# M1 signed release archive validation — 2026-11-14

Status: bounded signed-archive/bootstrap and fresh service installation accepted. Final binary source is `4cc08e4a5ae952c91c5630c04be9319d68a5ec3a`. M1-03 remains IN_PROGRESS for container/Compose and remaining deployment gates. This is not Ready or KVM runtime qualification.

The slice implements a clean-source Linux amd64 producer, canonical signed manifest, bounded archive verification/extraction and a non-executing independent bootstrap helper. See the [trust contract and runbook](../signed-release-archives.md). A disposable test key qualifies implementation behavior only; it does not provision production publisher trust or guarantee release freshness.

## Observed source checks

| Check | Result |
| --- | --- |
| Native release package tests | Passed, 1.607s |
| Native producer tests | Passed, 1.951s |
| Native CLI release tests | Passed, 1.838s |
| Python bootstrap tests | Three passed with mocked OpenSSL subprocesses |

Mocked bootstrap tests establish invocation/order and bounded contract behavior, not actual OpenSSL signature interoperability. No Linux reproducibility or installed-runtime result is inferred from these source checks.

## Actual qualification ledger

The exact `ccd0e21` source was delivered as 2,340 Git objects, packed payload SHA-256 `26bea3fafe53b75399bc1968d047778e2a55b03848c14c8e82eeba9fde228d60`, to owned lab directory `/opt/agents-cloud-lab/signed-release-048fd652aa0a`.

An initial transfer-checkout Python quoting error was corrected using the identical hash-verified payload; no installation occurred. The first Linux test invocation failed because the QGA execution environment lacked `HOME`, which the release/producer protected-home test fixtures require. CLI tests passed in 1.027s during that invocation. The failed invocation is preserved as `linux-tests-attempt1.txt`. The subsequent rerun through the normal root login environment passed as recorded below; no product guard was weakened and no product source changed for this environment correction.

Additional test-only commit `78f8839` covers pathname replacement, in-place gzip mutation and cancellation during unpacking. Its native release race run passed in 1.558s; separate Linux execution later passed in 1.056s. Maximum-size execution, ENOSPC and injected fsync/cleanup failures are not established by these tests.

The corrected Linux invocation passed release tests in 1.215s, producer tests in 1.068s and CLI tests in 1.028s, plus vet and three Python bootstrap tests. The additional mutation/cancellation tests passed on Linux in 1.056s; the original source was preserved and the temporary test worktree removed.

Two real builds of `ccd0e21` completed in 16.377s and 1.846s and produced identical archives with SHA-256 `56b568c6612e71879ebcf3f71d1a04bdf55a4c4f3b87e36ef527ef0bf9f84585`. Actual trusted-OpenSSL bootstrap and wrong-key/version/target, tamper and destination-collision checks passed. The disposable private signing key was removed. Safe evidence is retained under `evidence/m1-signed-release-archives/`. These results qualify that exact archive checkpoint, not the subsequent installer correction.

Fresh-install attempt `4234d31cad1d` failed in 12.083156s with normal cleanup. The existing installer assumed umask `022`: under the wrapper's private umask `077`, requested `0755` directories became `0700` and the requested `0555` node executable became `0500`. The unprivileged node failed with systemd 203/EXEC PermissionDenied. This is an installer product bug, not failed archive authentication. Explicit modes for freshly owned paths and a regression corrected this bug; the final release and installation evidence follows. No readiness claim follows from the earlier archive pass.

An initial smoke-wrapper substitution typo failed before the harness and made no product change. It remains separate from the actual installer failure.

## Final validation commands

Executed against the exact final source using the pinned Go toolchain:

```sh
go test -race -p 1 ./internal/release ./internal/releasebuild ./cmd/vmctl -run 'TestRelease|TestBuild|TestVerify|TestSigned|TestCanonical|TestExtraction|TestKeys|TestVerifiedArchive|TestUnpackCancellation|TestFresh|TestExclusive|TestInstaller' -count=1
go test -race -p 1 ./internal/serviceinstall -count=1
go vet -p 1 ./internal/release ./internal/releasebuild ./cmd/vmctl ./internal/serviceinstall
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts/release -p 'test_*.py'
```

The producer used `--repository`, a separate new `--output` per build, `--version v0.0.0-lab+signed.2`, an external protected `--signing-key-file`, and `--go` selecting the exact Go 1.27.3 executable with local toolchain selection. Signing-key contents were never command arguments. The two outputs and test-key lifecycle are recorded in the final qualification receipt.

## Final accepted release and service installation

[Final Linux tests](evidence/m1-signed-release-archives/linux-tests-final.txt) passed at `4cc08e4`: release 1.257s, producer 1.120s, CLI 1.030s and full service installer 2.144s, plus vet and three Python tests. The tests retain the earlier pathname/in-place mutation/cancellation coverage. Actual maximum-size, ENOSPC and injected fsync/cleanup fault execution remain outside this proof.

Version `v0.0.0-lab+signed.2` was built twice in 2.201s and 1.855s. Both produced archive SHA-256 `92dd3ac58100c7a43e5f19726902af229f885861328b8d6f317142b29c5a2a18`. [Final qualification](evidence/m1-signed-release-archives/qualification-final.json) records repeated-build equality, real trusted-OpenSSL bootstrap and repeated negative checks. Disposable private keys were removed. This demonstrates reproducibility for the selected source/toolchain/input pair, not all environments or a production signing identity.

[Fresh service installation](evidence/m1-signed-release-archives/service-smoke-final.json), `service-split-97ffcf3f8851`, passed under umask `077` in 3.685435s with normal cleanup. It verified UID 61002 with no capabilities, root helper isolation, private-input denial, exact peer UID, reapply preserving PID, control-plane/agent restart identity sequencing and revocation 403. It did **not** qualify Ready state, KVM execution or a guest lifecycle.

[Final lab state](evidence/m1-signed-release-archives/lab-final-state.json) records forwarding 0, no owned namespaces, inactive owned services, unchanged artifact hashes and preserved clean final source. [Parent preservation](evidence/m1-signed-release-archives/parent-preservation.json) confirms all seven containers, 55 services and firewall digest matched before/after. No parent applications were mutated.

## Remaining full milestone queue

Container images and development Compose are the next substantive packaging capability. Control-plane deployment, upgrade/rollback/uninstall boundaries and production trust distribution remain part of M1-03. OIDC/general account management follows as a separate M1-02 capability; managed M5 suspend/resume is not replaced by existing cold restart or disk snapshots. Independent-host/storage and the remaining M0–M7 gates remain open.
