# Inventory-agent installer apply — 6 November 2026

Actual run [`installer-apply-715655bcc353`](evidence/m1-installer-apply/installer-apply-715655bcc353.json) passed in 2.360598 seconds with cleanup verified. It installed only the inventory agent in the isolated VM using a concrete version-2 plan and durable journal. The receipt binds source/binary, plan, unit and harness hashes. Exact commit `203e84a720d7a5a60eddc4f5721245e8cfacf257` passed review with no blockers and source/module/harness hash verification; [PR #14](https://github.com/ccycv/agents-cloud/pull/14) merged as `34b176a`.

Repeated apply retained service PID 148217 instead of restarting it. `enable_service=false` left boot enablement disabled. After restarting the control plane (PID 148144→148289) and installed service (PID 148217→148301), the same key/certificate/node identity remained and sequence advanced 1→2. Revocation returned HTTP 403 and inventory remained Revoked at sequence 2, without an update from the rejected request.

The fixed systemd service uses `PrivateDevices=yes`, so its reported `kvm_device_present=false` is expected. This service provides inventory/enrollment, not privileged runtime-helper access. No Firecracker install, package changes, host networking/storage changes or Ready promotion occurred. A prior preflight's KVM access observation must not be confused with this deliberately restricted service's device view.

## Validation and limits

Focused race checks passed for installer 1.470 seconds, node client 1.360 seconds and vmctl 1.048 seconds, with vet passing. A lab transfer hit `ARG_MAX`; root corrected transport chunking. That was orchestration/transfer handling, not a product behavior test failure, and is not counted as an installer rejection.

The live result establishes scoped installation, repeat apply and service identity recovery. Journal interruption/failure tests are separate from this live success; do not call replay an automatic rollback or imply arbitrary host-crash recovery. The receipt records cleanup of the owned lab installation. A fresh post-apply read-only parent check found all eight baseline containers and all 55 baseline services running, with normalized nftables rules unchanged.

[Apply workflow](../node-installer-apply.md). M1-04 remains partial: privileged runtime helper, mandatory smoke/Ready, packaging/signatures, broader preflight/apply recovery and full installer scope remain open. Original M0 independent-host and Android checkpoint-cycle gates remain unresolved.

Executed focused checks (Go 1.27.3):

```sh
go test -p 2 -race -count=1 ./internal/installer ./internal/nodeclient ./cmd/node-agent ./cmd/vmctl
go vet ./internal/installer ./internal/nodeclient ./cmd/node-agent ./cmd/vmctl
python3 -m py_compile scripts/lab/installer_apply_smoke.py
```
