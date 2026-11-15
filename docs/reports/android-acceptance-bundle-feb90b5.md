# Reviewed Android acceptance bundle

Coordinator source review found no blockers in single-machine API fixture PR184 at `87d6f382a9c70baf8a52f53c41492a7752b9fc1f` or ordinary-launcher probe PR187 at `74f4ff4acfac1d46d8aaa336e594400a41c15c09`. The coordinator reran 13 focused fixture checks and verified retained APK, source and builder hashes against the probe build receipt. PR184 merged as `469dd3fe477e500eb328e1f73d6b2d6c697c9e71`; PR187 merged as `feb90b5823d412c81dc023ad0e3499df92e8253d` on the controller integration branch. This records code review and merging, not runtime acceptance.

A fresh local bundle was built from an exact Git archive of merged source `feb90b5823d412c81dc023ad0e3499df92e8253d`, with 3901 tracked files. All four product binaries compiled with Go 1.27.3 for Linux AMD64, CGO disabled, trimpath, no VCS injection and an empty build ID. ELF inspection confirmed AMD64 and the absence of interpreter/dynamic segments. The source file hashes were unchanged after building.

Bundle directory: `/Users/cristian/.local/share/agents-cloud-android-final-feb90b5-7l4x72_d`.

| Artifact | SHA-256 |
| --- | --- |
| `acceptance.tar.gz` | `4ce114c3abc7d193265485f3b15b62abbf7dd977f2f8cfa4ff0365a866037914` |
| `source.tar.gz` | `9c4117a5dfadb37ce03821da1caa1b32077150831a6c23226e50449f9770b893` |
| `bin/control-plane` | `e3d23baafcd41267256a1b29a29de9620929c9bf7b90d71f24df7e5a46fe31ec` |
| `bin/node-agent` | `ae3dc4a37cb12accf1dbb46fc0b8ba091f1203ef80274d0ea1b1a7ed4bf37d97` |
| `bin/vmctl` | `7d8f5a412cfc3ff9b12a10792b193e558db7b16862fc45849605a63efe5cf5cc` |
| `bin/guest-agent` | `0f7a75dd4a94f3046b212ba3d090ceb1abab52aa7cc77626c10ee8f5244d5f91` |
| ordinary probe APK | `9f7b65df0bb61c78a4a0a6891d5670e1a6d56c2565e6a870bd3d8e3170a17f2b` |

The 63061738-byte acceptance archive contains the source/binary delivery archive, Android guest-agent/rootfs-builder input archive, probe APK, probe build receipt and acceptance plan. Its five members were checked for ordinary-file type and safe relative paths. Probe source and builder hashes were matched to the merged checkout before packaging; the APK hash matches its retained signing/build receipt. No credentials or signing key are included. Full source and binary receipts remain beside the archive; a compact [acceptance receipt](evidence/android-acceptance-feb90b5/acceptance-receipt.json) is retained here.

The guest-agent bytes match the earlier `3865e04` guest build, while the control plane, node agent, CLI and source archive are pinned to the newly composed source. The earlier `5378665` and `3865e04` bundles remain preserved; neither is relabeled as the new ordinary-API acceptance source.

The one-machine fixture still requires four CPUs, 14848 MiB available memory and 77824 MiB free data space, with a full Android runtime slot and separate qualification reserve. The existing managed two/100-cycle resource requirements remain unchanged. The plan requires coordinator-confirmed release of the retained network lane before transfer/build/run. No remote rootfs build, new candidate image, cold boot, API installation, visible viewer/input/screenshot check or managed-cycle acceptance was performed while preparing this bundle.
