# M1-03 packaging and installation review, 16 December 2026

**M1-03 is complete for the bounded implementation.** The installed
candidate was `9545c092636a53499151e3402d8b0bd927f2363e`, tree
`30ff546ef74f8543de31425d6e890fe14c44d99e`. The follow-up
`9bfc384189ba08b6d7a8480f4b7c3b027e2d2d9c` received local packaging,
extraction and development Compose checks only.

## Evidence by requirement

- **Signed packaging and checksums.** The [sixth Paris drill](r8-fresh-install-drill-2026-12-15-sixth.md)
  compared all five binaries with independent builds and verified all
  17 files and the extracted tree on native Linux AMD64. A fresh build
  reproduced the exact archive digest below. A new disposable key signed
  the test manifests. The signing key was removed. The signatures are
  specific to the test key.
- **Systemd installation.** Steps 2–11 of that drill covered control-plane
  and node installation, scheduled backup, a guest lifecycle, automatic
  service recovery after reboot, teardown, reinstall and revocation.
  The control-plane setup is operator-managed. The archive supplies units,
  a timer and a sysusers file. It does not activate them on extraction.
- **Container and development Compose.** The [native AMD64 run](r8-fresh-install-drill-2026-12-15-sixth.md#native-compose-evidence)
  verified the scratch image and HTTPS at the installed revision.
  Interactive ARM64 results for both revisions follow below.
- **Dashboard assets.** For each clean source revision, Linux AMD64
  `go list -json ./internal/httpapi` with CGO disabled enumerated the
  embedded inputs. Every file was nonempty and its full bytes occurred
  in that archive's control plane. The Paris binary also matched the
  retained independent executable and a fresh trimmed build byte for byte.
- **Operator boundaries.** The [upgrade procedure](../operator/upgrade.md)
  and [uninstall procedure](../operator/uninstall.md) cover the limits of
  manual changes and data preservation. Documenting these boundaries
  grants no authority for a live upgrade or destructive cleanup.

## Rebuild and replay

Go 1.27.3 built Linux AMD64 format 4 archives with the
[release builder](../../cmd/release-build/main.go) at each revision,
using version `v0.0.0-drill.1`. The newer [release tests](../../internal/release/drill_replay_test.go)
ran against each signed archive with its public key. Both runs verified
signatures, compared verification and extraction receipts, checked each
file digest and required the final parent sync. Each run passed 52
top-level tests. The standalone crash helper skipped outside its child
process invocation.

| Revision | Archive SHA-256 | Control plane SHA-256 | Embedded files |
| --- | --- | --- | --- |
| `9545c0926` | `a913f2f7433ecc01d9f82732649cb67c1c41605255a424c3d70fb955c3d00a77` | `4aa329f3b64a5cce1e55e9951f843bd3ae753d5fa4963a60a34639db3a7a6990` | 71 |
| `9bfc38418` | `6eb943cd6d853b84bc2860e45ebc9e900e3c14f17a987b3938bb9b77840fcd69` | `5f0b0f44eeed68606a7648d1ea973e26660dd6b6245e11e37407168817084c50` | 72 |

## Native ARM64 Compose

The [acceptance driver](../compose-acceptance-driver.md) ran preflight
and then `--browser --destroy-on-success` against separate projects
built from clean Git archives. Local cross-builds used the tracked
scratch runtime stage and pinned CA bundle. Chromium 151.0.7922.34
verified administrator setup and sign-in. Both runs refused initializer
replay and passed initial readiness, dashboard-only certificate renewal,
TLS reload, restart readiness and session and project persistence.

| Input | SHA-256 |
| --- | --- |
| Compose file, both revisions | `3cea23e354e2c721b3be75450cc7424f59aaeebc74337d0ab298457b72c911a5` |
| PostgreSQL image | `ce81150802644ddfac1db4da9e63be6f2a3818aa6ee98a7a28838aeea65dc37a` |
| Local image at `9545c0926` | `f091cecca8a412b273c865e7e676bb3079bcc9830f3d3c6faaa4d3c0ccd65a4c` |
| Local image at `9bfc38418` | `1e8732bb5a3c3720fa85e7f1dba8f5f7793712bc4b9e2d26adc157513ceb2137` |

Both projects left zero containers, volumes and networks with their
project labels. The pre-existing running container remained unchanged.
The two temporary tags and private Compose work directories were removed.

The M1 gate still needs installed replay, live inventory recovery and
revocation evidence. Production signing custody, distribution, installed
upgrade and rollback, and the earlier emulation failure remain open.
