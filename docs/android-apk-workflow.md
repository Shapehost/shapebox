# Managed Android APK workflow

This implementation adds the first product APK workflow: upload, install, list third-party packages, and launch a selected package. It does not complete M6. Android viewer, input, screenshots, logcat, native APK acceptance and fork acceptance remain separate work.

## Browser and permission flow

The machine catalog exposes `android_actions` only for the exact Android resource shape and pinned Android kernel artifact policy. The machine panel offers **Android applications** to project owners, administrators and operators when the file-stream transport is enabled and the machine has a current running observation. Viewers cannot use these operations.

Connect queues a typed `describe` action and obtains the current guest boot, agent epoch, Android profile and container identity. The user can check the same pending operation, upload an APK of 1 byte through 64 MiB, install it, refresh installed third-party packages, and launch a selected package. Upload progress and queued/completed/unknown states are shown separately. An unknown outcome retains the original operation identity and does not automatically install again. Installation reports a package identity parsed from the sealed APK and a digest verified against that package’s installed base APK. Package selection for launch comes from the subsequent package list.

## API and authority

`POST /v1/projects/{project}/machines/{machine}/android/actions` accepts `key`, `action` and, except for describe, the returned `binding`. Install accepts only a `transfer_id`; launch accepts only a package identifier. Arbitrary argv, commands, shell scripts, host paths and ADB options are rejected by strict request decoding. `GET .../android/actions/{operation}` retrieves the session-bound operation. The generic exec read endpoint does not expose typed Android results.

The normal session and CSRF middleware protects these routes. Admission uses the existing project membership, running runtime, qualified artifact/profile, resource reservation, lifecycle locks and exec queue limits. Commands carry a signed session identity and typed payload. Delivery and grant authorization repeat current session/membership checks and, for install, reload the same committed transfer owned by the same user/session/project/machine/current incarnation. Revocation, another session, another project, stale upload incarnation or a changed transfer fails closed.

Typed commands use guestexec version 2; raw commands remain version 1 with identical legacy serialization. Typed payload and session identity are inside the canonical command hash signed by the existing execution grant. Raw argv/env/cwd and a typed action are mutually exclusive. Old nodes reject the command version; old guests do not advertise `android-actions-v1`. The helper checks the live capability and boot/epoch/profile before dispatch and binds returned results to that observation. The existing durable intent/result journal prevents redispatch after an unknown outcome or replay.

## Guest execution and upload integrity

The fixed Android backend requires the configured Android profile and readiness checks, including independently verified storage identity. It binds operations to the exact running container ID and pinned image. Package operations use fixed binaries inside that container through guest-owned `docker exec`; no shell is invoked and the caller cannot select a binary, container, option or transport. This avoids a loopback port being rebound to a replacement container between readiness and mutation. ADB remains part of the existing readiness check, not an exposed product control channel.

Install consumes only a committed file-stream upload. The file-stream engine holds its existing journal lock, checks command/descriptor/receipt, verifies the committed inode and current epoch, opens with the existing confined openat rules, and copies at most 64 MiB while hashing. The verified copy is sealed against writes, resize and further seal changes. A bounded APK ZIP/binary-manifest parser (64 MiB archive, 4 MiB central directory, 4,096 entries, 1 MiB manifest and aggregate decoded-string allocation budget) extracts a literal package name before those same bytes are passed as stdin to Android's fixed package install command. After framework success, fixed package-manager queries must return exactly that package's base APK under its `/data/app` directory. The installed base APK must hash to the sealed upload digest, and a repeated package-path query must remain identical. Missing packages, splits, foreign paths, hash mismatch or path substitution produce an unconfirmed outcome rather than an installed proof. Workspace replacement or content changes cannot alter that sealed input. A transport loss or cancellation during install produces an unknown durable outcome, not permission to retry installation automatically.

## Validation and acceptance boundary

Local native race tests cover contract validation, explicit versioning, session/hash binding, guest action dispatch isolation, stale binding, template profile/kernel checks and existing HTTP/auth behavior. Browser module tests cover retained operation identity on unknown outcome and exact successful/foreign result handling. Linux binaries compile for the committed upload consumer, guest protocol, helper journal and database integration tests.

Actual Linux consumer/helper tests, PostgreSQL integration tests and managed Android browser/device acceptance must be recorded separately by the coordinator. Compilation is not execution evidence. The original managed Android controller source and its immutable runtime bundle are unchanged; this branch composes the reviewed readiness-storage correction separately.
