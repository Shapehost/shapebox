# Android third-party package uninstall

The original plan's product action list requires install/uninstall. This slice
adds `uninstall` to the existing typed Android action API and a panel button
labelled “Uninstall selected package and remove its app data”. It targets only
Android user 0, the user managed by the existing launcher workflow. It does not
uninstall across Android users or retain application data with `-k`.

The request includes the selected package name and exact version-2 runtime
binding. Existing project control permission, authenticated session, queue,
signed grant, current Android profile and container incarnation checks apply.
A viewer, foreign project or foreign session cannot submit the action. Raw
arguments, shell, ADB endpoints, arbitrary Android users and force flags are not
accepted. Older nodes/guests reject the unsupported typed action.

Before mutation, fixed package-manager queries must identify that exact name as
installed for user 0 in the third-party (`-3`) list, and must not identify it in
the system (`-s`) list. Queries use the validated package name as a filter, but
substring matches do not establish identity. An absent package, system package,
invalid/bounded-output failure or failed query prevents uninstall.

The only mutation is `/system/bin/cmd package uninstall --user 0 PACKAGE` inside
the exact verified container. It must report `Success`, then a fresh package
query must show the exact package absent for user 0. Standard uninstall removes
that user's app data; no keep-data flag is passed. Every fixed guest call is
wrapped by the existing before/after incarnation checks and the signed command's
30-second timeout. Existing bounded command capture remains in force.

Results identify the exact requested package. The UI removes that selection only
after verified operation, package and runtime-binding identity. Unknown outcomes
retain the same operation ID and cannot automatically issue a replacement.
Cancellation or transport loss cannot prove rollback of an Android package-manager
operation; a missing postcondition is unconfirmed, not successful removal.

## Validation and remaining acceptance

Code `e0d82c9` passed native androidops/guestexec/httpapi/machines checks and nine
Android UI tests. Linux-only tests compile for ARM64 and cover third-party and
system-package protection, substring confusion, failed queries, failed uninstall,
missing postcondition, and same-container restart refusal before mutation.
The PostgreSQL integration source adds uninstall to the existing viewer,
foreign-project and foreign-session denial checks. Integration-tag compilation
selected zero tests and is not credited as database execution.

Actual Linux and PostgreSQL execution subsequently passed as recorded below.
Real managed Android uninstall/browser acceptance remains pending. No immutable
runtime bundle was changed. This does not complete text input, orientation,
Android fork, repeated suspend/resume, or full M6 acceptance.


## Reviewed Linux and PostgreSQL evidence

The coordinator reviewed source, UI and authorization changes at `db4c135`
(executable code `e0d82c9`) with no blocking findings. At that revision, three
top-level tests passed on actual Linux ARM64 using networking disabled,
a read-only container root and scoped tmpfs. The owned `--rm` containers
completed. The exact selections were:

```sh
/tests/androidops.test -test.run '^TestUninstallPackageIdentity$' -test.v
/tests/guestprotocol.test -test.run '^TestAndroidUninstallProtectsSystemAndVerifiesAbsence$|^TestAndroidActionRejectsSameIDRestartBeforeMutation$' -test.v
```

Binary SHA-256 pins verified by the coordinator:

- `androidops.test`: `5c79fec616e09af7088120e7d6827ed9f2d5ab2588e47ee003629d77c1702c8b`.
- `guestprotocol.test`: `b9e13bf08d3ecf7db1b31c0c69e123d4c121c0fb290e294862f528ed70765d28`.

Both actual PostgreSQL top-level tests also passed without skips (package time
4.081 seconds):

```sh
go test -tags=integration -count=1 -v ./internal/machines -run 'TestAndroidAuthorityRejectsRevokedCrossProjectAndViewer|TestAndroidQueueSessionBindingAndLateRevocation'
```

The documentation agent read and hashed all three retained logs under
`/Users/cristian/.local/share/agents-cloud-android-uninstall-tests`:

| Log | SHA-256 |
| --- | --- |
| `androidops-linux.log` | `7c28b124894a0e39cd6f11b58a02ca96fc49b260d5bfe17c948fe51a9009d94c` |
| `guestprotocol-linux.log` | `ee379b5361d93ded9ed65d56949d3585af73720bf4ccb63d231581f37fa9d4f7` |
| `pg-review.log` | `0515d4518029c80a257cad0b705c26c34645941d40a5b2c93e79a7b667a75981` |

This evidence supersedes the earlier execution-pending status; the compile-only
invocation remains uncredited as test execution. Linux tests exercise fixed-command
and refusal contracts with controlled backends, not a real Android package manager.
No device/browser acceptance or full M6 completion is claimed. This documentation
update changed no executable source and performed no runtime mutations.
