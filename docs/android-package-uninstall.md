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

Actual Linux test execution, PostgreSQL execution, and real managed Android
uninstall/browser acceptance remain pending coordinator validation. No immutable
runtime bundle was changed. This does not complete text input, orientation,
Android fork, repeated suspend/resume, or full M6 acceptance.
