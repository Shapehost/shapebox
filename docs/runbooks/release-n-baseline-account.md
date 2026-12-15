# Fresh account observation for a replacement host

The [account observer](../../scripts/lab/release_n_baseline_account.py)
supplies only the `account` field for the [version 3 baseline](release-n-format4.md#review-a-default-mount-baseline).
It has [synthetic test coverage](../../scripts/lab/test_release_n_baseline_account.py).
No installed host has been verified by this procedure.

Use only on a separately approved, fresh Ubuntu 24.04 amd64 host under
exclusive control. Keep lab01 off and leave lab02 and all retained accounts
and archives untouched. Verify the host, boot, trusted system image, local
filesystem and script digest independently. Keep the system quiescent
throughout collection. Stop on any change of custody or identity.

## Supported sources

The name service switch must explicitly use `files` alone for `passwd`
and `group`. An explicit `initgroups` entry must also use only `files`.
Unrelated databases such as `hosts` can use other services. An Ubuntu
image that lists `files systemd` for account resolution is outside scope.
A failed lookup cannot distinguish an absent identity from an unavailable
dynamic account provider. Stop on that configuration. Do not edit the
switch, disable a provider or clear caches to obtain a passing observation.

The root-owned `/var/run` link must point to `/run` or `../run` so that
the cache check covers both spellings of the nscd socket path.

## Capture

Run as root from the trusted staging directory with an external timeout
and a clean process environment. Capture stdout privately together with
the exit status, script digest and independently authenticated machine
and boot evidence for the same observation window.

```sh
/usr/bin/python3 -ISB scripts/lab/release_n_baseline_account.py
```

Only exit 0 with one complete JSON object permits using that object as
`account`. Exit 2, timeout, transport failure, partial output or any other
error stops collection. Never fill in missing fields by hand. Keep account
files and credentials off the report.

The observer compares protected regular files before and after the
lookups. It requires bounded, complete ASCII records and checks local
user and group names, numeric IDs, other users' primary groups and
explicit group memberships. It rejects the `shapebox` account and its legacy
name. It also rejects UID or GID 61002, a cache directory at `/run/nscd` or
any entry at `/nonexistent`, including a dangling link. It corroborates
the file checks through user and group lookups by both names and by
number with positive root controls. No account is created or changed.

The checks take no lock and cannot rule out intervening changes. They
cover the baseline account fields only. Check ownership, process and
ACL references, subordinate IDs, shadow records and any prior use
separately before considering provisioning. The result grants no
installation, account reuse or teardown authority.
