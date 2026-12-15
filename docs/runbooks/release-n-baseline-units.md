# Observe replacement host paths and systemd units

Use only on a separately approved, quiescent Ubuntu 24.04 replacement
host with the default XFS data mount at `/var/lib/shapebox`. Keep the
existing lab02 installation and archives untouched. Run from the host
mount and systemd namespaces as root before service installation.
Independently verify the host, boot, mount and exclusive custody for
the entire [version 3 baseline](release-n-format4.md#review-a-default-mount-baseline).

Stage the [collector](../../scripts/lab/release_n_baseline_units.py)
and [offline checker](../../scripts/lab/release_n_reinstall_preflight.py)
together in a protected directory. Verify both file digests against the
reviewed checkout. The collector imports the checker's fixed `DEFAULT_PATHS`
and `UNITS` lists. It accepts no arguments. Use a new private destination
outside the installation and record the process exit status independently.

```bash
umask 077
set -o noclobber
/usr/bin/python3 -IB scripts/lab/release_n_baseline_units.py > "$PATH_UNIT_OBSERVATION"
```

Exit 0 supplies exactly the `paths` and `units` objects. Preserve the
original output and copy both objects intact into the version 3 observation.
Any nonzero exit, incomplete output or uncertain transport requires a stop.
Exit 2 covers detected residue and incomplete checks. Keep any existing
files, links, services and retained evidence in place.

## What the collector checks

- It checks all 46 paths before and after the systemd queries, including
  the legacy data root, the default service, upgrade and workspace paths,
  both generations of unit files, drop-ins, enablement links and cgroups.
  Only a final-component `lstat` failure with `ENOENT` counts as absence.
  A dangling link, missing parent or lookup error stops collection.
- It walks from the filesystem root with directory descriptors and
  symlink traversal disabled. Every ancestor must be a root-owned
  directory with group root and no group or other write access. The
  default data directory must have mode 0700. The systemctl executable
  at `/usr/bin/systemctl` must be a protected regular file executable by
  root. Immediate parent device and inode numbers and the executable's
  identity must match across checks.
- It calls only `systemctl --system --no-pager show` with explicit properties
  and `--all` for the six node, helper and network units. Each result must
  name the requested unit exactly and report `not-found`, `inactive`,
  `dead`, main PID zero and empty fragment, drop-in and unit file state.
  Only exit 0 or 4 with complete, unique properties and no stderr is
  accepted. A stopped service with an installed fragment blocks the check.

The observations are sequential. They cannot detect every intervening
change or establish host identity, account absence, free space or marker
counts. They grant no installation or cleanup authority. The installed
drill remains open.

Run the fixture tests on the review machine. They substitute a temporary
directory for the host root and mock all systemd responses.

```sh
python3 -IB scripts/lab/test_release_n_baseline_units.py
python3 -IB scripts/lab/test_release_n_reinstall_preflight.py
```
