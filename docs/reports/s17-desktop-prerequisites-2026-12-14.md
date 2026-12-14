# Desktop workflow prerequisites, 14 December 2026

The [offline comparator](../../scripts/lab/compare_desktop.py) previously
returned 0 for two matching synthetic candidates even when the retained
Noble main index was empty. Agreement alone could also hide a wrong version
or architecture, conflicting fields or a version taken from another stanza.
Six such index cases passed after both checksum lists were regenerated.

In six additional cases, a changed inventory or browser log produced exit 1
for an ordinary difference. Those cases covered preinstalled `hello`,
duplicate package records, a wrong Firefox version, failed unprivileged
startup and missing TigerVNC support.

The [tests](../../scripts/lab/test_compare_desktop.py) now require exit 2
for all twelve cases. Diagnostics name the affected candidate.
At `cc8402a21`, adding an unrelated package and a multiline description
to a valid index returned exit 1. The subsequent snapshot checks below
now classify that change as invalid evidence. The comparator retains the
original exit codes and keeps both qualification flags false.

## Local verification

```sh
python3 -I -B -m unittest discover -s scripts/lab -p 'test_*desktop*.py'
go test -p 1 -race -count=1 ./internal/guestdesktop
```

The [operator procedure](../runbooks/desktop-comparison.md) identifies
the retained files to inspect. This check uses synthetic files only.
It does not rerun the [13 December builds](desktop-rebuild-2026-12-13.md),
inspect the embedded agent or immutable bootstrap, or prove that package
installation, display and file persistence work on a running guest. L02
still needs those installed observations.

## Independent snapshot checks

Two matching synthetic candidates passed the earlier comparator even
after all nine Ubuntu metadata files changed and the candidate checksum
lists were regenerated. The comparator now checks all three retained
InRelease files and six amd64 Packages indexes against the
[reviewed snapshot manifest](../../scripts/lab/linux_snapshot_pins.json)
for Noble, Noble Updates and Noble Security. These existing records
cover 113,559,026 bytes at snapshot `20261111T000000Z`. The desktop
builder and all pins remain unchanged.

Each of nine isolated, same-length edits to both synthetic candidates
now returned exit 2 with the candidate and metadata file named.
Restoring both copies returned exit 0. A mismatched expected byte count
also returned 2. A separate source test verified the real manifest
digest and rejected a substituted manifest. Package stanza parsing
still accepted the valid multiline description in isolation.

On macOS ARM64 all 31 desktop tests and eight snapshot cache tests passed.
All 16 comparator tests passed again on Linux ARM64 as UID 65534 in an
offline container with a read-only source mount.

```sh
python3 -I -B -m unittest discover -s scripts/lab -p 'test_*desktop*.py'
python3 -I -B -m unittest discover -s scripts/lab -p 'test_verified_snapshot_cache.py'
```

These tests used small synthetic candidates. They did not read the
13 December image directories again, repeat signature verification or
check individual archive contents against the package indexes. L02
remains open.
