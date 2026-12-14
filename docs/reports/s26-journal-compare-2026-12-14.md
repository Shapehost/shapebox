# LW13 journal inventory comparison, 14 December 2026

**G-R2 remains open.** The [offline comparator](../../scripts/lab/reboot_inventory_compare.py)
at `1483267b2` compares two supplied regular-file inventories for
[the reboot drill](../runbooks/release-n-reboot-replay.md). It opens
only the two manifest files. It never follows paths listed in them.
Testing used synthetic records. No host inventory or reboot was performed.

## Input and output

Keep both files in a trusted private directory. Pin each file's SHA-256
independently, including whitespace. The following example uses shell
variables for previously reviewed digests.

```sh
python3 -IB scripts/lab/reboot_inventory_compare.py journals-before.json journals-after.json \
  --before-sha256 "$BEFORE_SHA256" --after-sha256 "$AFTER_SHA256"
```

The proposed format is UTF-8 JSON with these fields and no others.

| Field | Requirements |
| --- | --- |
| `schema`, `phase` | `lw13-regular-files/v1` and either `before` or `after` in argument order |
| `revision` | Same 40-character lowercase hexadecimal source revision |
| `machine_id_hash`, `fleet_sha256` | Same lowercase SHA-256 digests of the host identity and separately reviewed stable fleet identity record |
| `boot_id` | Different lowercase, nonzero UUIDs |
| `before_sha256` | After file only. Digest of the exact before file |
| `files` | Array of regular files. The before list must contain at least one entry |

Each entry has a unique printable relative `path`, integer byte `size`,
integer permission and special bits `mode` (384 for 0600), positive
integer link count `nlink` and lowercase `sha256`. Paths use slash
separators with no empty, dot or parent components. File contents and
unrecognized fields are refused. Each input is limited to 16 MiB and
65,536 entries. These are local comparison limits. Preserve a larger
inventory intact for separate review.

Exit 0 means the supplied file sets, metadata and hashes match in any
row order. Exit 1 reports differences for review, including additions.
Both results include only the two manifest digests, a match indicator
and counts. Missing, shorter, longer, same-size replacements, metadata-only
changes, additions and unchanged entries are counted separately.
Exit 2 indicates invalid or unreadable evidence.

## What remains unproved

R.0 precedes fixture creation. A matching pair cannot show that every
file present just before R.3 was included. Require independently reviewed
coverage of those intervening writes. The two boot IDs cannot prove the
host rebooted exactly once. A shorter or missing record cannot establish
that its writer was in flight at R.3. Decodability needs a separate
record-specific check. The comparator grants no exception, authority
to clean up, retirement credit or installed qualification.

All six [tests](../../scripts/lab/test_reboot_inventory_compare.py)
passed on Python 3.9.6 and 3.12.13. They exercised reordered records,
changed files and metadata, host and fleet mismatches, bad pins,
ambiguous paths, duplicate keys, bounds, symlink and FIFO refusal and
output redaction.

```sh
python3 -IB scripts/lab/test_reboot_inventory_compare.py
```
