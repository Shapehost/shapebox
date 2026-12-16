# Compare two desktop candidates offline

Use [compare_desktop.py](../../scripts/lab/compare_desktop.py) for the S17
comparison after two independent successful runs of the
[desktop builder](../../scripts/lab/build-desktop-rootfs.sh). Keep each run's
identity, builder log and original evidence. A copied directory with a new
name cannot establish independence. No comparison qualifies an image or
sets `reproducibility_verified`.

Keep the comparator beside the repository's unchanged
[Ubuntu snapshot pins](../../scripts/lab/linux_snapshot_pins.json).
The comparator checks the pin file against the same SHA-256 used by the
[minimal builder](../../scripts/lab/m5_lab02/minimal-build.sh).

Use immutable local copies with distinct original `candidate-XXXXXXXX` names.
Use real paths without symlinks or hard-linked evidence files. Include
`exit-code`, `build-manifest.json`, `SHA256SUMS`, every file it names,
`mke2fs.conf` and the complete `apt-metadata/` and `package-archives/`
directories. The comparator needs no root privileges, network, guest access,
mounts or execution of candidate programs. Allow for reading at least 10 GiB
across the two image pairs. Supply the independently verified release
manifest's lowercase SHA-256 for `bin/guest-agent`.

```sh
python3 -I -B scripts/lab/compare_desktop.py \
  "$LEFT" "$RIGHT" --guest-agent-sha256 "$AGENT_SHA" > desktop-comparison.json
```

Record the exit status and keep stderr and JSON outside both candidates.

| Exit | Interpretation |
| --- | --- |
| 0 | All compared digests match. Confirm the independent run records separately. |
| 1 | Valid evidence differs. Retain the report and explain each difference before proceeding. |
| 2 | Invalid arguments, unreadable evidence or a failed check. Record the diagnostic and stop. |

For a valid pair, `candidates` gives both sets of SHA-256 values including
the raw root and data images. `image_differences` identifies differing
final images. Inspect `input_differences` and `apt_differences` for package,
archive, library or trust input changes. `metadata_differences` includes
derived checksum files, manifest bytes, raw loader listings and normalization
reports. `normalization_differences` names the differing report fields.
Pre-normalization hashes may differ even when final image hashes match.

Use `ldd_comparison` to interpret the retained `mke2fs-ldd.txt` listings.
`identical` means the raw digests match. `addresses_only` means only the
trailing hexadecimal load addresses differ. Changes to library names,
row order, whitespace or line endings yield `other_differences` if both
listings pass validation. Both kinds of difference still return exit 1.
Check library inputs and normalization reports separately. Older reports
without this field require inspection of the original listings.

Before scheduling L02, check the candidate named in any invalid-evidence
diagnostic. Compare the retained inputs against these prerequisites.

| Input | Required evidence |
| --- | --- |
| Ubuntu snapshot | All three InRelease files and six uncompressed amd64 Packages indexes match the reviewed SHA-256 and length for the same suite and component. |
| Noble main amd64 index | A single `hello` stanza with architecture `amd64` and version `2.10-3build1`. |
| `packages.tsv` | Each package and architecture pair occurs once. The workflow needs to install `hello`, so it must start uninstalled. |
| Firefox version logs | Both the builder and the unprivileged user report Mozilla Firefox 160.0. |
| `tigervnc-help.txt` | The retained help lists SecurityTypes, AlwaysShared, AcceptCutText, SendCutText and rfbport. |

The [offline regression report](../reports/s17-desktop-prerequisites-2026-12-14.md)
covers identical candidates with missing prerequisites. A failed check
returns 2 even if both copies have the same digest. This includes a change
to any pinned index that leaves package versions unchanged. Keep the failed inputs
and diagnose the builder or snapshot before repeating the comparison.

The comparator checks exact checksum membership, hashes the retained inputs,
requires all six amd64 main and universe package indexes across the three Ubuntu suites,
checks requested versions against installed package rows, validates pinned
builder, normalizer, source and tool digests, and binds each clean normalization
report to the corresponding final image digest. It compares recorded host
paths as data and never reads the host files they reference. It trusts the
provenance of the retained evidence. It does not repeat signature verification,
inspect ext4 contents, repeat fsck or reconstruct the pre-normalization image.
The retained agent digest must match the release. Separately require the
[per-candidate checks](../../scripts/lab/m3_lab02_fresh/candidate-verify.sh)
for the embedded agent, enabled service and APT prerequisites, plus L02 runtime
acceptance. This procedure supplies no live build or boot evidence.

Run the local tests from the repository root with

```sh
python3 -I -B -m unittest discover -s scripts/lab -p test_compare_desktop.py
```

## Capture repeatable formatter inputs

For each new minimal or desktop build, retain the original candidate
and its successful verifier output. Both builders use root-owned private
directories with umask 077. Keep those permissions intact. For an
unprivileged replay, have the authorized collector retain a private,
readable copy under the original candidate name. The capture needs
exactly these seven files, each a regular file with one link.

- `SHA256SUMS` and `build-inputs.sha256`
- `mke2fs-version.txt`, `mke2fs-ldd.txt` and `mke2fs-host-packages.tsv`
- `mke2fs-libraries.json` and `mke2fs-libraries.sha256`

Set `CANDIDATE` to the real path of this directory and `RECORDS` to a
separate private output directory. Run
[capture_linux_inputs.py](../../scripts/lab/capture_linux_inputs.py)
on the immutable copy. Set `SUMS_SHA` to the digest beside `SHA256SUMS`
in that candidate's independent verifier record. Run from a trusted
checkout and write to a new file outside the candidate.

```sh
(
  umask 077
  set -C
  python3 -IB scripts/lab/capture_linux_inputs.py "$CANDIDATE" \
    --sums-sha256 "$SUMS_SHA" > "$RECORDS/$(basename "$CANDIDATE").inputs.json"
)
```

Only retain the JSON on exit 0. Keep it together with the verifier
record and the original `SHA256SUMS`, `build-inputs.sha256` and all five
`mke2fs-*` files. Compare the JSON bytes across builds of the same
template with `cmp`. Each version 1 record preserves the ordered input
names and digests, replacing the digest of `mke2fs-ldd.txt` with the
validated lines split before and after each load address. Sonames,
paths, whitespace, line endings and library hashes remain significant.
The capture checks the pinned checksum list, build input list and
formatter records. It reads no files named by host paths.

Matching records cover this input list only. Continue to verify disks,
APT records, embedded agents and the full desktop comparison separately.
The original comparison still returns 1 for address differences.
The [16 December public records](../reports/desktop-rebuild-2026-12-16.md#comparison-and-independent-disk-checks)
lack the raw loader files. Their hashes cannot recover the listings.
Never regenerate them by running `ldd` on a later host.

The local test `test_december_16_linux_checksum_rows` rebuilds the two
checksum lists for each of the four candidates from retained digests
and source files. It checks each list against its own recorded hash.
Within each template, only the `mke2fs-ldd.txt` row of
`build-inputs.sha256` differs. This check cannot tell which bytes
differed in the missing listings or validate a historical capture.
