# R8 guest image failure stages

For a future [R8 input build](../runbooks/r8-fresh-install-drill.md#inputs-to-prepare-before-the-window),
the [exit wrapper](../../scripts/lab/r8_guest_build_stage.sh) reports one
stage using [file metadata](../../scripts/lab/r8_guest_build_stage.py).
It never runs the builder or reads a log. The historical
[builder](evidence/r8-fresh-install-drill-2026-12-10/guest-image-build.sh)
is unchanged. The stage mapping applies to its exact digest, pinned by
the [tests](../../scripts/lab/test_r8_guest_build_stage.py).

Stage both wrapper files together at a trusted, root-owned location
outside the private mount, for example `/run/drill-tools`. Use the
existing outer worker **after** it successfully mounts an empty private
tmpfs over `/root` with mode 0700. Keep one builder invocation and no
concurrent writers. Wrap the unchanged invocation as follows, with
`"$@"` containing the builder script path and its original arguments.

```bash
status=0
/bin/bash "$@" </dev/null >/dev/null 2>&1 || status=$?
/bin/bash /run/drill-tools/r8_guest_build_stage.sh "$status" || :
exit "$status"
```

This keeps the worker alive for inspection, suppresses child output
and preserves its exit status even if reporting fails. Keep the single
JSON line private. Missing output means no stage evidence. Record hashes
of successful images separately. The wrapper neither checks their
contents nor authorizes proceeding after failure.

| Stage | Last boundary reached |
| --- | --- |
| `prepare` | One build directory, before the base file |
| `base_fetch_or_pin`, `checksum_fetch`, `signature_fetch` | Base archive, checksums or detached signature file exists |
| `base_verification_or_setup` | Signature log created, before the APT update log |
| `apt_update_or_lookup` | APT update log created, before the pins file |
| `pin_write_or_seed` | Pins file created, before the install log |
| `install_or_guest_setup` | Install log created, before the root image |
| `root_image`, `images_or_output` | Root image exists, or both image files exist |
| `unknown` | Missing, ambiguous, unsafe or unreadable metadata |
| `returned_zero` | Builder returned zero. No inspection performed. |

An empty log can exist before a command runs. Exit 100 alone cannot
distinguish update, package lookup or a later APT command. Exhausting the
builder's five install attempts explicitly exits 1. No diagnosis of a
past failed run follows from these markers.

Run locally with synthetic files only.

```sh
python3 -IB -m unittest discover -s scripts/lab -p test_r8_guest_build_stage.py
```
