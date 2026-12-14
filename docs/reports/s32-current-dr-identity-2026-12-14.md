# S32 offline recovery release identity, 14 December 2026

The [offline reviewer](../../scripts/lab/release_n_dr_review.py) compares
a private observation of the three control-plane programs with the
[format-4 installer layout](../../scripts/lab/release_n_lab02_install_v4.py).
The [historical observer](../../scripts/lab/lw12_dr/lw12-dr-observe.sh)
records short names including `vmctl`. Its output cannot establish the
current paths. Preserve the earlier records and payloads separately.

## Input and verification

Follow the [format-4 build procedure](../runbooks/release-n-format4.md)
on the trusted Mac. Retain the approved commit, date and build-record
digest independently of the protected build directory. Use a separate,
quiescent, reviewer-owned directory at an absolute physical path without
symlinks, mode `0700`. It must contain only `identity.json`, a single-link
regular file owned by the reviewer with mode `0400` or `0600` and at most
4,096 bytes. Use UTF-8 JSON with one field, `release_sha256`. Its value
maps exactly the three absolute paths below to lowercase SHA-256 digests.
Do not include credentials, contents or other host details.

```sh
python3 -I -B scripts/lab/release_n_dr_review.py \
  --tools "$TOOLS" --rev "$REV" --day "$DAY" \
  --record-sha256 "$RECORD_SHA256" --observation-dir "$OBSERVATION_DIR"
```

The reviewer uses the [build recheck](../../scripts/lab/release_n_build.py)
including bootstrap, archive, wrong-version refusal and migration-list
verification. It compares the observation against the verified manifest
without opening any path named by the observation. Exit zero returns the
matched path map, release identity and observation digest. The result has
`applicable: false`. Exit 2 refuses the comparison without a result.

## Local comparison

I read the three regular files directly from the [retained lab archive](format4-rebuild-2026-12-14.md#absolute-sysusers-path-build)
at `1072f7adf75ac980cd520bde93936a5533e9ee8e`, day `20261214`.
The original build used a disposable key. I checked the separate build
record pin and archive digest before reading the members. The observation
was synthetic and used these measured bytes.

| Installed path | Bytes | SHA-256 |
| --- | ---: | --- |
| `/opt/shapebox/bin/control-plane` | 31,713,954 | `d198830c103bd6fe8b1f88b35daec157e7db1311268eba7e0e03735e8cce5e48` |
| `/opt/shapebox/bin/control-plane-recovery` | 20,951,439 | `4da8cafa2ea08c4f2bd2bb8b45618e15c752af919bab4d3f9a829c46dc666bef` |
| `/opt/shapebox/bin/shapebox` | 25,634,644 | `f3c82b9e7480b724fe1619deee07e319c0c3702ced42d3a2fb15307a28582f27` |

The sorted compact JSON without a trailing newline hashed to
`764895aa8a684a2da6fd3e0893b3a3aae608cf9012a3cb834a802b22c646a907`.
The reviewer accepted it twice with identical output. Changing one bit
in each digest in turn and substituting the legacy paths each produced
exit 2 and empty stdout. The temporary directory was removed.
All six [fixture tests](../../scripts/lab/test_release_n_dr_review.py)
passed on Python 3.9, 3.11, 3.12 and 3.13.

No installed host was observed. This comparison cannot prove host, boot,
run, observation origin or freshness. It performs no restore and grants
no lab access. A reviewed installed collection procedure and the
[installed recovery drill](../runbooks/control-plane-dr-drill.md)
remain outstanding.

## Collector rehearsal in a disposable Linux filesystem

The [collector](../../scripts/lab/release_n_dr_observe.py) accepts no
arguments. Its only inputs are the three fixed program paths in the table.
The parent directories must be root-owned with group root and deny group
and other writes. Each program must be a nonempty root-owned regular file
with group root, one link, mode `0755` and at most 128 MiB. The collector
opens each component without following symlinks. It keeps descriptors
open across all three bounded reads and rechecks names, device and inode,
ownership, mode, size, link count and modification and change times.
This detects observed changes during collection. It cannot provide an
atomic snapshot or replace an exclusive collection window.

The fixture ran Python 3.12.16 on Linux ARM64 in a disposable container
with a read-only root filesystem, no network, no host mounts, no Linux
capabilities and a private non-executable tmpfs at `/opt`. I streamed the
three verified archive members and the collector and test scripts to the
fixture. The fixture reproduced the [R8 installation layout](../runbooks/r8-fresh-install-drill.md#steps)
without executing the Linux AMD64 programs.

The collector's stdout matched the synthetic identity JSON byte for byte.
The Mac review returned the same receipt, SHA-256
`cf5ba243eadb9ac951c98f5d523bb0f40103884c6953bf504084fb6d98079de7`.
Making the first program group-writable and then replacing it with a
symlink to the unchanged bytes each produced exit 2 with empty stdout.
The container, tmpfs and private observation copy were removed.

The six [collector tests](../../scripts/lab/test_release_n_dr_observe.py)
passed on Linux and on macOS with Python 3.9, 3.11, 3.12 and 3.13.
They include a change to the first program during the last read and a
directory replacement. Repeat the relocated tests from a trusted checkout
without accessing installed programs.

```sh
python3 -I -B scripts/lab/test_release_n_dr_observe.py
python3 -I -B scripts/lab/test_release_n_dr_review.py
```

Installed collection stays on hold. The collector does not check running
processes, systemd units or backup results and does not replace LW12a.
