# R8 release verification after transfer on 28 December 2026

The [release step](../runbooks/r8-fresh-install-drill.md#1-release-20-min-off-the-vm)
passed on a private working copy of a Linux amd64 candidate. The original
transfer retained mode `0600`. The previous instructions authenticated the
companion and then tried to execute it with that mode. Linux returned
`Permission denied`.

## Inputs

- Candidate commit `b2cde99f3c1ebbfae2500b30498692f254cf1298` from [#1715](https://github.com/Shapehost/shapebox/pull/1715).
- Go 1.27.3, Ubuntu 24.04 amd64, version `v0.0.0-lab+m5.b2cde99f`.
- Two separate builds using a disposable lab signing key produced identical
  release bytes. The 19-file transfer matched at both ends. Verification
  rejected one unexpected file and passed again after its removal.
- The following SHA-256 values identify the files used for this drill.
  The lab public key has no authority over production releases.

| File | SHA-256 |
| --- | --- |
| Trusted bootstrap script | `b9becd891b92f013af7ccdf62166df51e76794a23bf0da54f8f889422901f734` |
| Lab public key | `049390638b5b4c58b6f321adc495080989abcfe70a7a7d89313edd71342b0eaa` |
| Manifest | `92b2be0b12faf216cf0026cd01dbd9836d20c7de0efec43de82e894456a5347b` |
| Detached signature | `65623bdb00ceee629e49c2724b875770217d61977f7fb0511adc9865584a56d4` |
| Companion | `c8ba17f08e1803e2aaf9655daabdbbe5146c25980f2fa9400fda18ba55a0efee` |
| Archive | `bb7d36b659417c78e19cfc6a70855d14ce079e62a32680223ad50f41abd2a53b` |

## Procedure and results

1. Set the paths and version in the runbook verification block. Run the
   block as one script in a new private directory with the four release
   files at mode `0600` and the trusted lab public key.
2. First change only the expected version to `v0.0.0-drill.1`. The
   bootstrap exited 1, left the working companion at `0600`, produced no
   standard output and created no extraction directory.
3. With the correct version the bootstrap passed. The owner added execute
   permission to the working companion. Its bytes matched the original.
   The authenticated companion verified the archive and extracted it.
4. The independent [received-tree check](../../scripts/lab/release_n_received.py)
   verified all 17 files against the pinned manifest and commit. The tree
   contained only root-owned directories and single-link regular files.
   Its normalized GNU tar digest, using the settings below, matched a
   separate extraction. The manifest contained the three expected units and
   the sysusers file. The name checks found zero pre-rename matches.

```sh
# From the root of the extracted release, with GNU tar 1.35
unset TAR_OPTIONS
LC_ALL=C tar --sort=name --format=gnu --mtime=@0 --numeric-owner -cf - . | sha256sum
```

The digest was `52b56029ac81a77ac5dea5e249c43b70f385a3a105bf3020f103cc12ff85632a`.

This evidence covers the build and transfer checks. It grants no credit for
a production key, a node installation, an upgrade, a rollback or a complete
fresh-install drill.
