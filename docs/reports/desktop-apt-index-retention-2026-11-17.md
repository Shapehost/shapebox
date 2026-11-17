# Preserve package indexes in desktop candidates

The desktop builder authenticated the pinned Ubuntu snapshot, used its indexes
to install desktop packages, then deleted `/var/lib/apt/lists` before formatting
the image. The persistent ordinary-user workflow installs an initially absent
package at an exact version without running `apt-get update`. These two behaviors
were incompatible: the fresh image could not resolve the package to install.

The builder now retains those authenticated snapshot indexes. Downloaded package
archives are still removed by the existing `apt-get clean`; snapshot URLs,
signature verification, explicit package versions, source timestamp normalization,
image size and inode admission limits are unchanged. No package is preinstalled
to make the absent-package acceptance check pass.

## Focused verification

`bash -n scripts/lab/build-desktop-rootfs.sh` and `git diff --check` passed.
A bounded Ubuntu container ran actual `apt-get -s` against a synthetic package
index and an empty installed-package database, without network access:

- Retaining the index resolved `ac-index-fixture=1.0`, exit 0.
- Deleting the index reproduced `Unable to locate package`, exit 100.

The synthetic repository was explicitly trusted for this resolution-only test;
it does not test snapshot signing, download, actual package installation or a
built image. The first fixture attempt omitted its matching source entry and
failed to resolve even with the index present; the corrected fixture associated
the index with its explicit source. Product signature checks were not changed.
The container used the existing pinned UID501 image
`75e9e26c80354094356df1fb7495b87f50e2d5c62faeb9604b0d4e5174906fbf`, read-only root,
no network, dropped capabilities, no-new-privileges, 256 MiB RAM, 64 tasks,
one CPU and a 20-second process bound. No remote operation occurred.

## Artifact boundary

The previously staged `c6c46dd7` desktop builder and its operator recipe predate
this correction. Preserve their provenance, but stage and pin the corrected
builder before creating the next desktop image. The frozen runtime binaries and
guest-agent hash are unaffected; the image builder is a separately pinned input.
Do not execute the older desktop builder copied into the frozen runtime archive.

Actual image construction must still pass its existing fit limits with retained
indexes. Actual absent-package installation within the product's 30-second exec
limit, persistence across cold start and the full M3 workflow remain unverified.
