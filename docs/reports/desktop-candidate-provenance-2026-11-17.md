# Retained desktop candidate requires a fresh release build

Read-only lab01 metadata discovery found `candidate-PLvTL2ch` and
`candidate-kod81VE6` on unchanged boot `b0a6125a-cb90-4700-a5a9-fcc03f5e1243`.
Only PL's manifest and checksum list were exported for content review; kod's
files were inventoried by name, size and hash. No current root/data image hash,
embedded filesystem inspection or runtime qualification was performed here.

PL is useful historical evidence, but it is not aligned with the next reviewed
release. Its manifest embeds guest-agent SHA256
`730cd3919c6d5eb185a69a12e4343b9031f52cf2b1ddb22a101c58b78d6d72bc`.
The retained e6c21ba delivery report binds guest-agent
`7dc41da9c14cc884d7d67288d2f1c89e98d83489c2d4bd409fa51827ca220c8a`.
The next selected release may differ again; use that final release's exact binary,
not either historical value by assumption.

There is also a concrete filesystem-layout mismatch. PL's builder hash
`87500b78dd2f44dde94310b1d23eba1722ed2ba581ca59ec08c24a30b42d9bfc`
exactly matches `scripts/lab/build-desktop-rootfs.sh` at source 7150ee6.
Comparing that source with the reviewed current builder shows two changes:
explicit hostname/SMBIOS admission for both isolated labs, and creation/enabling
of `guest-file-stream.service` running `guest-agent --file-stream`, dependent on
`/data`. PL's recorded builder predates that file-stream service. Merely reusing
its root disk or replacing an agent hash would not establish the current layout.
The normalizer is unchanged at SHA256
`a4ac25cbcf1b2fe79d8fad833b1a7214b1e86507608777556fb459bbd06b3bf1`.
Both manifest qualification and reproducibility flags remain false.

## Exact build inputs and reuse boundary

Use the reviewed builder and normalizer beside each other with the final static
amd64 guest-agent binary. The current builder accepts only one positional binary
argument and always creates a fresh candidate directory. It has no cache, offline,
resume, prior-root or package-cache import option. Saved `apt-metadata` and
`package-archives`, with `apt-inputs.sha256`, are audit inputs, not an implemented
reuse interface. Do not borrow the minimal Linux builder's cache options.

Its pinned inputs remain:

| Input | Existing builder selection |
| --- | --- |
| Ubuntu base | 24.04.5 amd64, SHA256 `e77b6f10c2590cef872b33ee9f635a0e3fd1f57fb074c0e52b5c7f56147a0c86` |
| Ubuntu snapshot | 20261111T000000Z; noble, noble-updates, noble-security; main/universe |
| Desktop | Xfce and TigerVNC package versions resolved from signed snapshot metadata and saved in requested-package-pins.txt/packages.tsv |
| Firefox | 160.0 linux-x86_64/en-US, pinned SHA512 plus signed checksum verification |
| BusyBox | SHA256 `dbac288c29ba568459550a2da9e7ae0ded6b1fc728ee9fad3044c44e62d6ac14` |
| Formatter | mke2fs 1.47.0 pinned binary/config; resolved libraries and host package metadata retained |
| Images | 4 GiB root, 1 GiB data; epoch 1794355200; normalized ext4 metadata |

These are repository input selections, not fresh provider availability or
security assessments. Base and Firefox inputs are fetched with bounded HTTPS
requests and verified; package installation uses signed snapshot metadata.
No online availability checks or new package installations occurred in this review.

For the next build, first verify exact lab02 identity and dedicated data mount,
at least 12 GiB free space and 4 GiB available RAM, pinned host BusyBox/mke2fs/config,
trusted distribution keyrings and required tools. Preserve existing candidates.
The builder confines its worker to private mount/PID namespaces and a transient
service with 3 GiB memory, no swap, 200% CPU, 256 tasks and 3600-second runtime limits.
Run only after the concurrent network workload is cleanly finished and capacity
is independently confirmed:

```sh
/ABS/REVIEWED/build-desktop-rootfs.sh /ABS/REVIEWED/guest-agent
```

Retain the new build log, exit code, manifest, signature evidence, package/formatter
inputs and SHA256SUMS. Verify new image hashes and exact embedded agent/layout
before creating a fresh desktop smoke profile. Rebuild output is still an
unqualified candidate. Follow the existing persistent-workflow preparation and
ordinary-user browser/file/desktop/runtime qualification gates; a historical
browser success cannot qualify this new binary/image combination. Reproducibility
requires its own independent rebuild comparison. No licensing conclusion or
new runtime acceptance is made here.

Validation used the locally exported metadata, historical/current Git source,
exact historical builder hash and the retained e6c21ba report's binary hash.
Private discovery inputs remain in `desktop-discovery-20261117` under the
operator tools directory. No remote action or large image read was performed.

## Candidate source selection

For this preparation, the inspected integration revision is
`c6c46dd74bcda147dfb7bf3f66421db4ad0c6db6`. Review and freeze the full release
revision before any build or delivery; later integration movement does not change
an already recorded artifact's provenance. Relative to e6c21ba, current guest
source adds Android desktop/startup/observation opt-ins, explicit desktop policy
checks, a guest file-stream identity service and shared network-profile handling.
These changes are visible in `cmd/guest-agent`, `internal/guestdesktopbridge`,
`internal/guestfilestreambridge` and `internal/guestprotocol`. Their presence is
not a claim that Android flags are enabled in the Linux desktop image.

Build the chosen revision's agent with the repository's Go 1.27.3 toolchain,
`CGO_ENABLED=0 GOOS=linux GOARCH=amd64`, recording the exact command, toolchain,
source revision, module inputs, source cleanliness and resulting binary SHA256.
Retain `go version -m` and independently verify amd64 ELF with no interpreter.
Use that binary with the builder/normalizer from the same reviewed release;
changing the image's input hash must result in a new candidate and profile.
The current builder's hash is
`47e1befd5eaf5058906106b11e580886c142d77eb9541daeaf80ee12ddbdf221`.
A static binary by itself is build evidence, not boot or desktop qualification.

A local static Linux amd64 agent has now been prepared at that frozen revision.
The existing cached toolchain selected Go 1.27.3; the build completed successfully
with `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOFLAGS=-buildvcs=false TMPDIR=/tmp`.
Binary SHA256 is
`57bd68541f8f0b57b4e8ace6fb6cca518cf973bd9812cc314b74e1a2978a0686`
(size 7,681,027 bytes). ELF header/program-header inspection confirmed 64-bit amd64
and no interpreter. `go version -m` confirmed the platform, disabled CGO and
module dependency. Build source/module/builder inputs matched the frozen commit;
only this documentation was edited in the checkout. Because VCS stamping was
explicitly disabled, the separate [build provenance receipt](evidence/desktop-agent-c6c46dd7/result.json)
binds the source, command, module hashes and output. Private binary and provenance
are in `desktop-agent-c6c46dd7-20261117` under the operator tools directory.
No new rootfs build, binary delivery or runtime execution has occurred.
