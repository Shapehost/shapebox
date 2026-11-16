# Pinned local snapshot cache validation

The optional local metadata path preserves snapshot20261111T000000Z, the Ubuntu
archive keyring/signing identity and original package versions. The default online
path is unchanged. Exact metadata pins, gpgv verification and signed Release
hash/size checks precede a fresh signed APT file-repository update. Package seeds
still pass control-field/hash/size checks; installation prohibits downloads.
This source change does not establish a completed or qualified lab candidate.

Root's separate QGA5619/5635 observations verified the real three signatures,
six signed index hashes and archive signer. QGA5652 independently matched and
rehashed all40 cached debs against those indexes. That later read-only chain proof
does not turn the earlier QGA5367 build failure into successful cache admission.
QGA5693 observed all nine metadata files identical across the three original
failed candidates. The selected copies remain protected, with originals preserved.

## Actual local validation

Eight snapshot parser/refusal tests and eleven existing package-cache tests passed;
shell syntax and diff checks passed. An actual isolated Ubuntu APT fixture ran with
no network and bounded1GiB/2CPU/256tasks, using only a generated test signing key
and explicitly injected fixture pins. It performed signed local update and actual
no-download installation of Architecture:all package version1:1; missing archive,
modified index, tampered signature and wrong signer were refused. It observed
three *_InRelease and six plain *_Packages files, compatible with the existing
candidate evidence filename checks. It does not run the complete candidate
qualification fixture or the real amd64 image.

The existing local image was `mcr.microsoft.com/playwright:v1.60.0-noble`,
ID `sha256:9bd26ad900bb5e0f4dee75839e957a89ae89c2b7ab1e76050e559790e946b948`,
native ARM64. From the source worktree:

```sh
docker run --rm --network none --memory 1g --cpus 2 --pids-limit 256 -v "$PWD/scripts/lab:/work:ro" --entrypoint python3 mcr.microsoft.com/playwright:v1.60.0-noble /work/test_local_snapshot_apt.py
```

Initial fixture runs exposed two acquisition details: generic compression ordering
still selected advertised compressed indexes; targeting uncompressed Packages also
needed KeepCompressed:false for later package lookup. The final configuration
passed with an advertised but unavailable compressed alternative. The fixture uses
an isolated dpkg database to avoid native-architecture package dependencies.

Private observed-output transcription, exact command and tested source hashes:
`/Users/cristian/.local/share/agents-cloud-tools/local-snapshot-apt-validation-frz387no`. The transcription references tool result32198c and is not
misrepresented as a second execution. No new remote action was performed by this
source task. Ubuntu Base still uses its unchanged online authenticated acquisition.
