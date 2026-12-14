# Offline integration rehearsal, 14 December 2026

The combined tree passed four Go package tests and both Linux amd64 vet
selections. Across nine Python suites, 138 cases passed on the first run.
Five launcher cases required Linux and root ownership. A separate Linux
run passed all 11 launcher cases, bringing coverage to **143 distinct
passing cases**. Six launcher cases ran twice.

These results apply only to Git tree `b7322b7ff1778dc2e11b4c483afd8441f3741616`.
They establish neither merge readiness nor installed acceptance. No host
was qualified, no hardware drill ran and no completion gate changed.

## Reconstructing the tree

Start at `08ac37e4609d4e6350d8132593a60d06c07dad61`. Merge each input below
in order with `git merge --no-ff`. Each row gives the second parent of
one merge on the rehearsal's first-parent history. Compare the final
`git rev-parse HEAD^{tree}` with the tree above. Local merge timestamps
can change the commit IDs.

| Order | Scope | Input commit |
| ---: | --- | --- |
| 1 | Paired XFS restore writes and delayed space recovery | `fb6ae964f2193aca67bce59a47368d8cf23ba511` |
| 2 | DATA mount in the system listing limit | `3731f714c3632238087d5d83f74e7af6b68b1ab3` |
| 3 | Public source and signed build evidence | `0b9950694cc2de9b4228c018d4db5cc94c7781e2` |
| 4 | Nested CPU architecture and hypervisor observations | `80eae70634d0dcd530b5fa36629421e25cf84bad` |
| 5 | Second-disk restore failures and retries | `011414cacaf338e363c79dc45230d784f1c04b5c` |
| 6 | M1 restart capture and review | `01a3ae53f22830ba0b903cfd526be732df1d02b8` |
| 7 | Service histories and revocation review | `142b118d56c51061ef1f199c25849d4a0c72df20` |
| 8 | Received release verification | `7602ea5ca394e7d74f9c4cd5b6daba1e5866326e` |
| 9 | Qualification records during teardown | `962d98c1a8f8a459341c0293c8ae69d299426ee0` |
| 10 | Android CPU and leak observations | `e12fe12d89efd3b087369e0b7ccd790213de61c6` |
| 11 | Android input inventory | `e235330cce0bdc4c88c9a121b78cb12dccf1dae3` |
| 12 | R8 IPv6 failure summaries | `2cd244559e4759797c2a88d08c18fa65b0d2122f` |
| 13 | Merged format-4 build evidence | `3489349b4ddea32091d40056b91f41ad1c7e1fdf` |
| 14 | Recovery objectives and verified backups | `6f154436b00364ee0fda3abc71ed35521e90ca72` |
| 15 | Interrupted paired restore publication | `a0cbcbedd4b551d5d38cb667cc01187adbc5ba76` |
| 16 | Android kernel and ReDroid producer checks | `4c11b92173d8aad87432e6c138082cd5f1ddc114` |
| 17 | Linux amd64 release companion in CI | `4114fef272b8e941fda962f6505389eac046b79f` |
| 18 | Network checkpoint inventory size | `19332f49d325e91cc9a5dfaf1690ebfd0c7761d3` |

The only conflict occurred at step 16 in
[the installation runbook](../runbooks/release-n-lab02-install-tooling.md).
Keep the Android input inventory from step 11, then the incoming kernel
and ReDroid producer checks. Use a single `### Build and registration`
heading for the existing table. Immediately before that heading, insert
the following paragraph with a blank line on each side.

```markdown
Use the checked `output/vmlinux` and `redroid14.tar` as `ANDROID_KERNEL`
and `REDROID_ARCHIVE` in the [input inventory](#inventory-android-inputs-before-booking-hardware).
The inventory also checks the guest agent, APKs, builder and BusyBox.
```

## Verification

Run discovery separately for each file with
`python3 -I -B -m unittest discover -s scripts/lab -p "$file"`.
The table counts the first pass only.

| File | Passed | Skipped |
| --- | ---: | ---: |
| `test_android_acceptance_observer.py` | 20 | 0 |
| `test_android_build_inputs.py` | 9 | 0 |
| `test_android_producer_check.py` | 6 | 0 |
| `test_checkpoint_network_manifest.py` | 7 | 0 |
| `test_checkpoint_network_two_cycle_launcher.py` | 6 | 5 |
| `test_lw12_dr_payloads.py` | 52 | 0 |
| `test_lw18_inventory.py` | 21 | 0 |
| `test_release_n_received.py` | 5 | 0 |
| `test_release_n_reinstall_preflight.py` | 12 | 0 |
| Total | 138 | 5 |

The complete launcher suite passed as root in a network-disabled Linux
arm64 container. The tests used temporary root-owned bundles. They did
not contact an external witness or run a remote checkpoint.

The following commands passed. The two vet commands performed static
checks. They did not execute Linux integration tests.

```sh
go test -count=1 ./internal/docscheck ./scripts/lab/r8-failure-summary ./internal/snapshotpublication ./scripts/lab/m1review
GOOS=linux GOARCH=amd64 go vet ./...
GOOS=linux GOARCH=amd64 go vet -tags integration ./...
```
