# Account bundle parity in the memory probe, 16 December 2026

**The candidate needs separate pin review before drill use.** At `54f86d2686d989053cda7ba932a40fe159fcf146`, the [memory probe fake](../../scripts/lab/m3_browser_executor/memory_probe_fake.mjs) serves the same account module bytes as the [dashboard handler](../../internal/httpapi/account_assets.go). The [current executor pins](../runbooks/m3-loopback-origin.md#current-executor-pins) remain unchanged.

## Account response

The regression test initially received 2,062 bytes from the fake, covering only `account_ui.js`. The shipped response also includes a separating line feed and `membership_ui.js`. Both [Go](../../internal/httpapi/account_assets_test.go) and [Node](../../scripts/lab/m3_browser_executor/memory_probe_fake_test.mjs) tests now check the exact response bytes, JavaScript content type and absence of a standalone membership asset. The combined response is 11,724 bytes with SHA-256 `262c903bcdf94c8045416d48a264104ddd08a3035de6dca7e583bc2dcd686cfe`.

The Go 1.27.3 test and all 18 Node 22.22.3 tests passed. The Node test captures the request handler in memory without starting a listener. Python 3.9.6 passed three staging tests and twelve guardian tests using controlled Docker CLI responses.

```sh
go test ./internal/httpapi -run '^TestAccountAssetBundle$' -count=1
node --test scripts/lab/m3_browser_executor/memory_probe_fake_test.mjs \
  internal/httpapi/account_ui_test.mjs internal/httpapi/membership_ui_test.mjs
python3 -B scripts/lab/m3_browser_executor/test_stage.py -q
python3 -B scripts/lab/m3_browser_executor/test_guardian.py -q
```

## Source and staging evidence

All ten source hashes in the executor table matched the Git blobs at the table's cited revision `c7d17fc83f9d50cd6c2dce5be01371d0ba34d20d`. The working files matched the candidate commit. Nine matched the original table, including the staging script, memory probe driver and all seven files copied by [stage.py](../../scripts/lab/m3_browser_executor/stage.py). Only `memory_probe_fake.mjs` differed.

| SHA-256 evidence | Digest |
| --- | --- |
| Fake at the cited revision | `5405a7deb9f7a882da2751f6c6c95ada2f1fcf95a73e2f6d29b8f776dfed0cab` |
| Fake at the candidate revision | `54613085aa649d66b6c8f22f64467a33aba7aa31b61f6169b18e7479cbdaeffe` |
| Generated `staging-manifest.json` in both runs | `50388cb3e38c0dad71cada5193e2a0835f5cdcc1be844514ee55408c850b7ff2` |
| Generated `config.template.json` in both runs | `69a34cbb9a6b617a9a8494ca8163d53af26ee53860d8300faf58567435aeed30` |

Two invocations of `stage.py --output` used new output directories under separate private temporary parents. An independent check compared each staged file to its source bytes, the runbook digest and the manifest. Python SHA-256 and `shasum -a 256` agreed on all nine output files in each directory. The seven copied files were `executor.py`, `guardian.py`, `entry.mjs`, `validate.py`, `README.md`, `persistent_workflow_browser.mjs` and `snapshot_recovery_browser.mjs`.

Both directories were owner-only mode 0700. Every output was an owned, single-link regular file, mode 0600 except for `executor.py` at 0700. The template's four companion hashes matched. Both manifests recorded `live_config_created=false`. There was no `config.json` or extra output. All nine files were byte-identical across runs, and both temporary parents were removed.

## Remaining review

The fake runs from source outside the staged package. A drill using this change needs a reviewed source revision and corresponding fake digest in the executor table. The adapter pins remain valid for the measured bytes. Recheck all ten hashes against the selected revision and verify the seven staged files in a fresh directory.

The offline checks establish file identity only. The separate [wrapper validator](../../scripts/lab/m3_browser_executor/validate.py) starts containers, Chromium and a TLS listener. Its seven runtime checks remain outstanding for this candidate. No memory scenario, live session, guest or installed workflow was exercised.

## Isolated runtime follow-up

A separate run used source `cbd931610` and a temporary ARM64 Colima VM
with four CPUs, 6 GiB RAM and the dedicated work directory mounted.
The two November images were unavailable. The [pinned Playwright base](m3-browser-trust-preparation-2026-11-17.md#observed-dependencies-and-scope)
was fetched by digest. The rebuild used the two verified archived NSS
packages and npm cache entries checked against the lock. Both builds
ran without network access. The second used the first as its verified
parent. Chromium trust checks for both users matched the November results.

| Candidate | SHA-256 |
| --- | --- |
| UID 10001 image | `2efe530bfe70c7e7013ddcc434aa301c77102b3c4e738eaa3c99dc44963f8600` |
| UID 501 image | `5f2150c2ee9f28aff40b0e85a3fa2d9555fd2bccf31677ea69ac947e74011b07` |
| Private executor copy referencing the UID 501 image | `2b8dbde3efc1c257afce42518a82467d199c3407b1550deecad1730064918a99` |

The private copy passed all seven wrapper checks, including TLS, process
group termination and cleanup. The probe used a private temporary parent
inside the dedicated mount. Its dashboard and fake were unchanged from
the cited source. The container cap was 768 MiB. Both scenarios passed.

| Scenario | Peak MiB | Non-reclaimable peak MiB | Outcome |
| --- | ---: | ---: | --- |
| Workflow | 523.9 | 503.7 | All three receipts returned within the 600 MiB non-reclaimable budget |
| Renderer termination | 410.6 | 408.8 | The desktop control phase remained unacknowledged and failure was recorded after 0.27 seconds |

Neither run had an OOM event or kill. The guardian verified cleanup,
the probe removed its fixtures, and the VM and its Docker context were
removed after verifying a private image archive. The default context
was unchanged. These are synthetic browser results. Adoption still
requires a separate review of the new image, executor and source pins.
The installed workflow and its resource measurements remain open.
