# Account bundle parity in the memory probe, 16 December 2026

**The [post-merge review](#post-merge-review) covers offline packaging only.** At `54f86d2686d989053cda7ba932a40fe159fcf146`, the [memory probe fake](../../scripts/lab/m3_browser_executor/memory_probe_fake.mjs) serves the same account module bytes as the [dashboard handler](../../internal/httpapi/account_assets.go). The [PR #1123 executor pins](../runbooks/m3-loopback-origin.md#historical-executor-pins-for-pr-1123) remain unchanged.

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

## Candidate executor source

At `52e7b1feb`, [executor.py](../../scripts/lab/m3_browser_executor/executor.py)
selects the rebuilt UID 501 image above. Its bytes match the private executor
copy. The [cold navigation stager](../../scripts/lab/m3_browser_executor/stage_cold_navigation.py)
checks that same source before adding its extra module and mount. The
[PR #1123 executor pins](../runbooks/m3-loopback-origin.md#historical-executor-pins-for-pr-1123)
still refer to the earlier merge.

| Candidate file | SHA-256 |
| --- | --- |
| Ordinary executor | `2b8dbde3efc1c257afce42518a82467d199c3407b1550deecad1730064918a99` |
| Ordinary staging manifest | `cad9b78d526acf72e44c576ada3b84bd2792e9564c78808b08143cc1c7e45e4b` |
| Cold navigation stager | `502bf7f25e573f1e48801bd5e1e1504725f77f5f343de6fee9ef5f4a21031d5c` |
| Generated cold navigation executor | `57838555b8c7d243698cd37e2632c537f53e16244821e84a86dc0341551706ce` |
| Cold navigation staging manifest | `e08e7904d11cdfabf0a6f29ebcd6a710a0cf0c3a5fbaaf97327de7fa950a04e8` |
| Memory probe driver | `a75c10e4945109ea076fb1752b3ef6d0f3f5749a0f1e1c1e31282bb70df0a2d9` |

The [probe](../../scripts/lab/m3_browser_executor/memory_probe.py) normally
creates fixtures under `$HOME/.cache` or `$HOME`. A VM sharing only a dedicated
work directory can use `--temp-parent "$SHARED_PRIVATE_DIRECTORY"`. Select
an existing canonical absolute directory below HOME owned by the operator
with mode 0700. This keeps HOME and Docker client selection unchanged.
The probe creates a fresh child and removes only that child on exit.

Python 3.9.6 passed 21 offline tests. Each stager produced identical bytes
in two fresh directories. All seven payload hashes matched each manifest,
and neither package contained a live configuration.

```sh
cd scripts/lab/m3_browser_executor
python3 -I -B test_stage.py -q
python3 -I -B test_guardian.py -q
python3 -I -B test_stage_cold_navigation.py -q
python3 -I -B test_memory_probe.py -q
```

These checks used no running containers. After merge, review all ten source
hashes, including the executor, memory driver and account fixture, before
updating the current table. Verify the image ID in the selected Colima
context. Restage from the reviewed merge, compare all seven payload hashes,
run the staged validator and repeat both memory scenarios from source.
Bind the runner to the new staged path and its manifest's `executor.py`
digest. [Cold navigation](../runbooks/m3-cold-navigation.md#offline-packaging)
needs separate validation and installed review. The earlier synthetic
measurements do not qualify either merged package or a live workflow.

## Archive reload and package validation

A second disposable ARM64 Colima VM loaded both images from the
verified archive. The UID 501 image ID matched the candidate above.
At `55b3704b7613d49112ac67015a62e5f90db2d4ee`, the unmodified candidate
sources produced two packages. Both passed all seven wrapper checks
independently, including guardian cleanup. Neither package had a live
configuration.

| Package | Staging manifest SHA-256 |
| --- | --- |
| Standard | `cad9b78d526acf72e44c576ada3b84bd2792e9564c78808b08143cc1c7e45e4b` |
| Cold navigation | `e08e7904d11cdfabf0a6f29ebcd6a710a0cf0c3a5fbaaf97327de7fa950a04e8` |

The standard memory probe used `--temp-parent` on a dedicated private
mount. The workflow acknowledged all three phases. It peaked at 498.5 MiB
total and 476.8 MiB non-reclaimable. The deliberately terminated renderer
case peaked at 331.8 and 328.9 MiB respectively. It recorded failure in
0.14 seconds. Neither case had an OOM event or kill. The guardian cleaned
up both cases and the fixture directory was removed. The operator verified
that the VM held no containers, then removed the VM and its Docker context.
The default context stayed unchanged.

These measurements cover synthetic traffic and candidate packaging.
The cold wrapper check does not exercise navigation on an installed guest.
At the time of this rehearsal, the drill used the PR #1123 pins.

## Post-merge review

At `667b6e2347c19117119a3347dd42d25f7c3d1917`, the ten
[executor sources](../runbooks/m3-loopback-origin.md#historical-executor-pins-for-pr-1174)
and four runner files matched the reviewed candidate. Three executor
source hashes changed since PR #1123. The 27 runner tests passed.

A new ARM64 Colima VM used four CPUs, 6 GiB RAM and a 16 GiB disk.
The UID 501 image ID matched the reviewed image. Both W1 and
[BRW-27](../runbooks/m3-cold-navigation.md#historical-cold-package-for-pr-1174)
matched their earlier staging manifests, seven payload hashes per
package and configuration templates. Each staged validator passed all
seven checks and removed its fixture. No live configuration was used.

The synthetic workflow reached 516.2 MiB
of non-reclaimable memory. The renderer failure was recorded after
0.19 seconds. Both scenarios passed their checks.
The probe removed its fixture and the VM contained no remaining
containers. The VM and its Docker context were removed. The original
Docker context remained selected. Installed acceptance stays open.

## PR 1188 package replay

The ten [executor sources](../runbooks/m3-loopback-origin.md#current-executor-pins)
matched merge `b955ba9fb7aad05b7f89e3e72fa9395034b72480`. The four
[runner files](../runbooks/m3-loopback-origin.md#current-runner-pins)
still matched `667b6e2347c19117119a3347dd42d25f7c3d1917`. All 27 runner
tests passed. A disposable ARM64 Colima VM used four CPUs, 6 GiB RAM,
a 16 GiB disk and the verified UID 501 image. Only the private work
directory was shared. Colima logged that the host checkout path was
unavailable inside the VM. The staged files were accessible.

| Package | Staging manifest SHA-256 | Wrapper checks |
| --- | --- | --- |
| W1 | `c7376df032b38763524ee66bb373f3f94ed2f4f3f36514b96e729531529b0114` | 7/7 |
| [BRW-27](../runbooks/m3-cold-navigation.md#reviewed-cold-package) | `ea0f9fca2a64eeb83aea52c130db31a519fb0ca7c9264c4ae587e2ef07122e77` | 7/7 |

Both packages reproduced the independently staged template and manifest.
All seven payload hashes per package matched. No live configuration was
created. The standard synthetic workflow acknowledged initial startup,
cold restart and deletion. It peaked at 505.7 MiB total and 480.1 MiB
non-reclaimable. In the separate renderer termination case the adapter
recorded failure during desktop control within 0.12 seconds, with peaks
of 331.8 and 329.1 MiB respectively. Neither scenario recorded a cgroup
OOM event or kill. Both guardian checks passed.

The fixtures were removed and the dedicated Docker daemon reported no
remaining containers. Colima removed the VM and its context but left
the detached runtime data disk. The operator matched the profile and
16 GiB disk to this run, deleted it and verified its absence. The
original context stayed selected. Installed navigation, human review of the loaded
page and real guest workflows remain open.
