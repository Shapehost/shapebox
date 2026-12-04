# M5 helper-pair audit: REV_S5/REV_T5 pair (2026-12-04)

This is the G9 audit for the REV_S5 pass (W1⁗–W6): step 4b of the runbook's
[REV_S5 re-freeze revision](m5-lab02-installed-transition.md#re-freeze-revision-1-december-rev_s5-after-the-transition-launch-fix)
([order](m5-lab02-installed-transition.md#rev_s5-order-and-dependencies), row 4b).
Its SHA-256 is the REV_S5 pass's `audit_evidence_sha256` (A5.4 item 10). The approver of M5-H2 for this pass
(the user, step 5) reads this document together with:
- the G12 REV_S5 delta review, [m5-rev-s5-g12-delta-2026-12-03.md](../reports/m5-rev-s5-g12-delta-2026-12-03.md)
  (#891, merged at `21c01dd7`; "the delta"; its sections are G1–G8, the verdict and the freeze addendum);
- the REV_S4 audit, [m5-helper-pair-audit-rev-s4.md](m5-helper-pair-audit-rev-s4.md) ("the REV_S4 audit"; its
  sections are A4.1–A4.4);
- the first pair's audit, [m5-helper-pair-audit.md](m5-helper-pair-audit.md) ("the first-pair audit"; its section
  numbers are written §1–§5 here).

The marker files are reused byte for byte, and every hash is new. No older audit is edited:
- the first-pair audit stays at `audit_evidence_sha256` `ee2eec9e8a88be2edc4a0fedc41e8ad0c711a7749255a7f4a17e4be9b583ac12`
  (commit `0851bf73`);
- the REV_S2 audit stays at `baeb765090521e3765cabb91f76c2e9bb72ffb4fa73df46b122946a0cfb853e8`
  (commit `9992d12b`);
- the REV_S3 audit stays at `9728bf92e17d259324a9bfd04d3cd5bb9e910ac2545334604444a10df3465960`
  (commit `97bee4ea`);
- the REV_S4 audit stays at `7f7d3c99f6aa1cdada67c12030caa39b1c5fdbb07a27ce8131f10ea48fae31d8`
  (commit `7d542b1d`).

Their records bind those bytes: the earlier M5-H2 approvals, the W1‴–W5‴ and earlier window reports, M-C, and the
G3 install test (`scripts/lab/test_m5_lab02_install.py`, which pins `7f7d3c99…` until the
[REV_S5 value re-pins](m5-lab02-installed-transition.md#rev_s5-value-re-pins) of step 6b). So this audit is a fifth,
separate file. Where this document and an older audit disagree, this document wins for the REV_S5 pass. The
first-pair audit's [§2](m5-helper-pair-audit.md#2-git-diff-rev_s-rev_t) and
[§3](m5-helper-pair-audit.md#3-why-the-marker-changes-the-binary-and-nothing-else) apply to the new pair unchanged,
because the diff is the same (A5.1).

## A5.1 Revisions

| Name | Commit | Role |
| --- | --- | --- |
| `REV_S5` | `209328d6618d8d6483592f865946e9ef4307084a` | source, helper A5. Frozen: the merge of #888 (the S5-FIX PR) into `release/m5-rev-s5-base` (`REV_S4` plus the helper- and node-only backports of CKP-12, CKP-107, CKP-108 and C5) |
| `REV_T5` | `5047af9bcfbfbe3f1f7bf76b4d590d95ffdba775` | target, helper B5. The only commit on `REV_S5` ([#902](https://github.com/ccycv/agents-cloud/pull/902), DO NOT MERGE: like #511, #559, #608 and #792, it is the B-side source and is never merged) |

The freeze checks of the runbook's [step 2](m5-lab02-installed-transition.md#rev_s5-and-rev_t5) hold for
`REV_S5`. The coordinator's freeze record (3 December, about 22:50Z) records all four. The repeatable parts were
re-run for this audit (3 December, about 23:00Z):

```text
$ git rev-parse 209328d6^1 209328d6^2
1931f0d5bb5c7caeed8efe70b5a6de0a7a27c350      # REV_S4
eeb3e6c0a6aa6ed6182b6b178a20e36673bbc64b      # #888's reviewed head
$ git rev-parse 209328d6^{tree} eeb3e6c0^{tree}
3720ee00b6f5aae69f16e027b0f5b5050a7f45d5
3720ee00b6f5aae69f16e027b0f5b5050a7f45d5
$ git diff --name-only 1931f0d5 209328d6 | wc -l
52
$ git diff --name-only 1931f0d5 209328d6 -- migrations internal/httpapi internal/enrollment internal/serviceinstall \
    internal/installer internal/vmm internal/checkpoint cmd internal/machines
internal/httpapi/checkpoint_resume_failure_unrouted_test.go
internal/machines/checkpoint_resume_failure.go
$ git ls-remote origin release/m5-rev-s5-base
209328d6618d8d6483592f865946e9ef4307084a	refs/heads/release/m5-rev-s5-base
$ git diff --quiet 1931f0d5 209328d6 -- cmd/node-agent internal/releasebuild && echo unchanged
unchanged
```

The two paths under the forbidden prefixes are the two the runbook allows (freeze check 3). Because `REV_S5`'s tree
is `eeb3e6c0`'s, the G12 delta's G4 binaries, reproduced at `eeb3e6c0`, are `REV_S5`'s (A5.2 confirms that by
building `REV_S5` itself).

Checks a reviewer can repeat for the pair:

```text
$ git rev-parse 5047af9bcfbfbe3f1f7bf76b4d590d95ffdba775^
209328d6618d8d6483592f865946e9ef4307084a
$ git rev-list --count 209328d6..5047af9b
1
$ git diff --name-only 209328d6618d8d6483592f865946e9ef4307084a 5047af9bcfbfbe3f1f7bf76b4d590d95ffdba775
cmd/node-agent/build_marker.go
cmd/node-agent/build_marker_test.go
$ diff <(git diff 209328d6 5047af9b) <(git diff 49a1a075 a10be53c) && echo identical
identical
$ diff <(git diff 209328d6 5047af9b) <(git diff 1931f0d5 98d28e2b) && echo identical
identical
$ git rev-parse 5047af9b:cmd/node-agent/build_marker.go 5047af9b:cmd/node-agent/build_marker_test.go
9d2899325b6185a48b2dc3783fccff909f50f915
a8a1cbe71f0b3b3fa8058176b53e12e7a6fb91b4
```

The first `diff` is the runbook's `REV_T5` check, and it prints nothing. These are the blobs of the first-pair
audit's §2 and of `REV_T2`, `REV_T3` and `REV_T4` (A4.1). So `git diff REV_S5 REV_T5` is §2 byte for byte. As
before:
- only `build_marker.go` is compiled into a release binary;
- the marker text still says `parent REV_S 188b31a0…`, on purpose: the file is reused unchanged, and the text only
  has to be bytes that differ. Its meaning plays no part in the proof;
- `cmd/node-agent` is unchanged between `REV_S4` and `REV_S5` (freeze check 3 and the check above), so the marker
  compiles as it did at `REV_T4`. The marker test passes at `REV_T5` (A5.3).

## A5.2 Cold reproduction (lab host, release target)

- **Host:** the lab host (x86_64, kernel `7.0.0-44-generic`). Guards:
  - the lab gate read `open` (`open 2026-12-03T23:59:08Z (m-d …)`) before each run. While it read `draining`
    for m-d part L (from 22:55:45Z), the driver waited and started nothing;
  - the runner's free-space guard (95 GiB) passed before each run; the host had 248,072,843,264 B free
    (232 GiB by `df -BG`) after the last;
  - the runs went one container at a time, never two at once, in the runner's priority lane
    (`LABCI_PRIORITY=1`, M5 critical path). The first run queued for 2 minutes while 13 runs of other work were
    active;
  - no other container was touched. No container or network of this audit was left afterwards:
    `docker ps -a --filter name=rt5-` and the `labci-rt5-*` networks were empty.
- **Image:** `golang:1.27.3`, `sha256:e519d3b0a5b285e5aa53ab9eef02bc6bbb9cb04608389b743a136a9ce75f0d1e`
  (the image of §4, A2.2, A3.2, A4.2 and the delta's G4), `go version go1.27.3 linux/amd64`.
- **Container:** a fresh `--rm` container per run, started by the guarded runner `labci-run.sh` (`docker run --rm
  -i --cpus 4 --memory 4g`, a 4 GiB tmpfs `/tmp`). The CPU and memory caps are lower than A4.2's (8 CPUs, 12g):
  the runner's caps were lowered after the REV_S4 audit (4 CPUs from 28 November, 4g from 3 December). That
  changes no byte of the output; the build took 23–25 s instead of 17 s. There were no `--privileged` and no lab02 or lab01 access.
- **Sources:** the form of A4.2.
  - The runner tars the files of a clean detached worktree at the full commit (`git ls-files -co
    --exclude-standard`; `git status --porcelain` empty; 5,595 and 5,597 entries) and streams the tar over SSH into
    the container, which extracts it in `/src`.
  - The script is passed base64-encoded inside the container command, exactly as in A4.2:
    `echo <script base64> | base64 -d > /tmp/x.sh && echo script_sha256 … && tar -cf - . | sh /tmp/x.sh`.
    Each log starts with the script's SHA-256 as computed inside the container.
  - In every run, the tree's file-content digest
    (`find . -type f | LC_ALL=C sort | xargs sha256sum | sha256sum`) equals the digest of `git archive <commit>`
    extracted on the Mac:
    - `REV_S5`: `e226850df97d6322b94d86034c8e1c00f781a6382efbf3168a61b3e983d9f34b`, 5,595 files;
    - `REV_T5`: `10a9da486c3b75a1025b824bcf762a2564be78704cf4676ad7b030912f449dbb`, 5,597 files.

    The same Mac computation gives A4.2's `a878c9a9…4d5e` for `1931f0d5` and `4c8b208e…9639` for `98d28e2b`.
    (The delta's G4 and rv891 print `1d8d8969…109a` for this tree. That is their own digest form, which matched
    their own Mac value; the two forms are not compared with each other.)
- **Environment:** `env -i` with only `PATH`, an empty `HOME` (0 entries before the build) and
  `goEnvironment`'s fixed set (`internal/releasebuild/build.go:130-140` at `REV_S5`).
  - The arguments are `release-build`'s (`build.go:231`). The five names are `build.go:32`'s.
  - `internal/releasebuild` has no change since `1931f0d5` (A5.1), and so none since `49a1a075`.
  - No cache was shared. The runner always mounts its shared cache volumes at `/go/pkg/mod` and
    `/root/.cache/go-build`, but `env -i` with `HOME=/w/home` points `GOMODCACHE` and `GOCACHE` into the empty
    `HOME`, so no build read them (as in A4.2 and the delta's G4). Each build downloaded its 24 modules from the
    default proxy, verified by `go.sum`.
  - Every run ended with 2,688 build-cache files and 3 module-cache directories, as in A4.2.
- **Script:** `build.sh`, SHA-256 `500b71f3366ae9313d4effd3c9fa264522b013065b692ac06fef7487e1b7a566`: A4.2's, and
  so A2.2's listing, byte for byte. It is not repeated here.

| Run | Container | Start (UTC, 4 Dec) | `node-agent` SHA-256 | Size |
| --- | --- | --- | --- | ---: |
| A5 #1 | `rt5-a5-r1-go` (`REV_S5`) | 00:05:28 | `855d0e2e5d84e1188b3a90e45e55c8c40bfb4997c7a8fc9ff6a389082f69aa17` | 29383950 |
| B5 #1 | `rt5-b5-r1-go` (`REV_T5`) | 00:05:58 | `e6b0e4ef14ba6e4082890534ae669240ceadbf245cc1709bb209f579ff20ab61` | 29385160 |
| A5 #2 | `rt5-a5-r2-go` (`REV_S5`) | 00:06:27 | `855d0e2e5d84e1188b3a90e45e55c8c40bfb4997c7a8fc9ff6a389082f69aa17` | 29383950 |
| B5 #2 | `rt5-b5-r2-go` (`REV_T5`) | 00:06:57 | `e6b0e4ef14ba6e4082890534ae669240ceadbf245cc1709bb209f579ff20ab61` | 29385160 |

Each run built all five release binaries in 23–25 s, and both runs of each revision gave the same bytes. The
analysis containers (A5.3) did more cold builds, and those reproduced both node-agents as well: one more build of
each revision's five binaries (`rt5-analysis-go`), three more node-agent builds of each (`rt5-extra-go`,
`rt5-fips-go`, `rt5-dwarf-go`), one more of `REV_T5` (`rt5-fips2-go`) and the overlay build (A5.3).

| Binary | SHA-256 (`REV_S5` and `REV_T5`) | Size | Result |
| --- | --- | ---: | --- |
| `control-plane` | `d376d41eefbde1c30b9e1c11f919f01223e506c25e1dbdf311826bde5851214e` | 29168938 | identical |
| `control-plane-recovery` | `0da52c667fcc32c56955304142af68ab57430157bb91203446a5a1fdf07ca894` | 19985176 | identical |
| `guest-agent` | `656c6a33e6c4f8d32b8c7ae075bf440659d4850066487c5fc7839f459fe7f356` | 7685780 | identical (and equal to A2's, A3's and A4's) |
| `node-agent` | `HELPER_A5` `855d0e2e…aa17` / `HELPER_B5` `e6b0e4ef…ab61` | 29383950 / 29385160 | **differs** |
| `vmctl` | `3ffc35b3be2330ce44114ca032e879fbf8787db7ef94f49cbc15c38bcfc210de` | 22254017 | identical |

- **`HELPER_A5`** = `855d0e2e5d84e1188b3a90e45e55c8c40bfb4997c7a8fc9ff6a389082f69aa17` (29,383,950 bytes).
- **`HELPER_B5`** = `e6b0e4ef14ba6e4082890534ae669240ceadbf245cc1709bb209f579ff20ab61` (29,385,160 bytes).

`HELPER_A5` equals the delta's G4 `node-agent` value (its verdict's condition 1: "the REV_S5 audit's A5.2 must
equal it"). The other four `REV_S5` binaries equal G4's too, hash and size. `control-plane`,
`control-plane-recovery`, `node-agent` and `vmctl` all differ from the A4 binaries. That is the change
`REV_S4..REV_S5`, which the delta covers, not this audit.

**B5 is 1,210 bytes larger than A5.** B4 was 366 bytes smaller than A4, and B3 170 bytes larger than A3. As
before, the sign and size come from the compressed debug information, which A5.3 accounts for byte by byte.

The two halves of the guest-agent candidate-reuse check:
- **Build side:** `guest-agent` equals `656c6a33…` in every build.
- **Early check** (runbook,
  ["What is reused … (REV_S5)"](m5-lab02-installed-transition.md#what-is-reused-and-the-checks-that-allow-it-rev_s5),
  item 1):
  - The release-environment closure of `./cmd/guest-agent` at `REV_S5` is 19 internal packages plus
    `cmd/guest-agent`, the same 20 directories as at `REV_S4` (A4.2), without `internal/hostruntime`,
    `internal/localhelper`, `internal/nodeclient`, `internal/machines` or `internal/vmm/firecracker`.
    `go list -deps` ran in container `rt5-golist-go` under the release environment (`golist.sh`, A5.3).
  - `git diff --name-only 1931f0d5 209328d6 -- <those 20 directories> go.mod go.sum` prints nothing (also the
    delta's G5). The same command from `209328d6` to `5047af9b` prints nothing.
- **Binding half:** W1⁗'s signed manifest and C.2's extracted file (A5.4 item 4).

## A5.3 The difference is the marker and nothing else

The analysis ran in seven more fresh containers, one at a time, with the same runner, image and environment:

| Container | Start (UTC, 4 Dec) | Script | Trees |
| --- | --- | --- | --- |
| `rt5-analysis-go` | 00:07:28 | `analyze.sh`, the REV_S2 audit's, unchanged (SHA-256 `93b637ac5416f3186638e0caa966ee42db5d96c7e233238755ebda7f82ea5cd4`, byte-identical to A2.3's listing) | `REV_S5`, `REV_T5` |
| `rt5-extra-go` | 00:09:03 | `extra.sh`, the REV_S3 audit's, unchanged (`40cf77fefdee06b7f7049ffcc59615b905caf4f4c2d26d96ea6fb0649a551ef0`, byte-identical to A3.3's listing) | `REV_S5`, `REV_T5` |
| `rt5-fips-go` | 00:10:01 | `fips.sh`, the REV_S3 audit's, unchanged (`8f11bf071003f6ec30c9e7a5cf86593e46f0f190fb44183f5a35ea84f283f9c7`) | `REV_S5`, `REV_T5` |
| `rt5-fips2-go` | 00:10:49 | `fips2.sh`, the REV_S4 audit's, unchanged (`303e4dc100045b276b3fb5edf598721f070a5f931dff31a07818eb028a6f3706`, A4.3's listing) | `REV_T5` |
| `rt5-golist-go` | 00:11:18 | `golist.sh`, the REV_S3 audit's, unchanged (`865c6a30b27c2414ef8e838c53acb60aa8f80c1366eb4b0382c321a8597d304a`) | `REV_S5` |
| `rt5-dwarf-go` | 00:11:28 | `dwarf.sh`, the REV_S4 audit's, unchanged (`ffe59bb78220c9d29fa1d794427174903adb1cf52d1c25fe20dfaf968c920a89`, A4.3's listing) | `REV_S5`, `REV_T5` |
| `rt5-dwarf-s4-go` | 00:12:09 | `dwarf.sh` | `REV_S4`, `REV_T4` (for comparison) |

The unchanged scripts' comments still name the pair they were written for. Their bytes are unchanged on purpose,
so that their hashes match the older listings. No new script was needed, so this audit has no listing.

**The two trees.** Each pair script reads two trees with prefixes `s/` and `t/` on stdin. The container command
built them from the `REV_T5` tree that the runner had extracted in `/src`, as in A4.3:
`cp -a /src/. /x/t/ && cp -a /src/. /x/s/ && rm /x/s/cmd/node-agent/build_marker.go
/x/s/cmd/node-agent/build_marker_test.go && cd /x && tar -cf - s t | sh /tmp/x.sh`. `analyze.sh` printed
`tree_digest_s` `e226850d…f34b` and `tree_digest_t` `10a9da48…9dbb`, the Mac digests of `git archive 209328d6` and
`git archive 5047af9b` (A5.2). So `s/` is `REV_S5`'s tree byte for byte. `rt5-dwarf-s4-go` did the same from a
clean `REV_T4` worktree. Every tree was built cold, with an empty `HOME` per tree.

Every rebuild gave `HELPER_A5` and `HELPER_B5`, and `rt5-dwarf-s4-go` gave `HELPER_A4` `e126d95e…0c11` and
`HELPER_B4` `189d7110…058f` with A4.3's numbers exactly (below). In every structural respect, the results match the
first pair's (§4), the REV_S2 pair's (A2.3), the REV_S3 pair's (A3.3) and the REV_S4 pair's (A4.3), except the
compressed DWARF sizes and two padding-dependent counts, explained below:

- **Trees** (`diff -rq`): `Only in /w/t/cmd/node-agent: build_marker.go` and `… build_marker_test.go`.
- **Symbols** (`go tool nm`, kind and name, addresses ignored): 18,991 symbols in S5 and 18,994 in T5.
  Three were added and none removed: `D main..inittask`, `D main.helperBuildMarker`, `T main.init.0`.
- **Symbol sizes** (`go tool nm -size`): every symbol is equal except these:

  ```text
  < go:main.inittasks	D	1376
  > go:main.inittasks	D	1384      (+8: one more init task pointer)
  > main..inittask	D	16
  > main.helperBuildMarker	D	16
  > main.init.0	T	57
  < runtime.gcdata	r	1603
  > runtime.gcdata	r	1604       (+1: pointer bitmap for the new .data word)
  ```

  These are the deltas of §4.2, A2.3, A3.3 and A4.3. Only `runtime.gcdata`'s base differs (1603 here, 1597 at
  `REV_S4`): `REV_S5`'s own code, not the marker.
- **Code** (normalized `go tool objdump`, §4.7's sed): 2,242,601 lines for S5 and 2,242,619 for T5.
  - The whole difference is the 16-instruction `main.init.0`, identical line for line to §4.3, A2.3, A3.3 and A4.3
    (a 19-line diff: one hunk header, the `TEXT` line, 16 instructions and the trailing blank line).
  - Un-normalized, line 23 is `CMPQ main.helperBuildMarker+8(SB), $0x0`, line 24 is
    `CALL runtime.gopanic(SB)`, and line 21 is `CALL runtime.morestack_noctxt.abi0(SB)`.
  - The multiset of direct `CALL` targets over the whole binary differs only by
    `runtime.gopanic(SB)` 2064 → 2065 and `runtime.morestack_noctxt.abi0(SB)` 10082 → 10083.
- **Sections** (`size -A -d`, changed only):

  | ELF section | Size S5 | Size T5 | Δ | REV_S4 pair's Δ (A4.3) |
  | --- | ---: | ---: | ---: | ---: |
  | `.text` | 10841265 | 10841329 | +64 | +64 |
  | `.rodata` | 684729 | 684889 | +160 | +160 |
  | `.gopclntab` | 8042801 | 8043025 | +224 | +208 |
  | `.noptrdata` | 405281 | 405313 | +32 | +32 |
  | `.data` | 115426 | 115458 | +32 | +32 |
  | `.debug_line`, `.debug_frame`, `.debug_info`, `.debug_loclists`, `.debug_rnglists`, `.debug_addr` (compressed) | | | +117, −20, +1045, −5, −25, −19 | −149, −12, −362, +6, −2, +31 |

  Every other section that `size -A` lists is unchanged. `readelf -S -W` adds the sections that `size -A`
  does not list:
  - `.symtab` +72 (3 symbols × 24 bytes);
  - `.strtab` +50 (the three names with their NUL bytes: 15 + 23 + 12);
  - `.shstrtab` unchanged.
- **`.noptrdata` +32 and `.data` +32**, as in A3.3 and A4.3: `nm` places `main..inittask` (16 bytes, new, at
  `0x184f3a0`) and `go:main.inittasks` (+8, at `0x185e360`) in `.noptrdata`, and `main.helperBuildMarker`
  (16 bytes, at `0x18b2660`) in `.data`. The +24 and +16 bytes of symbols round up to +32 each. No other symbol
  changes size.
- **Debug information, compressed and decompressed** (`dwarf.sh`). Go writes the `.debug_*` sections compressed
  (`readelf` flag `C` on all of them except `.debug_gdb_scripts`, in all four binaries). `dwarf.sh` compares each
  section's size as built and after `objcopy --decompress-debug-sections`, for this pair and, in a new run, for the
  REV_S4 pair:

  | Section | Δ compressed, REV_S5 pair | Δ compressed, REV_S4 pair | Δ decompressed, REV_S5 pair | Δ decompressed, REV_S4 pair |
  | --- | ---: | ---: | ---: | ---: |
  | `.debug_line` | +117 | −149 | +51 | +51 |
  | `.debug_frame` | −20 | −12 | +48 | +48 |
  | `.debug_info` | +1045 | −362 | +64 | +64 |
  | `.debug_loclists` | −5 | +6 | 0 | 0 |
  | `.debug_rnglists` | −25 | −2 | 0 | 0 |
  | `.debug_addr` | −19 | +31 | +8 | +8 |
  | `.debug_abbrev`, `.debug_gdb_scripts` | 0 | 0 | 0 (bytes equal) | 0 (bytes equal) |
  | **all `.debug_*`** | **+1093** | **−488** | **+171** | **+171** |

  - The REV_S4 columns are A4.3's, reproduced on 4 December by `rt5-dwarf-s4-go` value for value (and A4.3's
    REV_S3 column had the same decompressed +171).
  - Decompressed, the marker adds the same debug information in every pair, section by section. The two
    location-list sections keep their size but differ in content, because offsets move.
  - Only the compressed sizes differ between the pairs. A compressed size depends on the whole section's content,
    and that content differs between the REV_S4 and REV_S5 node-agents (the delta). The same +171 bytes therefore
    compress to +1093 bytes here, −488 at `REV_S4` and +43 at `REV_S3`. That is why B5 is larger than A5 while B4
    was smaller than A4: the reading of A4.3 and of the rv793 review, confirmed a third time.
  - The decompressed files written by `objcopy` differ by +360 bytes here (A5 37,795,192 → B5 37,795,552) and by
    +352 in the REV_S4 pair (37,558,832 → 37,559,184). In both, the sections differ by the same +171 (DWARF), +72
    (`.symtab`) and +50 (`.strtab`); the remainder is layout in the file `objcopy` writes. This audit does not
    account those files byte by byte, and nothing depends on them: the per-section comparison above is the check.
- **File size** (`readelf -S -W`, `readelf -l -W`): the allocated growth (+512 bytes over the five sections above)
  stays inside the last page of the RW `LOAD` segment. That segment's file end moves from `0x14cdda0` to
  `0x14cdde0`. The first non-allocated section, `.debug_abbrev`, starts at file offset `0x14ce000` in both
  binaries, so the allocated sections add nothing to the file size. The +1,210 bytes are all non-allocated:

  | Part | Bytes |
  | --- | ---: |
  | compressed DWARF (+117 −20 +1045 −5 −25 −19) | +1093 |
  | `.symtab` | +72 |
  | `.strtab` | +50 |
  | alignment padding before the 8-aligned `.symtab` (6 bytes in S5, 1 in T5) | −5 |
  | **total** | **+1210** |

  `.debug_addr` ends at `0x1aaf90a` in S5 and `0x1aafd4f` in T5, and `.symtab` starts at `0x1aaf910` and
  `0x1aafd50`. The file ends at the end of `.shstrtab` (29,383,950 = `0x1c05c10` + `0xfe` in S5).
- **`.gopclntab`:** the only new strings are `github.com/ccycv/agents-cloud/cmd/node-agent/build_marker.go`
  and `main.init.0`, plus one non-text run (four tab bytes and `u7`) in the table data. In the table header,
  `nfunc` goes 14734 → 14735 and `nfiles` 1717 → 1718. The +224 splits by subtable, from the header's offsets
  (all multiples of 8 in both binaries):

  | Subtable | Δ | REV_S4 pair's Δ (A4.3) |
  | --- | ---: | ---: |
  | function names | +8 | +8 |
  | CU file index | +8 | +0 |
  | file names | +64 | +56 |
  | pc-value tables | +72 | +72 |
  | function table and `_func` records | +72 | +72 |
  | **total** | **+224** | **+208** |

  Every part is the one new function `main.init.0` in the one new file `build_marker.go`. Only the CU file index
  and file-name shares differ from A4.3's. That is padding: each subtable is padded to an 8-byte boundary, the new
  file name takes 61 bytes with its NUL and the CU index one 4-byte entry, and `REV_S5`'s own files and functions
  changed where each subtable ended before the marker's entries were added.
- **Strings in the other sections** (`strings -n 6` of each section, extracted with `objcopy`):
  `.typelink`, `.itablink`, `.noptrdata`, `.data`, `.go.buildinfo` and `.go.fipsinfo` show no difference.
- **`.go.fipsinfo`** (`fips.sh`): the section is 120 bytes in both binaries. As in A3.3 and A4.3:
  - the 16-byte magic is equal;
  - the 32-byte HMAC-SHA256 (offsets 16–47) differs;
  - the section's own address `0x184e8a0` is equal;
  - the start and end addresses of the module's four regions differ, and only those (differing bytes: 16–47 and
    56, 64, 72, 73, 80, 81, 88, 96, 104, 112, the same list as A4.3).

  | Region | Shift S5 → T5 | Section growth before it |
  | --- | ---: | --- |
  | text | `+0x40` | `.text` +64. `main.init.0` is at `0xdc2b60`, below `go:textfipsstart` `0xde4660` |
  | rodata | `+0xa0` | `.rodata` +160 |
  | noptrdata | `+0x20` | `.noptrdata` +32 |
  | data | `+0x40` | `.noptrdata` +32 and `.data` +32 |

  These are A3.3's and A4.3's shifts. The normalized disassembly differs only by `main.init.0`, so the FIPS text
  is the same code at a new address. The symbol sizes differ only as listed above, so the FIPS data holds the same
  symbols. The HMAC covers the regions' loaded bytes, which include addresses that moved. That is why the HMAC
  changes. It is checked at run time:
  - both binaries start under `GODEBUG=fips140=on`, which runs the module's self-verification at
    initialization, and both reach the normal usage refusal (`node agent failed: use enroll, …`, exit 1)
    without a `fips140` message;
  - negative control 1 (`fips.sh`): a copy of T5 with one HMAC byte flipped panics with
    `fips140: verification mismatch` (exit 2) under the same setting. Without the setting it exits 1 with no
    `fips140` line;
  - negative control 2 (`fips2.sh`): a copy of T5 with one byte flipped 64 bytes after `go:rodatafipsstart`
    (`0xefe688`, file offset 11,527,880; `cmp` counts 1 differing byte) panics the same way (exit 2). So the HMAC
    does cover the region bytes.

  So the field is derived from the layout and stays self-consistent. It adds no behaviour.
- **`.rodata`:**
  - T5 contains the marker text once and the panic text `node-agent: helper build marker missing` once; S5
    contains neither.
  - The multiset of alphabetic words (4 or more letters) differs by A4.3's text entries:
    - the words of those two texts (`agent`, `build`, `cloud`, `helper` ×2, `marker` ×2, `pair`, `parent`,
      `target`);
    - the same two joins: S5 `cnordinary` became T5 `cnnode`, `missingordinary`, and S5 `modeembedded` became
      T5 `modeagents`, `cembedded`;
    - and by non-text runs only: S5 `FDDDDD`, `RUUUUUUU` ×2, `UUUUUUU` ×2, `ffffffffff`, `ffffffffffffffff` and
      T5 `JUUUUUUU`, `JUUUUUUUU`, `TUUUUUUU`, `UUUUUUUU`, `ZUUUU`, `ffffffff`, `ffffffffffff`, `fffffffffffffff`.
      These runs differ from A4.3's list, because they are the bitmap bytes next to the shifted data, which
      depend on each revision's layout.
  - The rest of the difference is non-text byte runs: 13 `strings` lines occur only in T5. Split around the two
    texts, they give 15 fragments. 8 of them occur in S5's `.rodata`. The other 7 (`&ffffffff""`, `JUUUUUUU5`,
    `JUUUUUUUU`, `TUUUUUUU`, `ZUUUU&`, `ffffffffffff"ff"`, `fffffffffffffff&`) are bit patterns of the same kind
    as A3.3's and A4.3's eight: shifted bitmap data, not text.
- **Build info:** `go version -m` (without the file-name line) is identical.
- **Overlay equivalence:** `REV_T5` built with `-overlay` mapping `build_marker.go` to deleted gives
  `855d0e2e…aa17`. That is `HELPER_A5`, so `cmp` passes.
- **`cmp -l`:** 15,075,904 differing bytes over the common length (S5 is the shorter file this time).
- **Marker test on `REV_T5`:** `go test -count=1 -run TestHelperBuildMarkerIsLinked ./cmd/node-agent/`
  passed (`ok … 1.302s`) under the same clean environment. Its expectation of exactly three new symbols
  therefore holds at `REV_S5`: `cmd/node-agent` still has no other `init`.
- **Scripts.** `build.sh`, `analyze.sh`, `extra.sh`, `fips.sh`, `fips2.sh`, `golist.sh` and `dwarf.sh` are the
  earlier listings, byte for byte (hashes above). Only the driver is new: `run.sh` (SHA-256 prefix `3b83fc93e87f`)
  is A4.3's driver with the `rt5` names, `LABCI_PRIORITY=1` and a clean-worktree check, and `all.sh`
  (`12e83be76847`) runs the eleven runs in order, waiting while the gate is not `open`.

**Logs.** The eleven run logs, the driver log and the scripts are kept on the Mac under
`~/.local/share/agents-cloud-tools/rev-s5-audit-logs-20261204/` (`0700`), in `logs/` and `scripts/`. SHA-256
prefixes:
- `labci-rt5-a5-r1.log` `59b32d61fb8a`, `labci-rt5-b5-r1.log` `c328a4dfa338`, `labci-rt5-a5-r2.log`
  `51045c0ab81f`, `labci-rt5-b5-r2.log` `8047cba4c1ed`;
- `labci-rt5-analysis.log` `88659e616e1a`, `labci-rt5-extra.log` `480a8fab6887`, `labci-rt5-fips.log`
  `494b08bb8d2d`, `labci-rt5-fips2.log` `0e6c18c6bd87`, `labci-rt5-golist.log` `60cc8f44b5f7`,
  `labci-rt5-dwarf.log` `96ede06604c2`, `labci-rt5-dwarf-s4.log` `499cb8705dc9`;
- `driver.log` `4acc70b1c3dd`.

## A5.4 What the M5-H2 approver checks for the REV_S5 pass

1. `REV_T5^ = REV_S5`, `REV_T5` is the only commit on it, and the diff is §2 byte for byte (A5.1). The runbook's
   `REV_T5` check prints nothing.
2. §3 holds unchanged: the diff adds no behaviour.
3. Every binary except node-agent is identical between the pair. node-agent differs only by the marker, and
   both hashes were reproduced cold, twice each (A5.2, A5.3). B5 is 1,210 bytes larger than A5 only because the
   compressed debug sections compress differently. Decompressed, the marker adds the same +171 bytes of debug
   information as in the REV_S4 and REV_S3 pairs (A5.3).
4. **The W1⁗ binding (B.2 cross-check).** At W1⁗ (B.2/C.2 of release A5 and release B5), the signed manifests'
   `bin/node-agent` values must equal `HELPER_A5` and `HELPER_B5`, and `manifest_cmp` must be 0. A5's
   `bin/guest-agent` must equal `656c6a33…` for the candidate to be reused.
   - **B.2 had not run when this audit was written** (4 December, about 00:15Z: no W1⁗ report or PR existed). So
     the cross-check that A4.4 item 4 could record is the approver's here, from the W1⁗ report:
     - A5's and B5's `bin/node-agent` rows are `855d0e2e…aa17` (29,383,950 B, `source_commit` `209328d6…`) and
       `e6b0e4ef…ab61` (29,385,160 B, `source_commit` `5047af9b…`);
     - both releases' other four `bin/` rows equal A5.2's identical values, and their unit and sysusers rows are
       `6178afe7…` and `648519ac…` (`internal/serviceinstall` is unchanged, freeze check 3);
     - the report records `manifest_cmp=0`, with `helper_a` and `helper_b` printed as the same two values;
     - C.2's extracted `bin/guest-agent` is `656c6a33…`.

     These values belong in the W1⁗ report (its
     [release bindings](m5-lab02-installed-transition.md#w1-release-bindings) table), not in this document, so this
     document's `audit_evidence_sha256` stays valid.
   - B.2's output is discarded if M5-H2 is refused (runbook row 4).
   - A mismatch stops the run before step 6b until it is explained and re-audited, with a new dated audit and a new
     hash.
5. **The G12 REV_S5 verdict: APPROVE WITH CONDITIONS**
   ([Verdict for REV_S5](../reports/m5-rev-s5-g12-delta-2026-12-03.md#verdict-for-rev_s5); #891, merged at
   `21c01dd7`). Its conditions:
   1. **W1⁗ binding (B.2/C.2).** Release A5's signed manifest rows equal G4: `bin/control-plane` `d376d41e…214e`,
      `bin/control-plane-recovery` `0da52c66…a894`, `bin/guest-agent` `656c6a33…f356`, `bin/node-agent`
      `855d0e2e…aa17` and `bin/vmctl` `3ffc35b3…10de`. C.2's extracted `bin/guest-agent` is `656c6a33…` too. B5
      may differ from A5 only in `bin/node-agent`. A5.2 reproduces every G4 value at `209328d6` itself, and
      `HELPER_A5` equals `855d0e2e…aa17`: **the reproduction half is met** (as rv891's own run `rv891-cold` also
      found). The B.2 and C.2 halves are open (item 4).
   2. **The full `internal/hostruntime` run before M5-H2.** Recorded **met** there (G7 and the freeze addendum).
      It is the runbook's hard gate before M5-H2 is asked.
   3. **N1** (the console tail stays; r4 archives and removes `/var/lib/agents-cloud-helper/console`, bound in
      step 9, before step 7), 4. **N8** (the observation script fix and `snapshot_create=cut` before W3⁗ E.4) and
      5. **N9–N12** (the coordinator's runbook edit) are the coordinator's, and none of them is decided by this
      audit.
   6. **The REV_S4 conditions** stand as its G6 records them.

   The report's open item (`namespacePresent` on lab02's iproute2) is `REV_S4` behaviour, unchanged in the delta,
   and so present in both A5 and B5. It is not a freeze condition.
6. **B5 carries every REV_S5 change, which matters for W5⁗.** W5⁗ I.5's transition launch and K.1's suspend run on
   helper B, after the handoff.
   - Source: `git diff --quiet 209328d6 5047af9b -- internal` is true. So B5 has A5's CKP-107 history check,
     CKP-108's unspawned record and drain, the CKP-12 causes, the C5 timing and the console tail. It also keeps
     `REV_S4`'s snapshot-create fix: `internal/vmm/firecracker/client.go` at `REV_S5` is still the fixed blob
     `b4457e9a…` (A4.4 item 6).
   - Binary: B5's symbols are A5's plus the three marker symbols, and its normalized code is A5's plus
     `main.init.0` (A5.3).
7. **What A5 and B5 log that A4 and B4 did not** (the delta's
   [approver input](../reports/m5-rev-s5-g12-delta-2026-12-03.md#verdict-for-rev_s5), and the runbook's
   [journal lines under REV_S5](m5-lab02-installed-transition.md#journal-lines-under-rev_s5)):
   - one `checkpoint_suspend_timing` line per suspend that reached the manager
     (`internal/localhelper/checkpoint_resume_diagnostic.go:131` at `209328d6`). There is still no
     `checkpoint_suspend_failure` event: it occurs in no Go file at `209328d6` (`git grep`: 0 files);
   - typed causes on refused helper calls: the helper's `checkpoint_resume_failure` (`:39`) and
     `checkpoint_transition_resume_failure` (`:67`) events, the response header, and the node's
     `checkpoint_resume_failure_cause` and `checkpoint_resume_failure_report` lines. The REV_S4 CP refuses the
     node's report with 403 and records nothing, so `outcome=not_recorded status=403` is the expected report line;
   - escaped guest console bytes under `/var/lib/agents-cloud-helper/console`
     (`internal/hostruntime/console_tail_linux.go:41` at `209328d6`), the subject of N1.

   The marker adds no line to any of these: B5 logs exactly what A5 logs (item 6).
8. **The carried E.4 rule is approved together with M5-H2, before W3⁗ E.4.** The rule is the runbook's
   [E.4 under REV_S4: a suspend that fails after Pause](m5-lab02-installed-transition.md#e4-under-rev_s4-a-suspend-that-fails-after-pause),
   carried unchanged by [Carried rules under REV_S5](m5-lab02-installed-transition.md#carried-rules-under-rev_s5):
   points S0–S4, `observe-suspend.sh` required at S2 and S3, its stop row for W3⁗ E.4 and W5⁗ K.1, and the C5
   addition (S2 and S3 record the timing line; a missing line is `no_event`, not a stop).
   - It governs E.4, K.1 and any suspend from W3⁗ to W6.
   - Approving A5 is not a substitute for approving the rule. The timing line makes a failed suspend's stage
     visible, but nothing in A5 or B5 recovers a suspend that fails after Pause (item 9).
9. **D5, the typed recovery after a post-Pause failure, is not in `REV_S5`.**
   - Its design is #791 ([checkpoint-post-pause-recovery.md](../design/checkpoint-post-pause-recovery.md), status
     Proposed, not implemented). `d080c192` is not an ancestor of `209328d6`, and the design file does not exist
     there.
   - Until D5 is decided and built for a later release, an S3 stop at E.4 or K.1 means an abandon teardown and a
     fresh install (rule S4).
   - D5 is the user's decision, and M5-H2 does not take it.
10. `audit_evidence_sha256` for the REV_S5 pass is computed as in the first-pair audit's Pending B.2 item 6, A3.4
    item 5 and A4.4 item 10, over this file, taken from the commit that holds it:

    ```sh
    git show <commit>:docs/runbooks/m5-helper-pair-audit-rev-s5.md | sha256sum
    ```

    - The document cannot contain its own value. The value goes in these places, together with the commit it was
      taken from:
      - the M5-H2 approval (step 5), quoted verbatim in the W1⁗ report;
      - the W5⁗ I.1 transition policy;
      - from step 6b, the runbook's [REV_S5 value re-pins](m5-lab02-installed-transition.md#rev_s5-value-re-pins)
        and the install test's pins (`AUDIT` = `m5-helper-pair-audit-rev-s5.md`, `AUDIT_EVIDENCE_SHA`).
    - It is never `7f7d3c99…`, `9728bf92…`, `baeb7650…` or `ee2eec9e…`.
    - The hash depends only on the file's bytes. Any later commit whose copy of the file is byte-identical
      (for example the merge that adds this file) gives the same value.
    - A merge or review that changes the file gives a new value, which must be recomputed.
