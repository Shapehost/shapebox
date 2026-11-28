# M5 helper-pair audit: REV_S4/REV_T4 pair (2026-11-27)

This is the G9 audit for the REV_S4 pass (W1‴–W6): step 4b of the runbook's
[REV_S4 re-freeze revision](m5-lab02-installed-transition.md#re-freeze-revision-27-november-rev_s4-after-the-snapshot-create-fix).
Its SHA-256 is the REV_S4 pass's `audit_evidence_sha256` (A4.4 item 10). The approver of M5-H2 for this pass
(the user, step 5) reads this document together with:
- the G12 REV_S4 delta review, [m5-rev-s-review.md, "REV_S4 delta review"](m5-rev-s-review.md#addendum-rev_s4-delta-review-2026-11-27)
  ("the delta"; its sections are F1–F8);
- the REV_S3 audit, [m5-helper-pair-audit-rev-s3.md](m5-helper-pair-audit-rev-s3.md) ("the REV_S3 audit"; its
  sections are A3.1–A3.4);
- the first pair's audit, [m5-helper-pair-audit.md](m5-helper-pair-audit.md) ("the first-pair audit"; its section
  numbers are written §1–§5 here).

The marker files are reused byte for byte, and every hash is new. No older audit is edited:
- the first-pair audit stays at `audit_evidence_sha256` `ee2eec9e8a88be2edc4a0fedc41e8ad0c711a7749255a7f4a17e4be9b583ac12`
  (commit `0851bf73`);
- the REV_S2 audit stays at `baeb765090521e3765cabb91f76c2e9bb72ffb4fa73df46b122946a0cfb853e8`
  (commit `9992d12b`);
- the REV_S3 audit stays at `9728bf92e17d259324a9bfd04d3cd5bb9e910ac2545334604444a10df3465960`
  (commit `97bee4ea`).

Their records bind those bytes: the earlier M5-H2 approvals and window reports, M-C, and the G3 install test
(`scripts/lab/test_m5_lab02_install.py`, which pins `9728bf92…` until the
[REV_S4 value re-pins](m5-lab02-installed-transition.md#rev_s4-value-re-pins) of step 6b). So this audit is a fourth,
separate file. Where this document and an older audit disagree, this document wins for the REV_S4 pass. The
first-pair audit's [§2](m5-helper-pair-audit.md#2-git-diff-rev_s-rev_t) and
[§3](m5-helper-pair-audit.md#3-why-the-marker-changes-the-binary-and-nothing-else) apply to the new pair unchanged,
because the diff is the same (A4.1).

## A4.1 Revisions

| Name | Commit | Role |
| --- | --- | --- |
| `REV_S4` | `1931f0d5bb5c7caeed8efe70b5a6de0a7a27c350` | source, helper A4. Frozen REV_S4 candidate: the merge of #786 into `release/m5-rev-s4-base` (`REV_S3` plus the snapshot-create timeout fix) |
| `REV_T4` | `98d28e2bb9a6c6b17bcdc585218e22022bd3cdde` | target, helper B4. The only commit on `REV_S4` ([#792](https://github.com/ccycv/agents-cloud/pull/792), DO NOT MERGE: like #511, #559 and #608, it is the B-side source and is never merged) |

The freeze checks of the runbook's [step 2](m5-lab02-installed-transition.md#rev_s4-and-rev_t4) hold for
`REV_S4`. They were re-run for this audit (27 November, about 21:20Z):

```text
$ git rev-parse 1931f0d5^1 1931f0d5^2
3cadf7d139225b77975d1ff7a94beeb27099c567      # REV_S3
312521b5c853504e3f71e37f7219af5fbfed3d46      # #786's head
$ git diff --numstat 3cadf7d1 1931f0d5
35	6	internal/vmm/firecracker/client.go
184	0	internal/vmm/firecracker/client_test.go
$ git rev-parse 1931f0d5:internal/vmm/firecracker/client.go a16b2edd:internal/vmm/firecracker/client.go
b4457e9a15d44075c4c6357248b8ac3a51311718
b4457e9a15d44075c4c6357248b8ac3a51311718
$ git ls-remote origin release/m5-rev-s4-base
1931f0d5bb5c7caeed8efe70b5a6de0a7a27c350	refs/heads/release/m5-rev-s4-base
$ git diff --quiet 3cadf7d1 1931f0d5 -- cmd/node-agent internal/releasebuild && echo unchanged
unchanged
```

Checks a reviewer can repeat for the pair:

```text
$ git rev-parse 98d28e2bb9a6c6b17bcdc585218e22022bd3cdde^
1931f0d5bb5c7caeed8efe70b5a6de0a7a27c350
$ git rev-list --count 1931f0d5..98d28e2b
1
$ git diff --name-only 1931f0d5bb5c7caeed8efe70b5a6de0a7a27c350 98d28e2bb9a6c6b17bcdc585218e22022bd3cdde
cmd/node-agent/build_marker.go
cmd/node-agent/build_marker_test.go
$ diff <(git diff 1931f0d5 98d28e2b) <(git diff 49a1a075 a10be53c) && echo identical
identical
$ diff <(git diff 1931f0d5 98d28e2b) <(git diff 3cadf7d1 a21b46a3) && echo identical
identical
$ git rev-parse 98d28e2b:cmd/node-agent/build_marker.go 98d28e2b:cmd/node-agent/build_marker_test.go
9d2899325b6185a48b2dc3783fccff909f50f915
a8a1cbe71f0b3b3fa8058176b53e12e7a6fb91b4
```

These are the blobs of the first-pair audit's §2, of `REV_T2` and of `REV_T3` (A3.1). So `git diff REV_S4 REV_T4`
is §2 byte for byte. As before:
- only `build_marker.go` is compiled into a release binary;
- the marker text still says `parent REV_S 188b31a0…`, on purpose: the file is reused unchanged, and the text only
  has to be bytes that differ. Its meaning plays no part in the proof;
- `cmd/node-agent` is unchanged between `REV_S3` and `REV_S4`, so the marker compiles as it did at `REV_T3`. The
  marker test passes at `REV_T4` (A4.3).

## A4.2 Cold reproduction (lab host, release target)

- **Host:** the lab host (x86_64, kernel `7.0.0-44-generic`). Guards:
  - the lab gate read `open` (`open 2026-11-27T18:22:34Z (m5-obs-e4 done …)`) before each run;
  - the host had 112,453,988,352 B free before the first run (105 GiB by `df -BG`, above the runner's 100 GiB
    guard) and 112,548,335,616 B after the last;
  - the runs went one container at a time, never two at once;
  - no other container was touched. Containers of other work, such as `rv788-hr-go`, `ti-c-death-a-go` and
    `mq3-756-qh3-go`, and other tenants' containers, were left alone.
- **Image:** `golang:1.27.3`, `sha256:e519d3b0a5b285e5aa53ab9eef02bc6bbb9cb04608389b743a136a9ce75f0d1e`
  (the image of §4, A2.2, A3.2 and the delta's F4), `go version go1.27.3 linux/amd64`.
- **Container:** a fresh container per run, started by the guarded runner `labci-run.sh` (`docker run --rm -i
  --cpus 8 --memory 12g`, a 4 GiB tmpfs `/tmp`). There were no `--privileged` and no lab02 or lab01 access. No
  container or network was left afterwards: `docker ps -a --filter name=au4-` and the `labci-au4-*` networks were
  empty.
- **Sources:** this differs in form from A3.2 and is the form of the delta's F4.
  - The runner tars the files of a clean detached worktree at the full commit (`git ls-files -co
    --exclude-standard`; `git status --porcelain` empty; 5,571 and 5,573 entries) and streams the tar over SSH into
    the container, which extracts it in `/src`.
  - The script is passed base64-encoded inside the container command. The command is:
    `echo <script base64> | base64 -d > /tmp/x.sh && echo script_sha256 … && tar -cf - . | sh /tmp/x.sh`.
    So `build.sh` reads the tree on stdin exactly as in A3.2, and each log starts with the script's SHA-256 as
    computed inside the container.
  - In every run, the tree's file-content digest
    (`find . -type f | LC_ALL=C sort | xargs sha256sum | sha256sum`) equals the digest of `git archive <commit>`
    extracted on the Mac. So the sources are the `git archive` trees of A3.2's form:
    - `REV_S4`: `a878c9a9bb00a36831cea27b5d7f33765e3afc73755b0f4cae3cc956d2344d5e`, 5,571 files (the delta's F4
      digest);
    - `REV_T4`: `4c8b208e34ea4ca15b355de08e28deece4e352329b95b1ee9d3bc52bca6d9639`, 5,573 files.
- **Environment:** `env -i` with only `PATH`, an empty `HOME` (0 entries before the build) and
  `goEnvironment`'s fixed set (`internal/releasebuild/build.go:130-140` at `REV_S4`).
  - The arguments are `release-build`'s (`build.go:231`). The five names are `build.go:32`'s.
  - `internal/releasebuild` has no change since `3cadf7d1` (A4.1), and so none since `49a1a075`.
  - The module cache was not shared. The runner mounts its shared cache volumes at `/go/pkg/mod` and
    `/root/.cache/go-build`, but `env -i` with `HOME=/w/home` points `GOMODCACHE` and `GOCACHE` into the empty
    `HOME`, so no build read them (as in F4). Each build downloaded its 24 modules from the default proxy, verified
    by `go.sum`.
  - Every run ended with 2,688 build-cache files, as in A3.2.
- **Script:** `build.sh`, SHA-256 `500b71f3366ae9313d4effd3c9fa264522b013065b692ac06fef7487e1b7a566`. It is
  byte-identical to the listing in A2.2: extracting that listing from the REV_S2 audit gives the same hash, so it is
  not repeated here.

| Run | Container | Start (UTC, 27 Nov) | `node-agent` SHA-256 | Size |
| --- | --- | --- | --- | ---: |
| A4 #1 | `au4-a4-r1-go` (`REV_S4`) | 21:26:35 | `e126d95ea07d78147ed6d1f347b725a03aa1a0a4be8fea1dc24082a5c86b0c11` | 29199666 |
| B4 #1 | `au4-b4-r1-go` (`REV_T4`) | 21:27:03 | `189d711039c541ff638be63161423bca9db87fbfbd2a5a637a9762842b49058f` | 29199300 |
| A4 #2 | `au4-a4-r2-go` (`REV_S4`) | 21:27:27 | `e126d95ea07d78147ed6d1f347b725a03aa1a0a4be8fea1dc24082a5c86b0c11` | 29199666 |
| B4 #2 | `au4-b4-r2-go` (`REV_T4`) | 21:27:49 | `189d711039c541ff638be63161423bca9db87fbfbd2a5a637a9762842b49058f` | 29199300 |

Each run built all five release binaries in 17 s, and both runs of each revision gave the same bytes. The analysis
containers (A4.3) did more cold builds, and those reproduced both node-agents as well: one more build of each
revision's five binaries, three more node-agent builds of each, and one more of `REV_T4`.

| Binary | SHA-256 (`REV_S4` and `REV_T4`) | Size | Result |
| --- | --- | ---: | --- |
| `control-plane` | `12c01bac218033515f555b5d279c54b62c41b8672bba163bbc67f68b67219256` | 29167634 | identical |
| `control-plane-recovery` | `96a9627dd09084f7fda721133ec197044f250a900116b2868bdca205ea868feb` | 19981760 | identical |
| `guest-agent` | `656c6a33e6c4f8d32b8c7ae075bf440659d4850066487c5fc7839f459fe7f356` | 7685780 | identical (and equal to A2's and A3's) |
| `node-agent` | `HELPER_A4` `e126d95e…0c11` / `HELPER_B4` `189d7110…058f` | 29199666 / 29199300 | **differs** |
| `vmctl` | `c511f9dc33d1da006ee65bef181e883821d18bb82c97608c749a5df9c7a17551` | 22229976 | identical |

- **`HELPER_A4`** = `e126d95ea07d78147ed6d1f347b725a03aa1a0a4be8fea1dc24082a5c86b0c11` (29,199,666 bytes).
- **`HELPER_B4`** = `189d711039c541ff638be63161423bca9db87fbfbd2a5a637a9762842b49058f` (29,199,300 bytes).

`HELPER_A4` equals the delta's F4 `node-agent` value, which is G12 REV_S4 condition 2. The other four `REV_S4`
binaries equal F4 too. `control-plane`, `control-plane-recovery`, `node-agent` and `vmctl` all differ from the A3
binaries. That is the change `REV_S3..REV_S4`, which the delta covers, not this audit: F4 shows that the first
three differ in DWARF only, by one constant's entry, and that node-agent differs in code.

**B4 is 366 bytes smaller than A4.** B3 was 170 bytes larger than A3. The marker still only adds bytes: the
difference is compressed debug information, which A4.3 accounts for byte by byte.

The two halves of the guest-agent candidate-reuse check:
- **Build side:** `guest-agent` equals `656c6a33…` in every build.
- **Early check** (runbook,
  ["What is reused … (REV_S4)"](m5-lab02-installed-transition.md#what-is-reused-and-the-checks-that-allow-it-rev_s4),
  item 1):
  - The release-environment closure of `./cmd/guest-agent` at `REV_S4` is 19 internal packages plus
    `cmd/guest-agent`, without `internal/vmm/firecracker`. `go list -deps` ran in container `au4-golist-go` under
    the release environment (`golist.sh`, A4.3).
  - `git diff --name-only 3cadf7d1 1931f0d5 -- <those 20 directories> go.mod go.sum` prints nothing. This is also
    the delta's F5.
- **Binding half:** W1‴'s signed manifest and C.2's extracted file (A4.4 item 4).

## A4.3 The difference is the marker and nothing else

The analysis ran in seven more fresh containers, one at a time, with the same runner, image and environment:

| Container | Start (UTC) | Script | Trees |
| --- | --- | --- | --- |
| `au4-analysis-go` | 21:28:33 | `analyze.sh`, the REV_S2 audit's, unchanged (SHA-256 `93b637ac5416f3186638e0caa966ee42db5d96c7e233238755ebda7f82ea5cd4`, byte-identical to A2.3's listing) | `REV_S4`, `REV_T4` |
| `au4-extra-go` | 21:29:45 | `extra.sh`, the REV_S3 audit's, unchanged (`40cf77fefdee06b7f7049ffcc59615b905caf4f4c2d26d96ea6fb0649a551ef0`, byte-identical to A3.3's listing) | `REV_S4`, `REV_T4` |
| `au4-fips-go` | 21:30:30 | `fips.sh`, the REV_S3 audit's, unchanged (`8f11bf071003f6ec30c9e7a5cf86593e46f0f190fb44183f5a35ea84f283f9c7`) | `REV_S4`, `REV_T4` |
| `au4-fips2-go` | 21:31:05 | `fips2.sh` (new, below) | `REV_T4` |
| `au4-golist-go` | 21:31:25 | `golist.sh`, the REV_S3 audit's, unchanged (`865c6a30b27c2414ef8e838c53acb60aa8f80c1366eb4b0382c321a8597d304a`) | `REV_S4` |
| `au4-dwarf-go` | 21:32:35 | `dwarf.sh` (new, below) | `REV_S4`, `REV_T4` |
| `au4-dwarf-s3-go` | 21:33:05 | `dwarf.sh` | `REV_S3`, `REV_T3` (for comparison) |

The unchanged scripts' comments still name the pair they were written for. Their bytes are unchanged on purpose,
so that their hashes match the older listings.

**The two trees.** Each pair script reads two trees with prefixes `s/` and `t/` on stdin. The container command
built them from the `REV_T4` tree that the runner had extracted in `/src`:
`cp -a /src/. /x/t/ && cp -a /src/. /x/s/ && rm /x/s/cmd/node-agent/build_marker.go
/x/s/cmd/node-agent/build_marker_test.go && cd /x && tar -cf - s t | sh /tmp/x.sh`. `analyze.sh` printed
`tree_digest_s` `a878c9a9…4d5e` and `tree_digest_t` `4c8b208e…9639`, the Mac digests of `git archive 1931f0d5` and
`git archive 98d28e2b` (A4.2). So `s/` is `REV_S4`'s tree byte for byte. `au4-dwarf-s3-go` did the same from a
clean `REV_T3` worktree. Every tree was built cold, with an empty `HOME` per tree.

Every rebuild gave `HELPER_A4` and `HELPER_B4`, and `au4-dwarf-s3-go` gave `HELPER_A3` `6f5f440d…abfa8` and
`HELPER_B3` `6859487c…0c65`. In every structural respect, the results match the first pair's (§4), the REV_S2
pair's (A2.3) and the REV_S3 pair's (A3.3), except the compressed DWARF sizes, explained below:

- **Trees** (`diff -rq`): `Only in /w/t/cmd/node-agent: build_marker.go` and `… build_marker_test.go`.
- **Symbols** (`go tool nm`, kind and name, addresses ignored): 18,867 symbols in S4 and 18,870 in T4.
  Three were added and none removed: `D main..inittask`, `D main.helperBuildMarker`, `T main.init.0`.
- **Symbol sizes** (`go tool nm -size`): every symbol is equal except these:

  ```text
  < go:main.inittasks	D	1376
  > go:main.inittasks	D	1384      (+8: one more init task pointer)
  > main..inittask	D	16
  > main.helperBuildMarker	D	16
  > main.init.0	T	57
  < runtime.gcdata	r	1597
  > runtime.gcdata	r	1598       (+1: pointer bitmap for the new .data word)
  ```

  These are the deltas of §4.2, A2.3 and A3.3, with A3.3's `runtime.gcdata` base (1597).
- **Code** (normalized `go tool objdump`, §4.7's sed): 2,229,353 lines for S4 and 2,229,371 for T4.
  - The whole difference is the 16-instruction `main.init.0`, identical line for line to §4.3, A2.3 and A3.3
    (a 19-line diff: one hunk header, the `TEXT` line, 16 instructions and the trailing blank line).
  - Un-normalized, line 23 is `CMPQ main.helperBuildMarker+8(SB), $0x0`, line 24 is
    `CALL runtime.gopanic(SB)`, and line 21 is `CALL runtime.morestack_noctxt.abi0(SB)`.
  - The multiset of direct `CALL` targets over the whole binary differs only by
    `runtime.gopanic(SB)` 2062 → 2063 and `runtime.morestack_noctxt.abi0(SB)` 10022 → 10023.
- **Sections** (`size -A -d`, changed only):

  | ELF section | Size S4 | Size T4 | Δ | REV_S3 pair's Δ (A3.3) |
  | --- | ---: | ---: | ---: | ---: |
  | `.text` | 10774897 | 10774961 | +64 | +64 |
  | `.rodata` | 680057 | 680217 | +160 | +160 |
  | `.gopclntab` | 7989758 | 7989966 | +208 | +216 |
  | `.noptrdata` | 405281 | 405313 | +32 | +32 |
  | `.data` | 110034 | 110066 | +32 | +32 |
  | `.debug_line`, `.debug_frame`, `.debug_info`, `.debug_loclists`, `.debug_rnglists`, `.debug_addr` (compressed) | | | −149, −12, −362, +6, −2, +31 | +178, +95, −177, +6, −8, −51 |

  Every other section that `size -A` lists is unchanged. `readelf -S -W` adds the sections that `size -A`
  does not list:
  - `.symtab` +72 (3 symbols × 24 bytes);
  - `.strtab` +50 (the three names with their NUL bytes: 15 + 23 + 12);
  - `.shstrtab` unchanged.
- **`.noptrdata` +32 and `.data` +32**, as in A3.3: `nm` places `main..inittask` (16 bytes, new) and
  `go:main.inittasks` (+8) in `.noptrdata`, and `main.helperBuildMarker` (16 bytes) in `.data`. The +24 and +16
  bytes of symbols round up to +32 each. No other symbol changes size.
- **Debug information, compressed and decompressed (new check, `dwarf.sh`).** Go writes the `.debug_*` sections
  compressed (`readelf` flag `C` on all of them except `.debug_gdb_scripts`, in all four binaries). `dwarf.sh`
  compares each section's size as built and after `objcopy --decompress-debug-sections`, for this pair and for the
  REV_S3 pair:

  | Section | Δ compressed, REV_S4 pair | Δ compressed, REV_S3 pair | Δ decompressed, REV_S4 pair | Δ decompressed, REV_S3 pair |
  | --- | ---: | ---: | ---: | ---: |
  | `.debug_line` | −149 | +178 | +51 | +51 |
  | `.debug_frame` | −12 | +95 | +48 | +48 |
  | `.debug_info` | −362 | −177 | +64 | +64 |
  | `.debug_loclists` | +6 | +6 | 0 | 0 |
  | `.debug_rnglists` | −2 | −8 | 0 | 0 |
  | `.debug_addr` | +31 | −51 | +8 | +8 |
  | `.debug_abbrev`, `.debug_gdb_scripts` | 0 | 0 | 0 (bytes equal) | 0 (bytes equal) |
  | **all `.debug_*`** | **−488** | **+43** | **+171** | **+171** |

  - Decompressed, the marker adds the same debug information in both pairs, section by section. The two
    location-list sections keep their size but differ in content, because offsets move.
  - The decompressed files differ by +352 bytes in both pairs (A4 37,558,832 → B4 37,559,184; A3 37,556,208 →
    B3 37,556,560).
  - Only the compressed sizes differ between the pairs. A compressed size depends on the whole section's content,
    and that content differs between the REV_S3 and REV_S4 node-agents (F4). The same +171 bytes therefore
    compress to −488 bytes here and to +43 bytes there. That is why B4 is smaller than A4 while B3 was larger than
    A3. This confirms the reading of the independent review of #793 (rv793): the size sign comes from the
    compressed debug sections.
- **File size** (`readelf -S -W`, `readelf -l -W`): the allocated growth (+496 bytes over the five sections above)
  stays inside the last page of the RW `LOAD` segment. That segment's file end moves from `0x14ac880` to
  `0x14ac8c0`, as in A3.3. The first non-allocated section, `.debug_abbrev`, starts at file offset `0x14ad000` in
  both binaries, so the allocated sections add nothing to the file size. The −366 bytes are all non-allocated:

  | Part | Bytes |
  | --- | ---: |
  | compressed DWARF (−149 −12 −362 +6 −2 +31) | −488 |
  | `.symtab` | +72 |
  | `.strtab` | +50 |
  | alignment padding before the 8-aligned `.symtab` (5 bytes in both) | 0 |
  | **total** | **−366** |

  `.debug_addr` ends at `0x1a85a83` in S4 and `0x1a8589b` in T4, and `.symtab` starts at `0x1a85a88` and
  `0x1a858a0`. The file ends at the end of `.shstrtab` (29,199,666 = `0x1bd8c34` + `0xfe` in S4).
- **`.gopclntab`:** the only new strings are `github.com/ccycv/agents-cloud/cmd/node-agent/build_marker.go`
  and `main.init.0`. In the table header, `nfunc` goes 14624 → 14625 and `nfiles` 1709 → 1710. The +208
  splits by subtable, from the header's offsets (all multiples of 8 in both binaries):

  | Subtable | Δ |
  | --- | ---: |
  | function names | +8 |
  | CU file index | +0 |
  | file names | +56 |
  | pc-value tables | +72 |
  | function table and `_func` records | +72 |
  | **total** | **+208** |

  Every part is the one new function `main.init.0` in the one new file `build_marker.go`. Only the function-name
  share differs from A3.3's (+16). That is padding: each subtable is padded to an 8-byte boundary, and `REV_S4`'s
  own function names (F4: `doWith`, the out-of-line `Pause`) changed the subtable's length before the marker's
  name was added.
- **Strings in the other sections** (`strings -n 6` of each section, extracted with `objcopy`):
  `.typelink`, `.itablink`, `.noptrdata`, `.data`, `.go.buildinfo` and `.go.fipsinfo` show no difference. (A3.3's
  `.go.fipsinfo` showed one printable run of its HMAC. This pair's HMAC has no run of 6 printable bytes.)
- **`.go.fipsinfo`** (`fips.sh`): the section is 120 bytes in both binaries. As in A3.3:
  - the 16-byte magic is equal;
  - the 32-byte HMAC-SHA256 (offsets 16–47) differs;
  - the section's own address `0x182e8a0` is equal;
  - the start and end addresses of the module's four regions differ, and only those (differing bytes: 16–47 and
    56, 57, 64, 72, 73, 80, 81, 88, 96, 104, 112).

  | Region | Shift S4 → T4 | Section growth before it |
  | --- | ---: | --- |
  | text | `+0x40` | `.text` +64. `main.init.0` is at `0xdb2820`, below `go:textfipsstart` `0xdd4320` |
  | rodata | `+0xa0` | `.rodata` +160 |
  | noptrdata | `+0x20` | `.noptrdata` +32 |
  | data | `+0x40` | `.noptrdata` +32 and `.data` +32 |

  These are A3.3's shifts. The normalized disassembly differs only by `main.init.0`, so the FIPS text is the same
  code at a new address. The symbol sizes differ only as listed above, so the FIPS data holds the same symbols.
  The HMAC covers the regions' loaded bytes, which include addresses that moved. That is why the HMAC changes.
  It is checked at run time:
  - both binaries start under `GODEBUG=fips140=on`, which runs the module's self-verification at
    initialization, and both reach the normal usage refusal (`node agent failed: use enroll, …`, exit 1)
    without a `fips140` message;
  - negative control 1 (`fips.sh`): a copy of T4 with one HMAC byte flipped panics with
    `fips140: verification mismatch` (exit 2) under the same setting. Without the setting it exits 1 with no
    `fips140` line;
  - negative control 2 (`fips2.sh`, the check of the G9 review of #609, now a script): a copy of T4 with one byte
    flipped 64 bytes after `go:rodatafipsstart` (`0xeed448`, file offset 11,457,672; `cmp` counts 1 differing
    byte) panics the same way (exit 2). So the HMAC does cover the region bytes.

  So the field is derived from the layout and stays self-consistent. It adds no behaviour.
- **`.rodata`:** the result is A3.3's, entry for entry.
  - T4 contains the marker text once and the panic text `node-agent: helper build marker missing` once; S4
    contains neither.
  - The multiset of alphabetic words (4 or more letters) differs by exactly A3.3's entries:
    - the words of those two texts (`agent`, `build`, `cloud`, `helper` ×2, `marker` ×2, `pair`, `parent`,
      `target`);
    - the same two joins: S4 `cnordinary` became T4 `cnnode`, `missingordinary`, and S4 `modeembedded` became
      T4 `modeagents`, `cembedded`;
    - the same non-text runs: S4 `RUUUUUUU`, `UUUUUUU`, `UUUUUUUU`, `bfffffffffff`, `ffffffffffffffff`,
      `ijUjDDDDD` and T4 `JUUUUUUU`, `TUUUUUUU` ×2, `UUUUe`, `ffffffffff`, `ffffffffffffff`, `ffjbfffffff`,
      `jffjeZ`.
  - The rest of the difference is non-text byte runs: 13 `strings` lines occur only in T4. Split around the two
    texts, they give 15 fragments. 7 of them occur in S4's `.rodata`. The other 8 are A3.3's eight bit patterns
    (`JUUUUUUU`, `TUUUUUUU`, `TUUUUUUU+`, `UUUUe*`, `ffffffffff&bf&""`, `ffffffffffffff"f`, `ffjbfffffff&""`,
    `jffjeZ*`): shifted bitmap data, not text.
- **Build info:** `go version -m` (without the file-name line) is identical.
- **Overlay equivalence:** `REV_T4` built with `-overlay` mapping `build_marker.go` to deleted gives
  `e126d95e…0c11`. That is `HELPER_A4`, so `cmp` passes.
- **`cmp -l`:** 15,070,215 differing bytes over the common length (T4 is the shorter file this time).
- **Marker test on `REV_T4`:** `go test -count=1 -run TestHelperBuildMarkerIsLinked ./cmd/node-agent/`
  passed (`ok … 0.995s`) under the same clean environment. Its expectation of exactly three new symbols
  therefore holds at `REV_S4`: `cmd/node-agent` still has no other `init`.
- **Scripts.** `build.sh`, `analyze.sh`, `extra.sh`, `fips.sh` and `golist.sh` are the earlier listings (hashes
  above). The two new ones, verbatim:

`fips2.sh` (SHA-256 `303e4dc100045b276b3fb5edf598721f070a5f931dff31a07818eb028a6f3706`):

```sh
#!/bin/sh
# Second FIPS negative control (REV_S4/REV_T4 audit A4.3): one byte flipped inside the FIPS rodata region.
# stdin: archives with prefixes s/ and t/ (only t/ is built).
set -eu
W=/w; mkdir -p $W && cd $W && tar -x -i -f -
REL="PATH=/usr/local/go/bin:/usr/bin:/bin GOENV=off GOWORK=off GOTOOLCHAIN=local GOOS=linux GOARCH=amd64 CGO_ENABLED=0 SOURCE_DATE_EPOCH=0"
FLAGS="-mod=readonly -trimpath -buildvcs=false -ldflags=-buildid="
mkdir -p $W/home-t $W/out/t
(cd $W/t && env -i $REL HOME=$W/home-t go build $FLAGS -o $W/out/t/node-agent ./cmd/node-agent)
echo "bin_t node-agent $(sha256sum < $W/out/t/node-agent | cut -c1-64)"
G="env -i $REL HOME=$W/home-t go"
va=$($G tool nm $W/out/t/node-agent | awk '$3=="go:rodatafipsstart" {print $1}')
set -- $(readelf -S -W $W/out/t/node-agent | sed -n 's/^ *\[ *[0-9]*\] //p' | awk '$1==".rodata" {print $3, $4}')
pos=$(( 0x$va + 64 - 0x$1 + 0x$2 ))
echo "rodatafipsstart 0x$va rodata_addr 0x$1 rodata_off 0x$2 flip_file_offset $pos"
cp $W/out/t/node-agent $W/bad
b=$(od -A n -t u1 -j $pos -N 1 $W/bad | tr -d ' ')
printf "$(printf '\\%03o' $(( b ^ 1 )))" | dd of=$W/bad bs=1 seek=$pos conv=notrunc 2>/dev/null
echo "cmp_bytes $(cmp -l $W/out/t/node-agent $W/bad | wc -l)"
set +e; env -i GODEBUG=fips140=on $W/out/t/node-agent --help > $W/run.ok 2>&1; rc=$?; set -e
echo "t exit=$rc fips_lines=$(grep -c fips140 $W/run.ok) first=$(head -1 $W/run.ok | cut -c1-100)"
set +e; env -i GODEBUG=fips140=on $W/bad --help > $W/run.bad 2>&1; rc=$?; set -e
echo "bad_rodata exit=$rc first=$(grep -m1 fips140 $W/run.bad | cut -c1-120)"
echo fips2_done
```

`dwarf.sh` (SHA-256 `ffe59bb78220c9d29fa1d794427174903adb1cf52d1c25fe20dfaf968c920a89`; the same script fed the
`REV_S3`/`REV_T3` trees for the comparison column):

```sh
#!/bin/sh
# Raw and decompressed section sizes of node-agent S against T (REV_S4/REV_T4 audit A4.3).
# stdin: archives with prefixes s/ and t/.
set -eu
W=/w; mkdir -p $W && cd $W && tar -x -i -f -
REL="PATH=/usr/local/go/bin:/usr/bin:/bin GOENV=off GOWORK=off GOTOOLCHAIN=local GOOS=linux GOARCH=amd64 CGO_ENABLED=0 SOURCE_DATE_EPOCH=0"
FLAGS="-mod=readonly -trimpath -buildvcs=false -ldflags=-buildid="
for r in s t; do
  mkdir -p $W/home-$r $W/out/$r
  (cd $W/$r && env -i $REL HOME=$W/home-$r go build $FLAGS -o $W/out/$r/node-agent ./cmd/node-agent)
  echo "bin_$r node-agent $(sha256sum < $W/out/$r/node-agent | cut -c1-64) $(stat -c %s $W/out/$r/node-agent)"
  objcopy --decompress-debug-sections $W/out/$r/node-agent $W/out/$r/node-agent.dec
  echo "dec_$r size $(stat -c %s $W/out/$r/node-agent.dec)"
done
# section name and size in bytes (readelf -S), for the file as built and after objcopy --decompress-debug-sections
sizes() { readelf -S -W "$1" | sed -n 's/^ *\[ *[0-9]*\] //p' | awk '$1 ~ /^\./ {print $1, $5}' | while read n h; do echo "$n $((0x$h))"; done | LC_ALL=C sort; }
for r in s t; do sizes $W/out/$r/node-agent > $W/raw.$r; sizes $W/out/$r/node-agent.dec > $W/dec.$r; done
echo "== section: raw S raw T raw delta | decompressed S decompressed T decompressed delta (changed in either only)"
join $W/raw.s $W/raw.t > $W/raw.j; join $W/dec.s $W/dec.t > $W/dec.j
join $W/raw.j $W/dec.j | awk '$2!=$3 || $4!=$5 {printf "%s %d %d %+d | %d %d %+d\n", $1, $2, $3, $3-$2, $4, $5, $5-$4}'
echo "== totals over .debug_*: raw S T delta | decompressed S T delta"
join $W/raw.j $W/dec.j | awk '$1 ~ /^\.debug_/ {a+=$2; b+=$3; c+=$4; d+=$5} END {printf "%d %d %+d | %d %d %+d\n", a, b, b-a, c, d, d-c}'
echo "== compression flag (C) per debug section, S then T"
for r in s t; do readelf -S -W $W/out/$r/node-agent | sed -n 's/^ *\[ *[0-9]*\] //p' | awk '$1 ~ /^\.debug_/ {print "'$r'", $1, $7}'; done
echo "== decompressed .debug_* sections: equal or differ"
for sec in $(awk '$1 ~ /^\.debug_/ {print $1}' $W/dec.s); do
  for r in s t; do objcopy --dump-section $sec=$W/d$sec.$r $W/out/$r/node-agent.dec $W/junk.$r; done
  echo "$sec bytes $(stat -c %s $W/d$sec.s) $(stat -c %s $W/d$sec.t)"; if cmp -s $W/d$sec.s $W/d$sec.t; then echo "$sec equal"; else echo "$sec differ"; fi
done
echo dwarf_done
```

**Logs.** The eleven run logs and the scripts (the seven above and the driver that called `labci-run.sh`) are kept
on the Mac under
`~/.local/share/agents-cloud-tools/rev-s4-audit-logs-20261127/` (`0700`), in `logs/` and `scripts/`. SHA-256
prefixes:
- `labci-au4-a4-r1.log` `a01fb827e7cf`, `labci-au4-b4-r1.log` `fd15d835db2f`, `labci-au4-a4-r2.log`
  `f241ec5137c1`, `labci-au4-b4-r2.log` `649a60f9d32c`;
- `labci-au4-analysis.log` `68399a471d24`, `labci-au4-extra.log` `bb95403a4909`, `labci-au4-fips.log`
  `b456c154cd7c`, `labci-au4-fips2.log` `e838346a7a68`, `labci-au4-golist.log` `0f9055803cad`,
  `labci-au4-dwarf.log` `f3d630d2cdea`, `labci-au4-dwarf-s3.log` `4f56c81e0cb4`.

## A4.4 What the M5-H2 approver checks for the REV_S4 pass

1. `REV_T4^ = REV_S4`, `REV_T4` is the only commit on it, and the diff is §2 byte for byte (A4.1).
2. §3 holds unchanged: the diff adds no behaviour.
3. Every binary except node-agent is identical between the pair. node-agent differs only by the marker, and
   both hashes were reproduced cold, twice each (A4.2, A4.3). B4 is 366 bytes smaller than A4 only because the
   compressed debug sections compress differently. Decompressed, the marker adds the same +171 bytes of debug
   information as in the REV_S3 pair (A4.3).
4. **The W1‴ binding (B.2 cross-check).** At W1‴ (B.2/C.2 of release A4 and release B4), the signed manifests'
   `bin/node-agent` values must equal `HELPER_A4` and `HELPER_B4`, and `manifest_cmp` must be 0. A4's
   `bin/guest-agent` must equal `656c6a33…` for the candidate to be reused.
   - **B.2 has run (27 November, 21:23–21:24Z, Mac only), and its values were cross-checked for this audit.** The
     draft W1‴ report is PR #794 (`docs/reports/m5-lab02-w1ppp-2026-11-27.md`, read at head `33232094`, not
     merged; B.2 passed, evidence manifest `4f7420cf…`).
   - Its appendix gives the two signed manifests verbatim. Each line hashes to the report's manifest value: A4
     `6cb047b2b079227274d3fab3c82910a90efcda2d4fd69a0abb4c3baa6515e01e`, B4
     `441da5596c357dd672e494b0225ab8b7bc69b53c8a30dbdd81a8cf6ebc0f4216`.
   - Parsed, their `bin/node-agent` rows are `e126d95e…0c11` (29,199,666 B, `source_commit` `1931f0d5…`) and
     `189d7110…058f` (29,199,300 B, `source_commit` `98d28e2b…`). Those are `HELPER_A4` and `HELPER_B4` of
     A4.2: **equal**.
   - Their other four `bin/` rows equal A4.2's identical values. Both releases' unit and sysusers rows are
     `6178afe7…` and `648519ac…`.
   - The report records `manifest_cmp=0`, with `helper_a` and `helper_b` printed as the same two values.
   - **Still for the approver:**
     - C.2 has not run, so its extracted `bin/guest-agent` half is open;
     - check that the merged W1‴ report gives the same values.

     These values belong in the W1‴ report (its
     [release bindings](m5-lab02-installed-transition.md#w1-release-bindings) table), not in this document, so this
     document's `audit_evidence_sha256` stays valid.
   - A mismatch stops the run before step 6b until it is explained and re-audited, with a new dated audit and a new
     hash.
5. **The G12 REV_S4 verdict: APPROVE WITH CONDITIONS**
   ([Verdict for REV_S4](m5-rev-s-review.md#verdict-for-rev_s4); #793, merged at `e22d18b5`). It found no product
   safety defect. Its conditions:
   1. **W1‴ binding (B.2/C.2).** Release A4's signed manifest rows equal F4: `bin/control-plane` `12c01bac…9256`,
      `bin/control-plane-recovery` `96a9627d…8feb`, `bin/guest-agent` `656c6a33…f356`, `bin/node-agent`
      `e126d95e…0c11` and `bin/vmctl` `c511f9dc…7551`. C.2's extracted `bin/guest-agent` is `656c6a33…` too. B4
      may differ from A4 only in `bin/node-agent`. The B.2 half holds (item 4). The C.2 half is open.
   2. **Step 4b (this audit).** A4.2's `HELPER_A4` equals `e126d95e…0c11`. `REV_T4` has `1931f0d5` as its parent
      and passes the marker-diff check (A4.1). B4 carries the fix (item 6). **Met.**
   3. **The E.4 rule before W3‴ E.4** (item 8).
   4. **The REV_S3 conditions** stand as F6 records them. Condition 1 is replaced by condition 1 above,
      conditions 5 and 6 are met, and the rest carry over unchanged.

   The delta's hard gate before M5-H2, its F7 firecracker runs, is recorded complete there.
6. **B4 carries the fix, which matters for K.1.** W5‴ K.1's suspend runs on helper B, after the handoff.
   - Source: `git diff --quiet 1931f0d5 98d28e2b -- internal` is true, and `client.go` at `REV_T4` is the fixed blob
     `b4457e9a…`.
   - Binary: B4's symbols are A4's plus the three marker symbols, and its normalized code is A4's plus
     `main.init.0` (A4.3). So B4 contains A4's `internal/vmm/firecracker` code, including the 60 s snapshot client
     and `(*Client).doWith`.
7. **A4 logs no suspend-failure reason, and neither does B4.**
   - `internal/localhelper` and `internal/hostruntime` are unchanged between `3cadf7d1` and `1931f0d5`
     (`git diff --quiet`). `REV_T4` changes neither.
   - #784's diagnostics are not in `REV_S4`: `6a969415` is not an ancestor of `1931f0d5`, and its helper event
     `checkpoint_suspend_failure` occurs in no Go file at `1931f0d5` (`git grep`: 0 files; 2 on the base).
   - So the helper says nothing about a failed suspend, exactly like A3 at W3″ (delta F3 re-check 5). Each call's
     outcome and `duration_ms` come only from the node's `helper_call … call=checkpoint_suspend` lines
     (`node-journal.sh`). `observe-suspend.sh` shows the helper-side state.
8. **The "E.4 under REV_S4" rule is approved together with M5-H2, before W3‴ E.4.** The rule is the runbook's
   [E.4 under REV_S4: a suspend that fails after Pause](m5-lab02-installed-transition.md#e4-under-rev_s4-a-suspend-that-fails-after-pause):
   points S0–S4, `observe-suspend.sh` required at S2 and S3, and its stop row for W3‴ E.4 and W5‴ K.1. It is G12
   condition 3.
   - The rule has been in force as runbook text since #785's merge. The approver approves it with M5-H2, and it
     must be approved before W3‴ E.4.
   - It also governs K.1 and any suspend from W3‴ to W6.
   - Approving A4 is not a substitute for approving the rule. The fix removes the 2 s cut, but a create that
     outruns the checkpoint grant (about 28 s) still leaves the checkpoint `suspending` with a paused VMM and a
     retained intent (delta N7). A failure that is not followed by a success is treated as post-Pause.
9. **D5, the typed recovery after a post-Pause failure, is not in `REV_S4`.**
   - Its design is #791 ([checkpoint-post-pause-recovery.md](../design/checkpoint-post-pause-recovery.md), merged at
     `d080c192`, status Proposed, not implemented). `d080c192` is not an ancestor of `1931f0d5`, and the design file
     does not exist there.
   - Nothing in A4 or B4 recovers a suspend that fails after Pause. Until D5 is decided and built for a later
     release, an S3 stop at E.4 or K.1 means an abandon teardown and a fresh install (rule S4).
   - D5 is the user's decision, and M5-H2 does not take it.
10. `audit_evidence_sha256` for the REV_S4 pass is computed as in the first-pair audit's Pending B.2 item 6 and
    A3.4 item 5, over this file, taken from the commit that holds it:

    ```sh
    git show <commit>:docs/runbooks/m5-helper-pair-audit-rev-s4.md | sha256sum
    ```

    - The document cannot contain its own value. The value goes in these places, together with the commit it was
      taken from:
      - the M5-H2 approval (step 5), quoted verbatim in the W1‴ report;
      - the W5‴ I.1 transition policy;
      - from step 6b, the runbook's [REV_S4 value re-pins](m5-lab02-installed-transition.md#rev_s4-value-re-pins)
        and the install test's pins (`AUDIT` = `m5-helper-pair-audit-rev-s4.md`, `AUDIT_EVIDENCE_SHA`).
    - It is never `9728bf92…`, `baeb7650…` or `ee2eec9e…`.
    - The hash depends only on the file's bytes. Any later commit whose copy of the file is byte-identical
      (for example the merge that adds this file) gives the same value.
    - A merge or review that changes the file gives a new value, which must be recomputed.
