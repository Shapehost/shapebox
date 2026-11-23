# M5 helper-pair audit: REV_S3/REV_T3 pair (2026-11-23)

This is the G9 audit for the third pass: step 4 of the runbook's
[REV_S3 re-freeze revision](m5-lab02-installed-transition.md#re-freeze-revision-23-november-rev_s3-after-the-preflight-digest-fix).
Its SHA-256 is the third pass's `audit_evidence_sha256` (A3.4 item 5). The approver of M5-H2 for the third
pass reads this document together with the first pair's audit, [m5-helper-pair-audit.md](m5-helper-pair-audit.md)
("the first-pair audit"; its section numbers are written §1–§5 here), and the REV_S2 audit,
[m5-helper-pair-audit-rev-s2.md](m5-helper-pair-audit-rev-s2.md) ("the REV_S2 audit"; its sections are A2.1–A2.4).

The marker files are reused byte for byte, and every hash is new. Neither older audit is edited:
- the first-pair audit stays at `audit_evidence_sha256` `ee2eec9e8a88be2edc4a0fedc41e8ad0c711a7749255a7f4a17e4be9b583ac12`
  (commit `0851bf73`);
- the REV_S2 audit stays at `baeb765090521e3765cabb91f76c2e9bb72ffb4fa73df46b122946a0cfb853e8`
  (commit `9992d12b`).

Their records bind those bytes: the M5-H2 approvals of 21 and 22 November, the W1–W5 reports, and the G3
install test (`scripts/lab/test_m5_lab02_install.py`, frozen for r4 by `TestM5InstallInputsAreFrozen`) until
step 6b re-pins it. So this audit is a third, separate file. Where this document and an older audit
disagree, this document wins for the third pass (W1″–W6). The first-pair audit's
[§2](m5-helper-pair-audit.md#2-git-diff-rev_s-rev_t) and
[§3](m5-helper-pair-audit.md#3-why-the-marker-changes-the-binary-and-nothing-else) apply to the new pair unchanged,
because the diff is the same (A3.1).

## A3.1 Revisions

| Name | Commit | Role |
| --- | --- | --- |
| `REV_S3` | `3cadf7d139225b77975d1ff7a94beeb27099c567` | source, helper A3. Frozen third-pass candidate: the merge of #587 into `codex/network-retention-integration` |
| `REV_T3` | `a21b46a34ef76951586d71d7e8c082575ec5c583` | target, helper B3. The only commit on `REV_S3` ([#608](https://github.com/ccycv/agents-cloud/pull/608), DO NOT MERGE: like #511 and #559, it is the B-side source and is never merged) |

The freeze checks of the runbook's step 2 hold for `REV_S3`. The renewal fix is #596, merged as `f97c6c11`:

```text
$ git merge-base --is-ancestor 49a1a075 3cadf7d1 && echo ok      # REV_S2
ok
$ git merge-base --is-ancestor f97c6c11 3cadf7d1 && echo ok      # the renewal fix (#596)
ok
```

Checks a reviewer can repeat for the pair:

```text
$ git rev-parse a21b46a34ef76951586d71d7e8c082575ec5c583^
3cadf7d139225b77975d1ff7a94beeb27099c567
$ git diff --name-only 3cadf7d139225b77975d1ff7a94beeb27099c567 a21b46a34ef76951586d71d7e8c082575ec5c583
cmd/node-agent/build_marker.go
cmd/node-agent/build_marker_test.go
$ diff <(git diff 3cadf7d1 a21b46a3) <(git diff 49a1a075 a10be53c) && echo identical
identical
$ git rev-parse a21b46a3:cmd/node-agent/build_marker.go a21b46a3:cmd/node-agent/build_marker_test.go
9d2899325b6185a48b2dc3783fccff909f50f915
a8a1cbe71f0b3b3fa8058176b53e12e7a6fb91b4
```

These are the blobs of the first-pair audit's §2 and of `REV_T2` (A2.1). So `git diff REV_S3 REV_T3` is
§2 byte for byte. As before:
- only `build_marker.go` is compiled into a release binary;
- the marker text still says `parent REV_S 188b31a0…`, on purpose: the file is reused unchanged, and the
  text only has to be bytes that differ. Its meaning plays no part in the proof.

## A3.2 Cold reproduction (lab host, release target)

- **Host:** the lab host (x86_64). Guards:
  - the lab gate read `open` before each run;
  - 186 GiB were free;
  - at most two of these runs were concurrent;
  - no other container was touched (containers of other work, such as `g12d3-s2` and `r598-*`, were left alone).
- **Image:** `golang:1.27.3`, `sha256:e519d3b0a5b285e5aa53ab9eef02bc6bbb9cb04608389b743a136a9ce75f0d1e`
  (the image of the first-pair audit's §4 and of A2.2), `go version go1.27.3 linux/amd64`.
- **Container:** a fresh container per run (`docker run -i --rm`). There were no `--privileged`, no
  volumes, no cache mounts and no lab02 or lab01 access. No container was left afterwards.
- **Sources:** `git archive <commit>` on the Mac, streamed over SSH into the container. The script is
  passed base64-encoded, so stdin carries only the archive:
  `git archive <commit> | ssh root@<lab host> "docker run -i --rm --name <run> golang:1.27.3 sh -c 'echo <script base64> | base64 -d > /build.sh && sh /build.sh'"`.
  In every run, the tree's file-content digest
  (`find . -type f | LC_ALL=C sort | xargs sha256sum | sha256sum`) equals the digest of the same archive
  extracted on the Mac:
  - `REV_S3`: `e8ceb8f79cc8a91d74c99fd0dc10b12aea52c2af1e98e3f66a26fdfbe267f3b7`, 5,571 files;
  - `REV_T3`: `8c99779588fed812e8d2f1ce444d688733a248517cd5a592f20e77f2434404eb`, 5,573 files.
- **Environment:** `env -i` with only `PATH`, an empty `HOME` (0 entries before the build) and
  `goEnvironment`'s fixed set (`internal/releasebuild/build.go:130-140`).
  - The arguments are `release-build`'s (`build.go:231`).
  - `internal/releasebuild` has no change since `49a1a075`.
  - The module cache was not shared. Modules were downloaded into the empty `HOME` from the default proxy
    and verified by `go.sum`.
  - Every run ended with 2,688 build-cache files.
- **Script:** `build.sh`, SHA-256 `500b71f3366ae9313d4effd3c9fa264522b013065b692ac06fef7487e1b7a566`. It
  is byte-identical to the listing in A2.2: extracting that listing from the REV_S2 audit gives the same
  hash, so it is not repeated here.

| Run | Container | Start (UTC, 23 Nov) | `node-agent` SHA-256 | Size |
| --- | --- | --- | --- | ---: |
| A3 #1 | `ac-revt3-a3-r1` (`REV_S3`) | 19:05:11 | `6f5f440d0e42118dfc2aec1133aae92c6b4b8614ce205680cb56ffb7517abfa8` | 29197403 |
| B3 #1 | `ac-revt3-b3-r1` (`REV_T3`) | 19:05:11 | `6859487caeadd309ae51c188dafd530bf7173611079eb299fb7dd39252430c65` | 29197573 |
| A3 #2 | `ac-revt3-a3-r2` (`REV_S3`) | 19:05:31 | `6f5f440d0e42118dfc2aec1133aae92c6b4b8614ce205680cb56ffb7517abfa8` | 29197403 |
| B3 #2 | `ac-revt3-b3-r2` (`REV_T3`) | 19:05:31 | `6859487caeadd309ae51c188dafd530bf7173611079eb299fb7dd39252430c65` | 29197573 |

Each run built all five release binaries, and both runs of each revision gave the same bytes. The
analysis containers (A3.3) did more cold builds, and those reproduced both node-agents as well: one more
build of each revision's five binaries, plus two more node-agent builds of each.

| Binary | SHA-256 (`REV_S3` and `REV_T3`) | Size | Result |
| --- | --- | ---: | --- |
| `control-plane` | `1df716aee489c20d9587e59c85d9e6f96cf174178c1974fbf8e6c6159c2d1e13` | 29167570 | identical |
| `control-plane-recovery` | `0b319a91233873d9018e332c306f02f726bb10a2b2b9453c465990d1586afa15` | 19981584 | identical |
| `guest-agent` | `656c6a33e6c4f8d32b8c7ae075bf440659d4850066487c5fc7839f459fe7f356` | 7685780 | identical (and equal to release A's and A2's, §4.1 and A2.2) |
| `node-agent` | `HELPER_A3` `6f5f440d…abfa8` / `HELPER_B3` `6859487c…0c65` | 29197403 / 29197573 | **differs** |
| `vmctl` | `8a89e642212a34a53c2d17338e1f5e0c8a297a5eff9de67858ecac923d67b0b8` | 22229960 | identical |

- **`HELPER_A3`** = `6f5f440d0e42118dfc2aec1133aae92c6b4b8614ce205680cb56ffb7517abfa8` (29,197,403 bytes).
- **`HELPER_B3`** = `6859487caeadd309ae51c188dafd530bf7173611079eb299fb7dd39252430c65` (29,197,573 bytes).

`control-plane`, `control-plane-recovery`, `node-agent` and `vmctl` all differ from the REV_S2 binaries.
That is the change `REV_S2..REV_S3`, which the G12 delta review (step 3) covers, not this audit. It
matches the runbook's expectation: every A3 row except `bin/guest-agent` changes.

The two halves of the guest-agent candidate-reuse check:
- **Build side:** `guest-agent` equals `656c6a33…`.
- **Early check** (runbook, "What is reused … (REV_S3)", item 1):
  - The release-environment closure of `./cmd/guest-agent` at `REV_S3` is 19 internal packages plus
    `cmd/guest-agent`. `go list -deps` ran in container `ac-revt3-golist` under the release environment
    (`golist.sh`, A3.3).
  - `git diff --name-only 49a1a075 3cadf7d1 -- <those 20 directories> go.mod go.sum` prints nothing.
- **Binding half:** W1″'s signed manifest (A3.4 item 4).

## A3.3 The difference is the marker and nothing else

The analysis ran in two more fresh containers:
- `ac-revt3-analysis` (19:06:31) ran the REV_S2 audit's `analyze.sh` unchanged (SHA-256
  `93b637ac5416f3186638e0caa966ee42db5d96c7e233238755ebda7f82ea5cd4`, byte-identical to A2.3's listing);
- `ac-revt3-extra` (19:06:31) ran `extra.sh` (below).

Each received `git archive --prefix=s/ REV_S3` and `git archive --prefix=t/ REV_T3` concatenated, and
built both trees cold with an empty `HOME` per tree. A third container, `ac-revt3-fips` (19:08:33), rebuilt
node-agent for both trees in the same way for the `.go.fipsinfo` checks (`fips.sh`, below). Every rebuild
gave `HELPER_A3` and `HELPER_B3`. In every structural respect, the results match the first pair's (§4) and
the REV_S2 pair's (A2.3):

- **Trees** (`diff -rq`): `Only in /w/t/cmd/node-agent: build_marker.go` and `… build_marker_test.go`.
- **Symbols** (`go tool nm`, kind and name, addresses ignored): 18,866 symbols in S3 and 18,869 in T3.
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

  These are the deltas of §4.2 and A2.3. Only the `runtime.gcdata` base differs (1597 here, 1592 in A2.3).
- **Code** (normalized `go tool objdump`, §4.7's sed): 2,229,271 lines for S3 and 2,229,289 for T3.
  - The whole difference is the 16-instruction `main.init.0`, identical line for line to §4.3 and A2.3
    (a 19-line diff: one hunk header, the `TEXT` line, 16 instructions and the trailing blank line).
  - Un-normalized, line 23 is `CMPQ main.helperBuildMarker+8(SB), $0x0`, line 24 is
    `CALL runtime.gopanic(SB)`, and line 21 is `CALL runtime.morestack_noctxt.abi0(SB)`.
  - The multiset of direct `CALL` targets over the whole binary differs only by
    `runtime.gopanic(SB)` 2062 → 2063 and `runtime.morestack_noctxt.abi0(SB)` 10021 → 10022.
- **Sections** (`size -A -d`, changed only):

  | ELF section | Size S3 | Size T3 | Δ | REV_S2 pair's Δ (A2.3) | first pair's Δ (§4.4) |
  | --- | ---: | ---: | ---: | ---: | ---: |
  | `.text` | 10774545 | 10774609 | +64 | +64 | +64 |
  | `.rodata` | 680057 | 680217 | +160 | +160 | +160 |
  | `.gopclntab` | 7989333 | 7989549 | +216 | +192 | +184 |
  | `.noptrdata` | 405281 | 405313 | +32 | +64 | +64 |
  | `.data` | 110034 | 110066 | +32 | +32 | +32 |
  | `.debug_line`, `.debug_frame`, `.debug_info`, `.debug_loclists`, `.debug_rnglists`, `.debug_addr` (compressed) | | | +178, +95, −177, +6, −8, −51 | +197, +49, +94, +18, −9, −17 | +127, −22, −1686, +5, −25, −55 |

  Every other section that `size -A` lists is unchanged. `readelf -S -W` adds the sections that `size -A`
  does not list:
  - `.symtab` +72 (3 symbols × 24 bytes);
  - `.strtab` +50 (the three names with their NUL bytes: 15 + 23 + 12);
  - `.shstrtab` unchanged.
- **`.noptrdata` +32** (the REV_S2 pair had +64): `nm` places `main..inittask` (16 bytes, new) and
  `go:main.inittasks` (+8) in `.noptrdata`, and `main.helperBuildMarker` (16 bytes) in `.data`. The
  +24 and +16 bytes of symbols round up to +32 each. The difference from +64 is where alignment padding
  falls, as with `.gopclntab` in A2.3. No other symbol changes size.
- **File size** (`readelf -S -W`, `readelf -l -W`): the allocated growth (+504 bytes over the five sections
  above) stays inside the last page of the RW `LOAD` segment. That segment's file end moves from
  `0x14ac880` to `0x14ac8c0`. The first non-allocated section, `.debug_abbrev`, starts at file offset
  `0x14ad000` in both binaries, so the allocated sections add nothing to the file size. The +170 bytes are
  all non-allocated:

  | Part | Bytes |
  | --- | ---: |
  | compressed DWARF (+178 +95 −177 +6 −8 −51) | +43 |
  | `.symtab` | +72 |
  | `.strtab` | +50 |
  | alignment padding before the 8-aligned `.symtab` (1 byte in S3, 6 in T3) | +5 |
  | **total** | **+170** |

- **`.gopclntab`:** the only new strings are `github.com/ccycv/agents-cloud/cmd/node-agent/build_marker.go`
  and `main.init.0`. In the table header, `nfunc` goes 14623 → 14624 and `nfiles` 1709 → 1710. The +216
  splits by subtable, from the header's offsets (all multiples of 8 in both binaries):

  | Subtable | Δ |
  | --- | ---: |
  | function names | +16 |
  | CU file index | +0 |
  | file names | +56 |
  | pc-value tables | +72 |
  | function table and `_func` records | +72 |
  | **total** | **+216** |

  Every part is the one new function `main.init.0` in the one new file `build_marker.go`. The shares differ
  from A2.3's (+8/+8/+64/+40/+72) because each subtable is padded to an 8-byte boundary. Also, the linker
  shares identical pc-value tables between functions, so how much a new table adds depends on the tables
  the binary already has.
- **Strings in the other sections** (`strings -n 6` of each section, extracted with `objcopy`):
  `.typelink`, `.itablink`, `.noptrdata`, `.data` and `.go.buildinfo` show no difference. `.go.fipsinfo`
  shows one T3-only run, `cP2j(Za`. The next item explains it.
- **`.go.fipsinfo` (new check, `fips.sh`):** the section is 120 bytes in both binaries. In Go's layout it
  holds:
  - a 16-byte magic, which is equal;
  - the 32-byte HMAC-SHA256 that the linker computes over the FIPS module (offsets 16–47), which differs;
  - the section's own address `0x182e8a0`, which is equal;
  - the start and end addresses of the module's four regions (`go:textfipsstart` … `go:datafipsend`), which
    differ.

  The run `cP2j(Za` is 7 printable bytes of the new HMAC (offsets 28–34).

  | Region | Shift S3 → T3 | Section growth before it |
  | --- | ---: | --- |
  | text | `+0x40` | `.text` +64. `main.init.0` is at `0xdb26c0`, below `go:textfipsstart` `0xdd41c0` |
  | rodata | `+0xa0` | `.rodata` +160 |
  | noptrdata | `+0x20` | `.noptrdata` +32 |
  | data | `+0x40` | `.noptrdata` +32 and `.data` +32 |

  The normalized disassembly differs only by `main.init.0`, so the FIPS text is the same code at a new
  address. The symbol sizes differ only as listed above, so the FIPS data holds the same symbols. The HMAC
  covers the regions' loaded bytes, and those include addresses that moved. That is why the HMAC changes.
  It is checked at run time:
  - both binaries start under `GODEBUG=fips140=on`, which runs the module's self-verification at
    initialization, and both reach the normal usage refusal (`node agent failed: use enroll, …`, exit 1)
    without a `fips140` message;
  - negative control: a copy of T3 with one HMAC byte flipped panics with
    `fips140: verification mismatch` (exit 2) under the same setting;
  - second negative control (G9 review of #609, container `ac-rv608-an2-p3`, 19:19:34): a copy of T3 with
    one byte flipped inside the FIPS rodata region (64 bytes after `go:rodatafipsstart`) panics the same
    way. So the HMAC does cover the region bytes.

  So the field is derived from the layout and stays self-consistent. It adds no behaviour.
- **Correction note for both older audits (`.go.fipsinfo`; neither file is edited):**
  - What they say: the first-pair audit's §4.4 gives `.go.fipsinfo` Δ 0 in its section table and lists it
    under "no difference". A2.3 says `.go.fipsinfo` shows "no difference".
  - Where they are right: both statements hold for the section's size and for its `strings -n 6` output,
    which is all either audit compared.
  - Where they are wrong: read as "the section's bytes are equal", both are wrong. In both older pairs the
    bytes differ in the same fields as in this pair:
    - the HMAC at offsets 16–47;
    - the region addresses, shifted `+0x40`/`+0xa0`/`+0x40`/`+0x60` (text/rodata/noptrdata/data) with
      each pair's section growth.
  - How to read them: as "same size, no printable-string difference". The byte-level result is this item
    and the one above.
  - Evidence for the REV_S2 pair: container `ac-revt3-fips-s2` (19:09:20) ran `fips.sh` on
    `49a1a075`/`a10be53c`, and the G9 review repeated the check in `ac-rv608-an2-p2` (19:19:36). Both
    rebuilt `HELPER_A2` `c0ec99dc…e38f` and `HELPER_B2` `cc3de14f…582e`.
  - Evidence for the first pair: the G9 review rebuilt `HELPER_A` `d9784ab0…2a8b` and `HELPER_B`
    `b2aab4a4…f4b9` from `188b31a0`/`da882443` in container `ac-rv608-an-p1` (19:23:19).
  - Self-check in both pairs: both binaries pass the `GODEBUG=fips140=on` self-check. A T copy with one
    HMAC byte flipped fails it, and so does a copy with one FIPS-region byte flipped.
  - Effect: the conclusions of both audits stand. Their approvals and hashes (`ee2eec9e…`, `baeb7650…`)
    are unaffected, because the difference is the same layout-derived field as in this pair and adds no
    behaviour.
- **`.rodata`:**
  - T3 contains the marker text once and the panic text `node-agent: helper build marker missing` once; S3
    contains neither.
  - The multiset of alphabetic words (4 or more letters) differs by exactly three kinds of entry:
    - the words of those two texts (`agent`, `build`, `cloud`, `helper` ×2, `marker` ×2, `pair`, `parent`,
      `target`);
    - the joins where they were inserted into packed runs;
    - the non-text runs listed after the joins.

    The joins are these:
    - `…amazonaws.com.cn` | `ordinary…` (S3 `cnordinary`) became `…cn` + `node-agent: …missing` +
      `ordinary…` (T3 `cnnode`, `missingordinary`);
    - `…140-only mode` | `embedded…` (S3 `modeembedded`) became `…mode` + `agents-cloud…1895c` +
      `embedded…` (T3 `modeagents`, `cembedded`).

    The non-text runs are S3 `RUUUUUUU`, `UUUUUUU`, `UUUUUUUU`, `bfffffffffff`, `ffffffffffffffff`, `ijUjDDDDD`
    and T3 `JUUUUUUU`, `TUUUUUUU` ×2, `UUUUe`, `ffffffffff`, `ffffffffffffff`, `ffjbfffffff`, `jffjeZ`.
  - The rest of the difference is non-text byte runs:
    - 13 `strings` lines occur only in T3. Split around the two texts, they give 15 fragments.
    - 7 of those fragments occur in S3's `.rodata`.
    - The other 8 are `JUUUUUUU`, `TUUUUUUU`, `TUUUUUUU+`, `UUUUe*`, `ffffffffff&bf&""`, `ffffffffffffff"f`,
      `ffjbfffffff&""` and `jffjeZ*`. They are repeated bit patterns (`U` = `0x55`, `f` = `0x66`,
      `"` = `0x22`, …): shifted bitmap data, not text, as in A2.3.
- **Build info:** `go version -m` (without the file-name line) is identical.
- **Overlay equivalence:** `REV_T3` built with `-overlay` mapping `build_marker.go` to deleted gives
  `6f5f440d…abfa8`. That is `HELPER_A3`, so `cmp` passes.
- **`cmp -l`:** 14,962,848 differing bytes over the common length (S3 is the shorter file).
- **Marker test on `REV_T3`:** `go test -count=1 -run TestHelperBuildMarkerIsLinked ./cmd/node-agent/`
  passed (`ok … 1.027s`) under the same clean environment. Its expectation of exactly three new symbols
  therefore holds at `REV_S3`: `cmd/node-agent` still has no other `init`.
- **Scripts.** `analyze.sh` is A2.3's listing (hash above). The other three, verbatim:

`extra.sh` (SHA-256 `40cf77fefdee06b7f7049ffcc59615b905caf4f4c2d26d96ea6fb0649a551ef0`):

```sh
#!/bin/sh
# Follow-up checks (REV_S3/REV_T3 audit A3.3). stdin: concatenated git archives with prefixes s/ (REV_S3) and t/ (REV_T3).
set -eu
W=/w; mkdir -p $W && cd $W && tar -x -i -f -
REL="PATH=/usr/local/go/bin:/usr/bin:/bin GOENV=off GOWORK=off GOTOOLCHAIN=local GOOS=linux GOARCH=amd64 CGO_ENABLED=0 SOURCE_DATE_EPOCH=0"
FLAGS="-mod=readonly -trimpath -buildvcs=false -ldflags=-buildid="
for r in s t; do
  mkdir -p $W/home-$r $W/out/$r
  (cd $W/$r && env -i $REL HOME=$W/home-$r go build $FLAGS -o $W/out/$r/node-agent ./cmd/node-agent)
  echo "bin_$r node-agent $(sha256sum < $W/out/$r/node-agent | cut -c1-64) $(stat -c %s $W/out/$r/node-agent)"
done
G="env -i $REL HOME=$W/home-t go"
echo "== readelf sections (name addr off size, hex), S then T"
for r in s t; do echo "-- $r"; readelf -S -W $W/out/$r/node-agent | sed -n 's/^ *\[ *[0-9]*\] //p' | awk '$1 ~ /^\./ {print $1, $3, $4, $5}'; done
echo "== LOAD segments"
for r in s t; do echo "-- $r"; readelf -l -W $W/out/$r/node-agent | grep LOAD; done
echo "== section strings diffs"
for sec in .rodata .gopclntab .typelink .itablink .noptrdata .data .go.buildinfo .go.fipsinfo; do
  for r in s t; do objcopy -O binary --only-section=$sec $W/out/$r/node-agent $W/sec$sec.$r
    strings -n 6 $W/sec$sec.$r | LC_ALL=C sort > $W/str$sec.$r; done
  echo "-- $sec $(comm -3 $W/str$sec.s $W/str$sec.t | wc -l) lines"; comm -3 $W/str$sec.s $W/str$sec.t | head -40
done
echo "== CALL multiset diff"
for r in s t; do $G tool objdump $W/out/$r/node-agent | awk -F'\t' '{for(i=1;i<=NF;i++) if ($i ~ /^CALL [^ ]+\(SB\)/) {sub(/^CALL /,"",$i); print $i}}' | LC_ALL=C sort | uniq -c > $W/calls.$r; done
diff $W/calls.s $W/calls.t || true
echo "== rodata word multiset diff"
for r in s t; do strings -n 6 $W/sec.rodata.$r | grep -oE '[A-Za-z]{4,}' | LC_ALL=C sort > $W/words.$r; done
diff $W/words.s $W/words.t | grep -E '^[<>]' | LC_ALL=C sort | uniq -c || true
echo "== rodata T-only strings lines"
comm -13 $W/str.rodata.s $W/str.rodata.t > $W/tonly
M="agents-cloud m5-g9 helper-pair target marker; parent REV_S 188b31a03ad5dff4b2e92017af84e300a2f1895c"
P="node-agent: helper build marker missing"
n=0; f=0; while IFS= read -r line; do
  printf '%s\n' "$line" | awk -v m="$M" -v p="$P" '{gsub(m,"\n"); gsub(p,"\n"); print}' | while IFS= read -r frag; do
    [ ${#frag} -ge 6 ] || continue
    if grep -aqF -- "$frag" $W/sec.rodata.s; then echo "frag_in_S"; else printf 'frag_new %s\n' "$frag"; fi
  done
done < $W/tonly > $W/frags || true
echo "tonly_lines $(wc -l < $W/tonly) fragments $(wc -l < $W/frags) in_S $(grep -c '^frag_in_S' $W/frags || true)"; grep '^frag_new' $W/frags || true
echo "== gopclntab header"
for r in s t; do f=$W/sec.gopclntab.$r
  set -- $(od -A n -t u8 -j 8 -N 64 $f)
  echo "$r size $(stat -c %s $f) nfunc $1 nfiles $2 funcname $4 cu $5 filetab $6 pctab $7 pcln $8"
done
echo "== nm counts"
for r in s t; do echo "$r $($G tool nm $W/out/$r/node-agent | wc -l)"; done
echo extra_done
```

`fips.sh` (SHA-256 `8f11bf071003f6ec30c9e7a5cf86593e46f0f190fb44183f5a35ea84f283f9c7`; the same script fed
`49a1a075`/`a10be53c` for the REV_S2 observation):

```sh
#!/bin/sh
# .go.fipsinfo and new-symbol placement checks (REV_S3/REV_T3 audit A3.3). stdin: archives with prefixes s/ and t/.
set -eu
W=/w; mkdir -p $W && cd $W && tar -x -i -f -
REL="PATH=/usr/local/go/bin:/usr/bin:/bin GOENV=off GOWORK=off GOTOOLCHAIN=local GOOS=linux GOARCH=amd64 CGO_ENABLED=0 SOURCE_DATE_EPOCH=0"
FLAGS="-mod=readonly -trimpath -buildvcs=false -ldflags=-buildid="
for r in s t; do
  mkdir -p $W/home-$r $W/out/$r
  (cd $W/$r && env -i $REL HOME=$W/home-$r go build $FLAGS -o $W/out/$r/node-agent ./cmd/node-agent)
  echo "bin_$r node-agent $(sha256sum < $W/out/$r/node-agent | cut -c1-64)"
done
G="env -i $REL HOME=$W/home-t go"
echo "== .go.fipsinfo hex"
for r in s t; do objcopy -O binary --only-section=.go.fipsinfo $W/out/$r/node-agent $W/fi.$r; echo "-- $r $(stat -c %s $W/fi.$r)"; od -A d -t x1 $W/fi.$r; done
echo "== .go.fipsinfo differing byte offsets"
cmp -l $W/fi.s $W/fi.t | awk '{print $1-1}' | tr '\n' ' '; echo
echo "== fipsinfo as words (offset: S T), 8-byte little-endian from offset 48"
for r in s t; do od -A n -t x8 -j 48 -N 72 $W/fi.$r | tr -s ' ' '\n' | sed '/^$/d' > $W/fw.$r; done
paste $W/fw.s $W/fw.t
echo "== nm address of FIPS-boundary and new symbols"
for r in s t; do echo "-- $r"; $G tool nm $W/out/$r/node-agent | grep -E ' (go:fipsinfo|go:textfipsstart|go:textfipsend|go:rodatafipsstart|go:rodatafipsend|go:noptrdatafipsstart|go:noptrdatafipsend|go:datafipsstart|go:datafipsend|main\.\.inittask|main\.helperBuildMarker|main\.init\.0|go:main\.inittasks|runtime\.gcdata)$' ; done
echo "== FIPS self-check at start (GODEBUG=fips140=on)"
for r in s t; do
  set +e; env -i GODEBUG=fips140=on $W/out/$r/node-agent --help > $W/run.$r 2>&1; rc=$?; set -e
  echo "$r exit=$rc fips_panic=$(grep -c 'fips140' $W/run.$r) first=$(head -1 $W/run.$r | cut -c1-100)"
done
echo "== negative control: T with one sum byte flipped"
cp $W/out/t/node-agent $W/bad
off=$(readelf -S -W $W/bad | sed -n 's/^ *\[ *[0-9]*\] //p' | awk '$1==".go.fipsinfo" {print $4}')
pos=$(( 0x$off + 16 ))
b=$(od -A n -t u1 -j $pos -N 1 $W/bad | tr -d ' ')
printf "$(printf '\\%03o' $(( b ^ 1 )))" | dd of=$W/bad bs=1 seek=$pos conv=notrunc 2>/dev/null
set +e; env -i GODEBUG=fips140=on $W/bad --help > $W/run.bad 2>&1; rc=$?; set -e
echo "bad exit=$rc first=$(grep -m1 fips140 $W/run.bad | cut -c1-120)"
set +e; env -i $W/bad --help > $W/run.badoff 2>&1; rc=$?; set -e
echo "bad_without_fips exit=$rc fips_lines=$(grep -c fips140 $W/run.badoff)"
echo fips_done
```

`golist.sh` (SHA-256 `865c6a30b27c2414ef8e838c53acb60aa8f80c1366eb4b0382c321a8597d304a`; stdin `git archive 3cadf7d1`;
its output was passed to `git diff --name-only 49a1a075 3cadf7d1 -- <dirs> go.mod go.sum` on the Mac):

```sh
#!/bin/sh
set -eu
mkdir -p /w/src /w/home && cd /w/src && tar -x -f -
env -i PATH=/usr/local/go/bin:/usr/bin:/bin HOME=/w/home GOENV=off GOWORK=off GOTOOLCHAIN=local GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go list -mod=readonly -deps -f '{{.Dir}}' ./cmd/guest-agent | sed "s|^$PWD/||" | grep -v '^/'
```

## A3.4 What the M5-H2 approver checks for the third pass

1. `REV_T3^ = REV_S3`, and the diff is §2 byte for byte (A3.1).
2. §3 holds unchanged: the diff adds no behaviour.
3. Every binary except node-agent is identical between the pair. node-agent differs only by the marker,
   and both hashes were reproduced cold, twice each (A3.2, A3.3).
4. At W1″ (B.2/C.2 of release A3 and release B3), the signed manifests' `bin/node-agent` values must equal
   `HELPER_A3` and `HELPER_B3`, and `manifest_cmp` must be 0. A3's `bin/guest-agent` must equal
   `656c6a33…` for the candidate to be reused.
   - These values belong in the W1″ report (its [release bindings](m5-lab02-installed-transition.md#w1-release-bindings)
     table), not in this document, so this document's `audit_evidence_sha256` stays valid.
   - A mismatch stops the run before step 6b until it is explained and re-audited, with a new dated audit
     and a new hash.
5. `audit_evidence_sha256` for the third pass is computed as in the first-pair audit's Pending B.2 item 6,
   over this file, taken from the commit that holds it:

   ```sh
   git show <commit>:docs/runbooks/m5-helper-pair-audit-rev-s3.md | sha256sum
   ```

   - The document cannot contain its own value. The value goes in three places, together with the commit it
     was taken from:
     - the M5-H2 approval (step 5);
     - the W5″ I.1 transition policy;
     - the runbook's G9 row, and, from step 6b, the install test's `AUDIT` pin.
   - It is never `baeb7650…` or `ee2eec9e…`.
   - The hash depends only on the file's bytes. Any later commit whose copy of the file is byte-identical
     (for example the merge that adds this file) gives the same value.
   - A merge or review that changes the file gives a new value, which must be recomputed.
