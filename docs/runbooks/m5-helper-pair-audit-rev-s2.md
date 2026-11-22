# M5 helper-pair audit: REV_S2/REV_T2 pair (2026-11-22)

This is the G9 audit for the re-freeze: step 4 of the runbook's
[re-freeze revision](m5-lab02-installed-transition.md#re-freeze-revision-22-november-rev_s2-after-the-f4-product-fix).
Its SHA-256 is the re-run's `audit_evidence_sha256` (A2.4 item 5). The approver of M5-H2 for the re-run
reads this document together with the first pair's audit, [m5-helper-pair-audit.md](m5-helper-pair-audit.md)
("the first-pair audit" below; its section numbers are written §1–§5 here).

The marker files are reused byte for byte, and every hash is new. The first-pair audit describes
`REV_S`/`REV_T` and is not edited. It stays byte-identical, at `audit_evidence_sha256`
`ee2eec9e8a88be2edc4a0fedc41e8ad0c711a7749255a7f4a17e4be9b583ac12` (commit `0851bf73`), because the
first pair's records bind those bytes: the M5-H2 approval of 21 November, the W1–W3b reports, and the G3
install tests (`scripts/lab/test_m5_lab02_install.py` hashes that file, and its own bytes are frozen for
r4 by `TestM5InstallInputsAreFrozen`). For that reason this audit is a separate file and not an addendum
to the first-pair audit. Where this document and the first-pair audit disagree, this document wins for
the re-run. The first-pair audit's [§2](m5-helper-pair-audit.md#2-git-diff-rev_s-rev_t) and
[§3](m5-helper-pair-audit.md#3-why-the-marker-changes-the-binary-and-nothing-else) apply to the new pair unchanged,
because the diff is the same (A2.1).

## A2.1 Revisions

| Name | Commit | Role |
| --- | --- | --- |
| `REV_S2` | `49a1a075f98e798b0024433520bb9ae8edbd7d59` | source, helper A2. Frozen re-freeze candidate: the merge of #555 into `codex/network-retention-integration` |
| `REV_T2` | `a10be53ce50c90e40f20ba460055e9d5ad7d7e2a` | target, helper B2. The only commit on `REV_S2` ([#559](https://github.com/ccycv/agents-cloud/pull/559), DO NOT MERGE: it is the B-side source, never merged, like #511) |

Checks a reviewer can repeat:

```text
$ git rev-parse a10be53ce50c90e40f20ba460055e9d5ad7d7e2a^
49a1a075f98e798b0024433520bb9ae8edbd7d59
$ git diff --name-only 49a1a075f98e798b0024433520bb9ae8edbd7d59 a10be53ce50c90e40f20ba460055e9d5ad7d7e2a
cmd/node-agent/build_marker.go
cmd/node-agent/build_marker_test.go
$ diff <(git diff 49a1a075 a10be53c) <(git diff 188b31a0 da882443) && echo identical
identical
$ git rev-parse a10be53c:cmd/node-agent/build_marker.go a10be53c:cmd/node-agent/build_marker_test.go
9d2899325b6185a48b2dc3783fccff909f50f915
a8a1cbe71f0b3b3fa8058176b53e12e7a6fb91b4
```

The two blobs are the ones in the first-pair audit's §2 (`index 00000000..9d289932` and `..a8a1cbe7`), so
`git diff REV_S2 REV_T2` is §2 byte for byte. As before, only `build_marker.go` is compiled into a release
binary. The marker text still says `parent REV_S 188b31a0…`. That is deliberate: the re-freeze reuses the
file unchanged, and the text only has to be bytes that differ. Its meaning plays no part in the proof.

## A2.2 Cold reproduction (lab host, release target)

- **Host:** the lab host (x86_64). Guards: the lab gate read `open` before each run, 182 GiB were free,
  at most two runs were concurrent, and no other container was touched.
- **Image:** `golang:1.27.3`, `sha256:e519d3b0a5b285e5aa53ab9eef02bc6bbb9cb04608389b743a136a9ce75f0d1e`
  (the image of the first-pair audit's §4), `go version go1.27.3 linux/amd64`.
- **Container:** a fresh container per run (`docker run -i --rm`). There were no `--privileged`, no
  volumes, no cache mounts and no lab02 access. No container was left afterwards.
- **Sources:** `git archive <commit>` on the Mac, streamed over SSH into the container:
  `git archive <commit> | ssh root@<lab host> 'docker run -i --rm --name <run> golang:1.27.3 sh -c "<script>"'`.
  In every run, the tree's file-content digest
  (`find . -type f | LC_ALL=C sort | xargs sha256sum | sha256sum`) equals the digest of the same archive
  extracted on the Mac:
  - `REV_S2`: `1be25ad572dbcb561209a016d297dc0e236897dc222b9c165c9e7b511e64208d`, 5,519 files;
  - `REV_T2`: `a17fc3eb0748f141925e084825ae500c8202142b62412bc599443867ab447113`, 5,521 files.
- **Environment:** `env -i` with only `PATH`, an empty `HOME` (0 entries before the build) and
  `goEnvironment`'s fixed set (`internal/releasebuild/build.go:130-140`, unchanged at `REV_S2`).
  - The arguments are `release-build`'s (`build.go:231`, unchanged).
  - Unlike the first-pair audit's §4.8, the module cache was not shared. Modules were downloaded into the empty `HOME` from
    the default proxy and verified by `go.sum`.
  - Every run ended with 2,688 build-cache files.
- **Script** (`build.sh`, SHA-256 `500b71f3366ae9313d4effd3c9fa264522b013065b692ac06fef7487e1b7a566`):

```sh
#!/bin/sh
# Cold release-recipe build of one revision. stdin: git archive of the commit.
set -eu
W=/w; mkdir -p $W/src $W/home $W/out
cd $W/src && tar -x -f -
echo "tree_digest $(find . -type f | LC_ALL=C sort | xargs sha256sum | sha256sum | cut -c1-64) files $(find . -type f | wc -l)"
echo "home_entries_before $(find $W/home -mindepth 1 | wc -l)"
echo "toolchain $(/usr/local/go/bin/go version)"
# goEnvironment (internal/releasebuild/build.go:130-140) on a clean env: no GO*/CGO* except the fixed set.
REL="PATH=/usr/local/go/bin:/usr/bin:/bin HOME=$W/home GOENV=off GOWORK=off GOTOOLCHAIN=local GOOS=linux GOARCH=amd64 CGO_ENABLED=0 SOURCE_DATE_EPOCH=0"
FLAGS="-mod=readonly -trimpath -buildvcs=false -ldflags=-buildid="
t0=$(date +%s)
for n in control-plane control-plane-recovery guest-agent node-agent vmctl; do
  env -i $REL go build $FLAGS -o $W/out/$n ./cmd/$n
done
echo "build_seconds $(( $(date +%s) - t0 ))"
for n in control-plane control-plane-recovery guest-agent node-agent vmctl; do
  echo "bin $n $(sha256sum < $W/out/$n | cut -c1-64) $(stat -c %s $W/out/$n)"
done
echo "gocache_files_after $(find $W/home/.cache/go-build -type f | wc -l)"
echo "modcache_dirs_after $(find $W/home/go/pkg/mod -mindepth 1 -maxdepth 1 | wc -l)"
echo build_done
```

| Run | Container | Start (UTC, 22 Nov) | `node-agent` SHA-256 | Size |
| --- | --- | --- | --- | ---: |
| A2 #1 | `ac-revt2-a2-r1` (`REV_S2`) | 12:38:25 | `c0ec99dca9543d5db1d1d6f96e9e6c713aa417a1f5def5518ea27f59416de38f` | 29123550 |
| B2 #1 | `ac-revt2-b2-r1` (`REV_T2`) | 12:38:25 | `cc3de14f254317a8b78717aef11a3df4afbcfd62d3bcf3d026113b152571582e` | 29124008 |
| A2 #2 | `ac-revt2-a2-r2` (`REV_S2`) | 12:38:58 | `c0ec99dca9543d5db1d1d6f96e9e6c713aa417a1f5def5518ea27f59416de38f` | 29123550 |
| B2 #2 | `ac-revt2-b2-r2` (`REV_T2`) | 12:38:58 | `cc3de14f254317a8b78717aef11a3df4afbcfd62d3bcf3d026113b152571582e` | 29124008 |

Each run built all five release binaries, and both runs of each revision gave the same bytes. Three more
cold builds in the analysis containers (A2.3) also reproduced both node-agents.

| Binary | SHA-256 (`REV_S2` and `REV_T2`) | Size | Result |
| --- | --- | ---: | --- |
| `control-plane` | `beef175e029ecbe7be97f7c11f31acd123bb4e56e26bb6835e8717ea91790df2` | 29166218 | identical |
| `control-plane-recovery` | `d155d526514e64d0e5e0dcda643c177b7107b291f69161ad7c87974d331f2cff` | 19980872 | identical |
| `guest-agent` | `656c6a33e6c4f8d32b8c7ae075bf440659d4850066487c5fc7839f459fe7f356` | 7685780 | identical (and equal to release A's, §4.1) |
| `node-agent` | `HELPER_A2` `c0ec99dc…e38f` / `HELPER_B2` `cc3de14f…582e` | 29123550 / 29124008 | **differs** |
| `vmctl` | `f911414748768bd09ec32cb5eb40e68f57689e7a216358397081fb77934826b1` | 22224972 | identical |

- **`HELPER_A2`** = `c0ec99dca9543d5db1d1d6f96e9e6c713aa417a1f5def5518ea27f59416de38f` (29,123,550 bytes).
- **`HELPER_B2`** = `cc3de14f254317a8b78717aef11a3df4afbcfd62d3bcf3d026113b152571582e` (29,124,008 bytes).

`control-plane`, `control-plane-recovery`, `node-agent` and `vmctl` all differ from the first pair's
binaries. That is `REV_S..REV_S2`, which the G12 delta review (step 3) covers, not this audit.
`guest-agent` equal to `656c6a33…` is the build-side half of the candidate-reuse check. The binding half
is W1′'s signed manifest.

## A2.3 The difference is the marker and nothing else

The analysis ran in one more fresh container (`ac-revt2-analysis`, 12:39:30). It received
`git archive --prefix=s/ REV_S2` and `git archive --prefix=t/ REV_T2` concatenated, and built both trees
cold with an empty `HOME` per tree. Two follow-up containers (`ac-revt2-extra` 12:41:12 and
`ac-revt2-rodata` 12:42:15) rebuilt node-agent for both trees the same way to run the section checks.
Every rebuild gave `HELPER_A2` and `HELPER_B2`. The method is the first-pair audit's §4.2–§4.5 and §4.7, plus §4.8's
`CALL`-target check. The results match the first pair's in every structural respect:

- **Trees** (`diff -rq`): `Only in /w/t/cmd/node-agent: build_marker.go` and `… build_marker_test.go`.
- **Symbols** (`go tool nm`, kind and name, addresses ignored): 18,820 symbols in S2 and 18,823 in T2.
  Three were added and none removed: `D main..inittask`, `D main.helperBuildMarker`, `T main.init.0`.
- **Symbol sizes** (`go tool nm -size`): every symbol is equal except these:

  ```text
  < go:main.inittasks	D	1376
  > go:main.inittasks	D	1384      (+8: one more init task pointer)
  > main..inittask	D	16
  > main.helperBuildMarker	D	16
  > main.init.0	T	57
  < runtime.gcdata	r	1592
  > runtime.gcdata	r	1593       (+1: pointer bitmap for the new .data word)
  ```

  These are the deltas of §4.2. Only the `runtime.gcdata` base differs (1592 here, 1590 there).
- **Code** (normalized `go tool objdump`, §4.7's sed): 2,223,536 lines for S2 and 2,223,554 for T2.
  - The whole difference is the 16-instruction `main.init.0`, identical line for line to §4.3 (a
    19-line diff: one hunk header, the `TEXT` line, 16 instructions and the trailing blank line).
  - Un-normalized, line 23 is `CMPQ main.helperBuildMarker+8(SB), $0x0`, line 24 is
    `CALL runtime.gopanic(SB)`, and line 21 is `CALL runtime.morestack_noctxt.abi0(SB)`.
  - The multiset of direct `CALL` targets over the whole binary differs only by
    `runtime.gopanic(SB)` 2062 → 2063 and `runtime.morestack_noctxt.abi0(SB)` 10003 → 10004.
- **Sections** (`size -A -d`, changed only):

  | ELF section | Size S2 | Size T2 | Δ | first pair's Δ (§4.4) |
  | --- | ---: | ---: | ---: | ---: |
  | `.text` | 10745873 | 10745937 | +64 | +64 |
  | `.rodata` | 678969 | 679129 | +160 | +160 |
  | `.gopclntab` | 7972689 | 7972881 | +192 | +184 |
  | `.noptrdata` | 405249 | 405313 | +64 | +64 |
  | `.data` | 109746 | 109778 | +32 | +32 |
  | `.debug_line`, `.debug_frame`, `.debug_info`, `.debug_loclists`, `.debug_rnglists`, `.debug_addr` (compressed) | | | +197, +49, +94, +18, −9, −17 | +127, −22, −1686, +5, −25, −55 |

  Every other section that `size -A` lists is unchanged. `size -A` does not list the ELF symbol
  table: `readelf -S -W` shows `.symtab` +72 (3 symbols × 24 bytes) and `.strtab` +50 (the three
  names with their NUL bytes: 15 + 23 + 12), and `.shstrtab` unchanged. (Review correction,
  22 November: the first version of this audit said every other section was unchanged.)
- **File size** (`readelf -S -W`, `readelf -l -W`): the allocated growth (+512 bytes over the five
  sections above) stays inside the last page of the RW `LOAD` segment, whose file end moves from
  `0x149f740` to `0x149f7a0`. The first non-allocated section, `.debug_abbrev`, starts at file offset
  `0x14a0000` in both binaries, so the allocated sections add nothing to the file size. The +458
  bytes are all non-allocated: the compressed DWARF (+197 +49 +94 +18 −9 −17 = +332), `.symtab` +72,
  `.strtab` +50, and 4 bytes more alignment padding before the 8-aligned `.symtab`. DWARF compresses
  differently this time, which is why `HELPER_B2` is *larger* while `HELPER_B` was 1,534 bytes
  smaller. The first pair gives the same balance: its DWARF deltas sum to −1,656, and −1,656 + 72 + 50
  = −1,534.
- **`.gopclntab`:** the only new strings are `github.com/ccycv/agents-cloud/cmd/node-agent/build_marker.go`
  and `main.init.0`, plus one 6-byte non-text run that changed by a prefix byte (`.U)<*>` →
  `0U)<*>`). The table header (Go 1.20+ layout: `nfunc`, `nfiles` and the subtable offsets) gives
  `nfunc` 14591 → 14592 and `nfiles` 1704 → 1705. The +192 splits by subtable as follows:
  function names +8, CU file index +8, file names +64, pc-value tables +40, function table and
  `_func` records +72. Every part is the one new function `main.init.0` in the one new file
  `build_marker.go`. The 8-byte difference from the first pair's +184 is alignment: each subtable
  starts on an 8-byte boundary (all five subtable offsets are multiples of 8 in both binaries), so
  the same addition (for example the 12-byte name `main.init.0`, which adds 8 here) lands on a
  different padding boundary in a different binary.
- **Strings in the other sections** (`strings -n 6` of each section extracted with `objcopy`):
  `.typelink`, `.itablink`, `.noptrdata`, `.data`, `.go.buildinfo` and `.go.fipsinfo` show no difference.
- **`.rodata`:**
  - T2 contains the marker text once and the panic text `node-agent: helper build marker missing`
    once; S2 contains neither.
  - The multiset of alphabetic words (4 or more letters) differs by exactly the words of those two
    texts and the two joins where they were inserted into packed runs:
    - `…amazonaws.com.cn` | `ordinary…` became `…cn` + `node-agent: …missing` + `ordinary…`;
    - `…140-only mode` | `embedded…` became `…mode` + `agents-cloud…` + `embedded…`.
  - The rest of the difference is non-text byte runs. The T2-only `strings` lines, split around the two
    texts, give 13 fragments; 7 occur in S2's `.rodata`. The other 6 are runs of the bytes
    `" & 3 5 J S U b f` only (for example `JUUUUUUU`, `ffffff"ff"""ffff`): shifted bit-pattern data,
    not text.
- **Build info:** `go version -m` (without the file-name line) is identical.
- **Overlay equivalence:** `REV_T2` built with `-overlay` mapping `build_marker.go` to deleted gives
  `c0ec99dc…e38f`. That is `HELPER_A2`, so `cmp` passes.
- **`cmp -l`:** 14,879,848 differing bytes over the common length (S2 is the shorter file).
- **Marker test on `REV_T2`:** `go test -count=1 -run TestHelperBuildMarkerIsLinked ./cmd/node-agent/`
  passed (`ok … 1.115s`) under the same clean environment. So its exact three-symbol expectation also
  holds on `REV_S2`: `cmd/node-agent` still has no other `init`.
- **Script** (`analyze.sh`, SHA-256 `93b637ac5416f3186638e0caa966ee42db5d96c7e233238755ebda7f82ea5cd4`):

```sh
#!/bin/sh
# Pair analysis (audit §4.2-4.5, §4.7). stdin: concatenated git archives with prefixes s/ (REV_S2) and t/ (REV_T2).
set -eu
W=/w; mkdir -p $W && cd $W && tar -x -i -f -
REL="PATH=/usr/local/go/bin:/usr/bin:/bin GOENV=off GOWORK=off GOTOOLCHAIN=local GOOS=linux GOARCH=amd64 CGO_ENABLED=0 SOURCE_DATE_EPOCH=0"
FLAGS="-mod=readonly -trimpath -buildvcs=false -ldflags=-buildid="
echo "== tree diff"; diff -rq $W/s $W/t || true
for r in s t; do
  mkdir -p $W/home-$r $W/out/$r
  echo "tree_digest_$r $(cd $W/$r && find . -type f | LC_ALL=C sort | xargs sha256sum | sha256sum | cut -c1-64)"
  for n in control-plane control-plane-recovery guest-agent node-agent vmctl; do
    (cd $W/$r && env -i $REL HOME=$W/home-$r go build $FLAGS -o $W/out/$r/$n ./cmd/$n)
  done
  for n in control-plane control-plane-recovery guest-agent node-agent vmctl; do
    echo "bin_$r $n $(sha256sum < $W/out/$r/$n | cut -c1-64) $(stat -c %s $W/out/$r/$n)"
  done
done
A=$W/out/s/node-agent; B=$W/out/t/node-agent
G="env -i $REL HOME=$W/home-t go"
echo "== cmp -l count $(cmp -l $A $B | wc -l)"
echo "== nm kind+name (S, T counts; diff)"
for r in s t; do $G tool nm $W/out/$r/node-agent | awk 'NF>=3 {$1=""; print substr($0,2)}' | LC_ALL=C sort > $W/nm.$r; done
echo "nm_count $(wc -l < $W/nm.s) $(wc -l < $W/nm.t)"; diff $W/nm.s $W/nm.t || true
echo "== nm -size diff"
for r in s t; do $G tool nm -size $W/out/$r/node-agent | sed -E "s/^ *[0-9a-f]+ +([0-9]+) (.) (.*)$/\3\t\2\t\1/" | LC_ALL=C sort > $W/nsz.$r; done
diff $W/nsz.s $W/nsz.t || true
echo "== sections (name S T delta, changed only)"
for r in s t; do size -A -d $W/out/$r/node-agent | awk 'NF==3 && $1 ~ /^\./ {print $1, $2}' > $W/sec.$r; done
join $W/sec.s $W/sec.t | awk '$2!=$3 {print $1, $2, $3, $3-$2}'
echo "== objdump normalized (lines S T; diff)"
for r in s t; do $G tool objdump $W/out/$r/node-agent | sed -E "s/^([^\t]*)\t+0x[0-9a-f]+\t+[0-9a-f]+\t+/\1\t/; s/0x[0-9a-f]+/X/g; s/\t+$//; /^TEXT /!{s/[^ ,\t]+\(SB\)/X/g; s/X\(IP\)/X/g}" > $W/dis.$r; done
echo "dis_lines $(wc -l < $W/dis.s) $(wc -l < $W/dis.t)"; diff $W/dis.s $W/dis.t | head -80 || true
echo "dis_diff_lines $(diff $W/dis.s $W/dis.t | wc -l)"
echo "== un-normalized init.0"
$G tool objdump -s '^main\.init\.0$' $B | grep -E "CMPQ main|CALL" || true
echo "== marker/panic text counts (S, T)"
M="agents-cloud m5-g9 helper-pair target marker; parent REV_S 188b31a03ad5dff4b2e92017af84e300a2f1895c"
P="node-agent: helper build marker missing"
echo "marker $(grep -aoF "$M" $A | wc -l) $(grep -aoF "$M" $B | wc -l)"
echo "panic $(grep -aoF "$P" $A | wc -l) $(grep -aoF "$P" $B | wc -l)"
echo "== go version -m diff"
for r in s t; do $G version -m $W/out/$r/node-agent | tail -n +2 > $W/bi.$r; done
diff $W/bi.s $W/bi.t && echo buildinfo_identical
echo "== overlay equivalence"
printf '{"Replace":{"%s":""}}' $W/t/cmd/node-agent/build_marker.go > $W/ov.json
(cd $W/t && env -i $REL HOME=$W/home-t go build $FLAGS -overlay=$W/ov.json -o $W/out/ov-node-agent ./cmd/node-agent)
echo "overlay $(sha256sum < $W/out/ov-node-agent | cut -c1-64)"; cmp $W/out/ov-node-agent $A && echo overlay_equals_S
echo "== marker test"
(cd $W/t && env -i $REL HOME=$W/home-t go test -count=1 -run TestHelperBuildMarkerIsLinked ./cmd/node-agent/)
echo analyze_done
```

The two follow-up containers ran the same build lines. Their other commands:

```sh
# ac-revt2-extra (extra.sh 4dcaad4b1eb43d1b22272bc0482ae5e32d13b3f99b0975a25a776b8e5a798ed4)
for sec in .rodata .gopclntab .typelink .itablink .noptrdata .data .go.buildinfo .go.fipsinfo; do
  for r in s t; do objcopy -O binary --only-section=$sec $W/out/$r/node-agent $W/sec$sec.$r
    strings -n 6 $W/sec$sec.$r | LC_ALL=C sort > $W/str$sec.$r; done
  comm -3 $W/str$sec.s $W/str$sec.t; done
for r in s t; do go tool objdump $W/out/$r/node-agent | awk -F'\t' '{for(i=1;i<=NF;i++) if ($i ~ /^CALL [^ ]+\(SB\)/) {sub(/^CALL /,"",$i); print $i}}' | LC_ALL=C sort | uniq -c > $W/calls.$r; done
diff $W/calls.s $W/calls.t
# ac-revt2-rodata (rodata.sh 0302c90ebbd12cd983e00a66bf8658dcea1426dedeacb9e0603a8d555e835c41)
for r in s t; do strings -n 6 $W/rod.$r | grep -oE '[A-Za-z]{4,}' | LC_ALL=C sort > $W/words.$r; done
diff $W/words.s $W/words.t | grep -E '^[<>]' | LC_ALL=C sort | uniq -c
# then each T2-only strings line is split on the marker and panic texts, and each fragment of 6+ bytes is looked up in S2's .rodata (grep -aF)
```

## A2.3a Independent reproduction (G9 review, 22 November)

The review rebuilt both revisions from scratch with its own scripts, on the lab host (gate `open`, 182 GiB
free, one review container at a time, same image `e519d3b0…`). Each run was a fresh `docker run -i --rm`
container (no `--privileged`, no volumes), fed `git archive <commit>` over SSH. Every `go` command ran
under `env -i` with `PATH`, an empty `HOME` and `goEnvironment`'s fixed set, and with `release-build`'s
arguments.

| Container | Trees | Result |
| --- | --- | --- |
| `rvw-s2-c1` | `REV_S2` | tree digest `1be25ad5…208d` (5,519 files, equal to the Mac's extraction); the five hashes and sizes of A2.2, `node-agent` = `HELPER_A2` |
| `rvw-t2-c1` | `REV_T2` | tree digest `a17fc3eb…7113` (5,521 files, equal to the Mac's extraction); the same four other hashes, `node-agent` = `HELPER_B2` |
| `rvw-ana` | both, one empty `HOME` each | second cold build of each: all ten hashes again; `go tool nm` 18,820 / 18,823 symbols, 3 added (`D main..inittask`, `D main.helperBuildMarker`, `T main.init.0`), 0 removed; the `nm -size` deltas of A2.3; `go version -m` identical; the overlay build of `REV_T2` = `HELPER_A2`; the section, file-layout and `.gopclntab` header values in A2.3 |

`guest-agent` from `REV_S2` was `656c6a33…f356` in both of its builds. No container was left afterwards.

## A2.4 What the M5-H2 approver checks for the re-run

1. `REV_T2^ = REV_S2`, and the diff is §2 byte for byte (A2.1).
2. §3 holds unchanged: the diff adds no behaviour.
3. Every binary except node-agent is identical between the pair. node-agent differs only by the
   marker, and both hashes were reproduced cold, twice each (A2.2, A2.3).
4. At W1′ (B.2/C.2 of release A2 and release B2), the signed manifests' `bin/node-agent` values must
   equal `HELPER_A2` and `HELPER_B2`, and `manifest_cmp` must be 0.
   - Those values belong in the W1′ report, not in this document, so this document's
     `audit_evidence_sha256` stays valid.
   - A mismatch stops the run until it is explained and re-audited, with a new dated audit and a new hash.
5. `audit_evidence_sha256` for the re-run is computed as in the first-pair audit's Pending B.2 item 6, over
   this file, taken from the commit that holds it:

   ```sh
   git show <commit>:docs/runbooks/m5-helper-pair-audit-rev-s2.md | sha256sum
   ```

   - The document cannot contain its own value. The value goes in the M5-H2 approval, the transition
     policy and the runbook's G9 row, together with the commit it was taken from.
   - The hash depends only on the file's bytes. Any later commit whose copy of the file is
     byte-identical (for example the merge that adds this file) gives the same value.
   - A merge that changes the file gives a new value, which must be recomputed.
