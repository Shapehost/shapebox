# M5 helper-pair audit (G9)

This document is the helper-pair audit evidence for the M5 installed transition. It is defined in
[m5-lab02-installed-transition.md](m5-lab02-installed-transition.md): see
[B.1](m5-lab02-installed-transition.md#b1-two-source-revisions),
[C](m5-lab02-installed-transition.md#c-helper-pair-audit-no-lab-access) and gap G9.
The approver of **M5-H2** reads it. Its SHA-256, taken over the completed document, is the
transition policy's `audit_evidence_sha256`.

**Status: parts 1 and 2 are complete (part 2 filled by window W1 on 21 November).**

**Re-freeze (22 November):** the pair for the re-run is `REV_S2`/`REV_T2`. Its audit is the dated
addendum [REV_S2/REV_T2 pair (2026-11-22)](#rev_s2rev_t2-pair-2026-11-22) at the end of this
document. For M5-H2 of the re-run, its values replace those of §1–§4 and Pending B.2, which stay as
the record of the first pair.

- **Part 1 (merged `870d9ef0`):** the two revisions, their diff, and an unsigned build comparison of
  every release binary on the release target.
- **Part 2 ([Pending B.2](#pending-b2), window W1):** both signed release manifests and archives,
  the normalized supply-chain comparison, and the C.2 verification on lab02. The section keeps
  its heading so that existing links stay valid.

`audit_evidence_sha256` is the SHA-256 of this completed document, taken from the commit that
holds it (item 6). The document cannot contain that value.

## 1. Revisions

| Name | Commit | Role |
| --- | --- | --- |
| `REV_S` | `188b31a03ad5dff4b2e92017af84e300a2f1895c` | source, helper A. Frozen M5 candidate (merge of #505); G12 review APPROVE WITH CONDITIONS (#510) |
| `REV_T` | `da88244332e20f834b4cbbe00158454df8918a09` | target, helper B. The only commit on `REV_S` ([#511](https://github.com/ccycv/agents-cloud/pull/511), review only, not merged before W1) |

Checks a reviewer can repeat:

```text
$ git rev-parse da88244332e20f834b4cbbe00158454df8918a09^
188b31a03ad5dff4b2e92017af84e300a2f1895c
$ git diff --name-only 188b31a03ad5dff4b2e92017af84e300a2f1895c da88244332e20f834b4cbbe00158454df8918a09
cmd/node-agent/build_marker.go
cmd/node-agent/build_marker_test.go
```

Of the two files, only `build_marker.go` is compiled into a release binary. The `_test.go`
file is never part of `go build`.

## 2. `git diff REV_S REV_T`

```diff
diff --git a/cmd/node-agent/build_marker.go b/cmd/node-agent/build_marker.go
new file mode 100644
index 00000000..9d289932
--- /dev/null
+++ b/cmd/node-agent/build_marker.go
@@ -0,0 +1,26 @@
+package main
+
+// M5 G9 helper-pair build marker
+// (docs/runbooks/m5-lab02-installed-transition.md, B.1 and the G9 gap row).
+//
+// release-build compiles with -trimpath -buildvcs=false -ldflags=-buildid= and
+// embeds no version, so two releases of one commit ship byte-identical
+// node-agent binaries. The installed-transition proof needs a target helper
+// (REV_T, helper B) whose bytes differ from the source helper (REV_S, helper
+// A) while behaving identically. This file is the whole difference: it adds
+// no flag, behaviour, log line or wire change.
+//
+// The marker is a package variable, not a constant, so the compiler cannot
+// fold the read below, and the read happens in package initialization, which
+// the runtime runs in every node-agent process before main. The linker
+// therefore keeps the variable and its bytes. A constant, an unreferenced
+// variable or a read on an unreachable path would be dropped as dead code
+// and leave HELPER_B = HELPER_A; build_marker_test.go fails in that case.
+var helperBuildMarker = "agents-cloud m5-g9 helper-pair target marker; parent REV_S 188b31a03ad5dff4b2e92017af84e300a2f1895c"
+
+func init() {
+	// Never true for a release build; the read is what links the marker.
+	if len(helperBuildMarker) == 0 {
+		panic("node-agent: helper build marker missing")
+	}
+}
diff --git a/cmd/node-agent/build_marker_test.go b/cmd/node-agent/build_marker_test.go
new file mode 100644
index 00000000..a8a1cbe7
--- /dev/null
+++ b/cmd/node-agent/build_marker_test.go
@@ -0,0 +1,113 @@
+package main
+
+import (
+	"bytes"
+	"crypto/sha256"
+	"encoding/json"
+	"os"
+	"os/exec"
+	"path/filepath"
+	"runtime"
+	"sort"
+	"strings"
+	"testing"
+)
+
+// TestHelperBuildMarkerIsLinked builds node-agent twice with the release
+// flags and target (internal/releasebuild/build.go): once as is and once with
+// build_marker.go deleted through a build overlay, which is REV_S's package.
+// It fails if the marker is removed, becomes dead code, or changes anything
+// in the binary beyond the marker's own symbols.
+func TestHelperBuildMarkerIsLinked(t *testing.T) {
+	goBin, err := exec.LookPath("go")
+	if err != nil {
+		goBin = filepath.Join(runtime.GOROOT(), "bin", "go")
+	}
+	dir := t.TempDir()
+	src, err := filepath.Abs("build_marker.go")
+	if err != nil {
+		t.Fatal(err)
+	}
+	if _, err := os.Stat(src); err != nil {
+		t.Fatalf("build marker file missing: %v", err)
+	}
+	overlay, err := json.Marshal(map[string]map[string]string{"Replace": {src: ""}})
+	if err != nil {
+		t.Fatal(err)
+	}
+	overlayPath := filepath.Join(dir, "overlay.json")
+	if err := os.WriteFile(overlayPath, overlay, 0o600); err != nil {
+		t.Fatal(err)
+	}
+	env := append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0", "GOFLAGS=", "GOWORK=off", "GOTOOLCHAIN=local")
+	build := func(out string, extra ...string) []byte {
+		t.Helper()
+		args := append([]string{"build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-ldflags=-buildid="}, extra...)
+		args = append(args, "-o", out, ".")
+		c := exec.Command(goBin, args...)
+		c.Env = env
+		if b, err := c.CombinedOutput(); err != nil {
+			t.Fatalf("go %v: %v\n%s", args, err, b)
+		}
+		b, err := os.ReadFile(out)
+		if err != nil {
+			t.Fatal(err)
+		}
+		return b
+	}
+	withPath, withoutPath := filepath.Join(dir, "node-agent-b"), filepath.Join(dir, "node-agent-a")
+	with := build(withPath)
+	without := build(withoutPath, "-overlay="+overlayPath)
+
+	marker := []byte(helperBuildMarker)
+	if !bytes.Contains(with, marker) {
+		t.Fatal("node-agent does not contain the build marker: it was dropped as dead code")
+	}
+	if bytes.Contains(without, marker) {
+		t.Fatal("node-agent without build_marker.go still contains the marker")
+	}
+	if sha256.Sum256(with) == sha256.Sum256(without) {
+		t.Fatal("node-agent is byte-identical with and without the build marker")
+	}
+
+	symbols := func(path string) map[string]bool {
+		t.Helper()
+		c := exec.Command(goBin, "tool", "nm", path)
+		c.Env = env
+		b, err := c.Output()
+		if err != nil {
+			t.Fatalf("go tool nm %s: %v", path, err)
+		}
+		set := map[string]bool{}
+		for _, line := range strings.Split(string(b), "\n") {
+			// "address kind name"; addresses shift with the added bytes, so
+			// compare kind and name only.
+			f := strings.Fields(line)
+			if len(f) < 3 {
+				continue
+			}
+			set[strings.Join(f[1:], " ")] = true
+		}
+		return set
+	}
+	sb, sa := symbols(withPath), symbols(withoutPath)
+	var added, removed []string
+	for s := range sb {
+		if !sa[s] {
+			added = append(added, s)
+		}
+	}
+	for s := range sa {
+		if !sb[s] {
+			removed = append(removed, s)
+		}
+	}
+	sort.Strings(added)
+	sort.Strings(removed)
+	// main had no package initialization before the marker, so it also
+	// gains its init task.
+	wantAdded := []string{"D main..inittask", "D main.helperBuildMarker", "T main.init.0"}
+	if strings.Join(added, "\n") != strings.Join(wantAdded, "\n") || len(removed) != 0 {
+		t.Fatalf("symbol difference is not exactly the build marker:\nadded %q\nremoved %q\nwant added %q, removed none", added, removed, wantAdded)
+	}
+}
```

## 3. Why the marker changes the binary, and nothing else

`release-build` embeds no version (`internal/releasebuild/build.go:231`), so a second
release of `REV_S` would ship the same `node-agent`. `helperBuildMarker` is a package
**variable**, so the compiler cannot fold it. It is read in `main.init.0`, which the
runtime's package initialization (`go:main.inittasks` → `main..inittask`) runs in every
node-agent process before `main`: the service `run`, `helper`, `helper-recovery`, and
every one-shot command. The linker therefore keeps the variable and its bytes.

The read is a length check whose panic branch cannot fire, because the variable's static
value is non-empty and the release flags set no `-X`. The commit adds no flag, command,
log line, metric, file access or wire field.

Each of the following would leave `HELPER_B = HELPER_A`, and
`TestHelperBuildMarkerIsLinked` fails on each:

- a constant;
- an unreferenced variable;
- a read on an unreachable path;
- a deleted file.

See [§4.6](#46-marker-test-and-mutations).

## 4. Unsigned build comparison (lab host, release target)

Neither `REV_S` nor `REV_T` is signed here; signing is B.2's
[fresh-cycle C.1](m3-lab02-fresh-cycle.md#c1-build-the-signed-lab-release-and-mac-vmctl-mac).
`release-build` has no unsigned mode (it requires a signing key), so each `cmd` was built
with the same arguments and environment that `release-build` passes to `go build`:

- arguments: `internal/releasebuild/build.go:231`;
- environment: `goEnvironment`, `build.go:130-140` (it drops every `GO*`/`CGO*` variable and `SOURCE_DATE_EPOCH`, then appends the fixed set at line 139).

Build setup:

- **Host:** the lab host (x86_64), guarded `labci` runner.
- **Container:** `golang:1.27.3`, image `sha256:e519d3b0a5b285e5aa53ab9eef02bc6bbb9cb04608389b743a136a9ce75f0d1e`, `go1.27.3 linux/amd64`, no `--privileged`, no lab02 access.
- **Sources:** `git archive` of each commit, which is the tracked tree only.
- **Run date:** 20 November 2026.

```sh
REL="GOENV=off GOWORK=off GOTOOLCHAIN=local GOOS=linux GOARCH=amd64 CGO_ENABLED=0 SOURCE_DATE_EPOCH=0"
FLAGS="-mod=readonly -trimpath -buildvcs=false -ldflags=-buildid="
for r in s t; do for n in control-plane control-plane-recovery guest-agent node-agent vmctl; do
  (cd $W/$r && env $REL go build $FLAGS -o $W/out/$r/$n ./cmd/$n)
done; done
```

The source trees differ by exactly the two files (`diff -rq`):

```text
Only in /tmp/w/t/cmd/node-agent: build_marker.go
Only in /tmp/w/t/cmd/node-agent: build_marker_test.go
```

### 4.1 Per-binary comparison

| Binary | SHA-256 (`REV_S`) | Size S | SHA-256 (`REV_T`) | Size T | Result |
| --- | --- | ---: | --- | ---: | --- |
| `control-plane` | `bc7b83b4a2fc6769334efb6ece81a563124fbeb7787b18f42c5c325c4304ee77` | 29165914 | `bc7b83b4a2fc6769334efb6ece81a563124fbeb7787b18f42c5c325c4304ee77` | 29165914 | identical |
| `control-plane-recovery` | `fef213c3954bf3959d1e069f2cd4e499317e179dacf629618e68c1f0ba8364fb` | 19980840 | `fef213c3954bf3959d1e069f2cd4e499317e179dacf629618e68c1f0ba8364fb` | 19980840 | identical |
| `guest-agent` | `656c6a33e6c4f8d32b8c7ae075bf440659d4850066487c5fc7839f459fe7f356` | 7685780 | `656c6a33e6c4f8d32b8c7ae075bf440659d4850066487c5fc7839f459fe7f356` | 7685780 | identical |
| `node-agent` | `d9784ab021194f6563b5597d3b3e303368259e714e4482d31ea629a258912a8b` | 29031378 | `b2aab4a4ea0c082f595275adee928d16d6176ebe6c9af66008fadbf181b0f4b9` | 29029844 | **differs** (`cmp -l`: 14,863,284 bytes) |
| `vmctl` | `68c46778c87143c8bafbb88ffc6477931beb5b5f4ea56eba61df21238f8f79d4` | 22218846 | `68c46778c87143c8bafbb88ffc6477931beb5b5f4ea56eba61df21238f8f79d4` | 22218846 | identical |

These are the five binaries `release-build` packages (`internal/releasebuild/build.go:32`).
The packaged `share/` files are not affected, because the source trees differ only under
`cmd/node-agent/`. The B.2 manifest comparison checks them in the archives.

Both node-agents were also rebuilt with an empty `GOCACHE`, and both reproduced their hash
exactly:

- `cold_rebuild_s`: `d9784ab0…`
- `cold_rebuild_t`: `b2aab4a4…`

The large `cmp -l` count is expected. Three new symbols move every later address in
`.text`, `.rodata` and `.data`, and the zlib-compressed DWARF sections compress
differently. The compressed DWARF is also why the new binary is 1,534 bytes *smaller*.
Sections 4.2–4.5 show that the difference is the marker and nothing else.

### 4.2 node-agent symbols (`go tool nm`)

Comparing kind and name, with addresses ignored: 18,768 symbols in S and 18,771 in T. Three
were added and none removed:

```text
> D main..inittask
> D main.helperBuildMarker
> T main.init.0
```

Comparing name, kind and **size** (`go tool nm -size`), every symbol is equal except:

```text
< go:main.inittasks	D	1376
> go:main.inittasks	D	1384      (+8: one more init task pointer)
> main..inittask	D	16
> main.helperBuildMarker	D	16  (the string header; the 99 bytes are in .rodata)
> main.init.0	T	57
< runtime.gcdata	r	1590
> runtime.gcdata	r	1591       (+1: pointer bitmap for the new .data word)
```

No existing function or data symbol changed size.

### 4.3 node-agent code (normalized `go tool objdump`)

Both binaries were disassembled in full: 2,215,348 lines for S and 2,215,366 for T.
Before comparing, the following were replaced by `X`:

- addresses and encodings;
- hex immediates;
- symbolized or IP-relative operands, which only move with the layout.

The whole difference is the new function:

```text
> TEXT main.init.0(SB) github.com/ccycv/agents-cloud/cmd/node-agent/build_marker.go
>   build_marker.go:21	CMPQ SP, X(R14)
>   build_marker.go:21	JBE X
>   build_marker.go:21	PUSHQ BP
>   build_marker.go:21	MOVQ SP, BP
>   build_marker.go:21	SUBQ $X, SP
>   build_marker.go:23	CMPQ X, $X
>   build_marker.go:23	JE X
>   build_marker.go:26	ADDQ $X, SP
>   build_marker.go:26	POPQ BP
>   build_marker.go:26	RET
>   build_marker.go:24	LEAQ X, AX
>   build_marker.go:24	LEAQ X, BX
>   build_marker.go:24	CALL X
>   build_marker.go:24	NOPL
>   build_marker.go:21	CALL X
>   build_marker.go:21	JMP X
```

Un-normalized, line 23 is `CMPQ main.helperBuildMarker+8(SB), $0x0`, the length read that
links the marker, and line 24 calls `runtime.gopanic`.

### 4.4 node-agent sections and strings

| ELF section | Size S | Size T | Δ |
| --- | ---: | ---: | ---: |
| `.text` | 10703793 | 10703857 | +64 (57-byte `main.init.0`, function alignment) |
| `.rodata` | 678201 | 678361 | +160 (marker 99 B + panic text 39 B, plus padding) |
| `.gopclntab` | 7949108 | 7949292 | +184 (function `main.init.0`, file `build_marker.go`) |
| `.noptrdata` | 405249 | 405313 | +64 (includes the +8 `go:main.inittasks` entry; the rest is layout padding, since no symbol here changed size other than those in §4.2) |
| `.data` | 109586 | 109618 | +32 (`main.helperBuildMarker`, `main..inittask`) |
| `.go.type`, `.go.func`, `.go.buildinfo`, `.go.fipsinfo`, `.go.module`, `.bss`, `.noptrbss`, `.debug_abbrev`, `.debug_gdb_scripts` | | | 0 |
| `.debug_line`, `.debug_frame`, `.debug_info`, `.debug_loclists`, `.debug_rnglists`, `.debug_addr` (compressed) | | | +127, −22, −1686, +5, −25, −55 |

Printable strings (`strings -n 6`) were compared per section:

- **`.rodata`:** T contains the marker text `agents-cloud m5-g9 helper-pair target marker; parent REV_S 188b31a03ad5dff4b2e92017af84e300a2f1895c` exactly once, and the panic text `node-agent: helper build marker missing` exactly once. The other `.rodata` string lines that differ are runs of string data that the linker packs back to back. Inserting the two texts splits some runs differently, and none of those lines is new text.
- **`.gopclntab`:** only `github.com/ccycv/agents-cloud/cmd/node-agent/build_marker.go` and `main.init.0` were added.
- **`.typelink`, `.itablink`, `.noptrdata`, `.data`, `.go.buildinfo`, `.go.fipsinfo`:** no difference.

`go version -m` (embedded build info: module, dependencies, build settings) is identical
for the two node-agents.

### 4.5 Overlay equivalence

The REV_T tree was built with `go build -overlay` mapping `cmd/node-agent/build_marker.go`
to deleted. The result is byte-identical to REV_S's node-agent, `d9784ab0…`. This is the
build that `TestHelperBuildMarkerIsLinked` uses as "helper A", so the test compares
exactly the REV_S/REV_T pair.

### 4.6 Marker test and mutations

`go test -count=1 -run TestHelperBuildMarkerIsLinked ./cmd/node-agent/` on REV_T passes in
about 1 s with a warm build cache. The whole `./cmd/node-agent` package passes, and
`gofmt -l` and `go vet` are clean. Each mutation was applied to `build_marker.go` on its own,
and each makes the test fail:

| Mutation | Test result |
| --- | --- |
| `init` removed | FAIL: marker dropped as dead code |
| `var` → `const` | FAIL: marker dropped as dead code |
| unreachable read (`if false && len(…) == 0`) | FAIL: marker dropped as dead code |
| file deleted | FAIL: build of the test (undefined `helperBuildMarker`) |

### 4.7 Scripts

The comparison was produced by two scripts, run in the container on `git archive` tarballs
of both commits. `/src` is the runner's copy, and `$W` is `/tmp/w`. The analysis rebuilds
node-agent with the same commands.

```sh
# analysis (node-agent; s = REV_S, t = REV_T)
for r in s t; do size -A -d $W/out/$r | awk "NF==3 && \$1 ~ /^\./ {print \$1, \$2}" > $W/sec.$r; done
for r in s t; do go tool nm -size $W/out/$r | sed -E "s/^ *[0-9a-f]+ +([0-9]+) (.) (.*)$/\3\t\2\t\1/" | sort > $W/nsz.$r; done
diff $W/nsz.s $W/nsz.t
for r in s t; do go tool objdump $W/out/$r | sed -E "s/^([^\t]*)\t+0x[0-9a-f]+\t+[0-9a-f]+\t+/\1\t/; s/0x[0-9a-f]+/X/g; s/\t+$//; /^TEXT /!{s/[^ ,\t]+\(SB\)/X/g; s/X\(IP\)/X/g}" > $W/dis.$r; done
diff $W/dis.s $W/dis.t
printf "{\"Replace\":{\"%s\":\"\"}}" $W/t/cmd/node-agent/build_marker.go > $W/ov.json
(cd $W/t && env $REL go build $FLAGS -overlay=$W/ov.json -o $W/out/ov-node-agent ./cmd/node-agent)
cmp $W/out/ov-node-agent $W/out/s/node-agent
```

### 4.8 Independent reproduction (G9 review)

The G9 review rebuilt both revisions separately on the lab host (`golang:1.27.3`, `go1.27.3 linux/amd64`, guarded `labci` runner, no `--privileged`, no lab02 access):

- **Sources.** The `REV_T` tree, and the `REV_S` tree derived from it by removing the two G9 files. The file-content digest (`find . -type f | sort | xargs sha256sum | sha256sum`) of each tree equals the digest of the commit's `git archive` on the Mac: `6905ec11…d041` (`REV_S`) and `1cb6c154…f230` (`REV_T`).
- **Environment.** Unlike §4's `env $REL`, which keeps the image's `GOPATH` and `GOTOOLCHAIN`, each `go build` ran under `env -i`, which passes no `GO*`/`CGO*` variable other than the fixed set that `goEnvironment` appends. Two additions: `GOMODCACHE=/go/pkg/mod`, so modules come from the shared module cache (they are verified by `go.sum`, and `-trimpath` removes their path), and an empty build cache per tree (`XDG_CACHE_HOME` pointing at a new directory; each finished with 2,688 entries).
- **Result.** All five hashes and sizes in §4.1 reproduced exactly, including `node-agent` `d9784ab0…8a8b` (`REV_S`) and `b2aab4a4…f4b9` (`REV_T`). The `cmp -l` count, the symbol differences (§4.2), the section sizes (§4.4), the identical `go version -m`, the marker count in `.rodata` and the overlay equivalence (§4.5) also reproduced.
- **Code, with stricter normalization than §4.3.** Function names on `CALL` and jump targets were kept, and only data operands, hex values and `+N(SB)` offsets were normalized. Apart from the new `main.init.0`, every function has the same number of instructions in both binaries. The normalized code differs only in 20 hunks in two assembly files (`expand_amd64.s`, `chacha20poly1305_amd64.s`). There, the same instruction's absolute data operand is printed as a symbol in one binary and as a raw address in the other, depending on where the layout puts that address. The multiset of direct `CALL` targets differs only by the two calls in `main.init.0` (`runtime.gopanic` and `runtime.morestack_noctxt.abi0`, +1 each).
- **Test.** `TestHelperBuildMarkerIsLinked` passed:
  - with a cold build cache: 20 s wall, 10 s in the test, 16 CPUs;
  - with a warm cache: about 1.6 s;
  - with `GOFLAGS=-race`, `-cover` and `-trimpath`, and with `GOAMD64=v3`;
  - with no `go` on `PATH`.

  It failed on each §4.6 mutation, and also on three more: a blank-identifier read (`var _ = helperBuildMarker`), an empty marker (the test binary panics in `init`), and an extra symbol. It does not see a change *inside* `main.init.0` that keeps the same symbols, such as an added assignment to another package variable. That limit is acceptable, because such a change is part of the two-file diff the approver reads (§2), and it shows in the disassembly (§4.3).

## 5. What the M5-H2 approver checks

1. `REV_T^ = REV_S`, and the diff is the two files in [§2](#2-git-diff-rev_s-rev_t).
2. The diff adds no behaviour ([§3](#3-why-the-marker-changes-the-binary-and-nothing-else)).
3. Every binary except node-agent is identical, and node-agent differs only by the marker
   ([§4](#4-unsigned-build-comparison-lab-host-release-target)).
4. After B.2, both signed manifests and the comparison: `manifest_cmp=0`, and `HELPER_A`
   and `HELPER_B` equal the signed manifests' `bin/node-agent` hashes
   ([Pending B.2](#pending-b2)).
5. `audit_evidence_sha256` is the SHA-256 of this document as completed in part 2.

This pair proves the transition protocol and lifecycle. It does not prove that a
behavioural helper change is RAM-compatible ([B.1](m5-lab02-installed-transition.md#b1-two-source-revisions)).

## Pending B.2

Filled by window W1 on 21 November 2026 from its own run outputs. The full run, including every
payload hash and send, is in the [W1 resume report](../reports/m5-lab02-w1-resume-2026-11-21.md). The
first W1 attempt is in the [W1 report](../reports/m5-lab02-w1-2026-11-21.md).

1. **Release A and release B, signed** ([B.2](m5-lab02-installed-transition.md#b2-build-deliver-and-verify-both-releases), fresh-cycle C.1 twice). Values:
   - `VER_A = v0.0.0-lab+m5.188b31a0` and `VER_B = v0.0.0-lab+m5.da882443`;
   - for each release: archive, manifest, signature, companion and public-key SHA-256s, plus each disposable key's ID.

   | Release | Archive SHA-256 | Manifest SHA-256 | Signature SHA-256 | Companion SHA-256 | Public key SHA-256 / key ID |
   | --- | --- | --- | --- | --- | --- |
   | A (`REV_S`) | `8880aa692c52094d3a00a239fe46f47a4a4acb48055ee9f2e25849d394465398` | `117e9b5ea535f3c03516d5bfd6beb8fe1f6faad3b453a4c7c26727ca9488b8f0` | `19bbdc43f07b98a808a93462fd885d25e1cb9b121d180b0aa30d9a96ff7d6a5f` | `68c46778c87143c8bafbb88ffc6477931beb5b5f4ea56eba61df21238f8f79d4` | `049085869eb395269fd322fd83bf0af5484c5b68a966643bc4ebb76dc0ed468a` / `8712ed272aaefef4118fe81b4006dfcb08576aa3e5c6730b85d4477d9bccd1e5` |
   | B (`REV_T`) | `d59fe9421dd781b7001a07330db44935648b8c343b2641a1a27bf99844a9c012` | `d61c28e9ceccbd74bd4a90315c300c6f0cab1f46df91307a20f183843cd66a71` | `14fe323fe8a9f021f248f52b9259815956c4e44dbd2ac17dcea46432516fd637` | `68c46778c87143c8bafbb88ffc6477931beb5b5f4ea56eba61df21238f8f79d4` | `58bb2b9460ebfcb0539fefb326e4037dd05dcd98980c238199105215c4e057b0` / `bd729eb1a07b8fec762c35ea013ae99337787ed9d466e1825be7a60f7a773560` |

   Both builds ran on the Mac in `golang:1.27.3` (`sha256:e519d3b0a5b285e5aa53ab9eef02bc6bbb9cb04608389b743a136a9ce75f0d1e`,
   the image of §4), each with its own disposable key inside a `--network none` container. Each release was
   built twice, byte-identical. The companion is the same for both, because `bin/vmctl` is identical. Archive
   sizes: A 53,017,857 bytes, B 53,014,754 bytes.

2. **Both signed manifests, verbatim**:

   `agents-cloud-v0.0.0-lab+m5.188b31a0-linux-amd64.manifest.json`:

   ```json
   {"format":1,"product":"agents-cloud","version":"v0.0.0-lab+m5.188b31a0","source_commit":"188b31a03ad5dff4b2e92017af84e300a2f1895c","go_version":"go1.27.3","os":"linux","arch":"amd64","key_id":"8712ed272aaefef4118fe81b4006dfcb08576aa3e5c6730b85d4477d9bccd1e5","archive":{"name":"agents-cloud-v0.0.0-lab+m5.188b31a0-linux-amd64.tar.gz","size":53017857,"sha256":"8880aa692c52094d3a00a239fe46f47a4a4acb48055ee9f2e25849d394465398"},"files":[{"path":"THIRD_PARTY_NOTICES","size":54315,"sha256":"52421625fafb50815fd80960576a8a7a6da0b0ef43cc55739319244e019911f1","mode":420},{"path":"bin/control-plane","size":29165914,"sha256":"bc7b83b4a2fc6769334efb6ece81a563124fbeb7787b18f42c5c325c4304ee77","mode":493},{"path":"bin/control-plane-recovery","size":19980840,"sha256":"fef213c3954bf3959d1e069f2cd4e499317e179dacf629618e68c1f0ba8364fb","mode":493},{"path":"bin/guest-agent","size":7685780,"sha256":"656c6a33e6c4f8d32b8c7ae075bf440659d4850066487c5fc7839f459fe7f356","mode":493},{"path":"bin/node-agent","size":29031378,"sha256":"d9784ab021194f6563b5597d3b3e303368259e714e4482d31ea629a258912a8b","mode":493},{"path":"bin/vmctl","size":22218846,"sha256":"68c46778c87143c8bafbb88ffc6477931beb5b5f4ea56eba61df21238f8f79d4","mode":493},{"path":"sbom/control-plane-recovery.spdx.json","size":23500,"sha256":"f50232978c19a0c10dfe7d71fbf05a9454169c7b30956951d4c0a61551c80862","mode":420},{"path":"sbom/control-plane.spdx.json","size":59835,"sha256":"1c655082098f8cc7ca2226f68843f083d0436d48181233b55f4edf63dac82017","mode":420},{"path":"sbom/guest-agent.spdx.json","size":3486,"sha256":"826b4279b133aaf0a6fbb6d6c6438d05ca501c464f3c358f4c43272c0d41a127","mode":420},{"path":"sbom/node-agent.spdx.json","size":22230,"sha256":"66c5ac6eeb0789012d9c2014c577d78a725ff71a80c67ca52bf97088e65ce7e3","mode":420},{"path":"sbom/vmctl.spdx.json","size":24040,"sha256":"c40a7bd164db8ed0e9072135b6b3d8c2af2436a64ad563a84dd17940c27b2cf1","mode":420},{"path":"share/systemd/agents-cloud-control-plane.service","size":2802,"sha256":"6178afe76a9017ea54b966648e57d1e02f9507173e3bfa128251def59ae8f696","mode":420},{"path":"share/sysusers.d/agents-cloud-control-plane.conf","size":648,"sha256":"648519acd4569dcfde2e61e528a42a86dcc79a403ded6265831bd3467e33663d","mode":420}]}
   ```

   `agents-cloud-v0.0.0-lab+m5.da882443-linux-amd64.manifest.json`:

   ```json
   {"format":1,"product":"agents-cloud","version":"v0.0.0-lab+m5.da882443","source_commit":"da88244332e20f834b4cbbe00158454df8918a09","go_version":"go1.27.3","os":"linux","arch":"amd64","key_id":"bd729eb1a07b8fec762c35ea013ae99337787ed9d466e1825be7a60f7a773560","archive":{"name":"agents-cloud-v0.0.0-lab+m5.da882443-linux-amd64.tar.gz","size":53014754,"sha256":"d59fe9421dd781b7001a07330db44935648b8c343b2641a1a27bf99844a9c012"},"files":[{"path":"THIRD_PARTY_NOTICES","size":54315,"sha256":"1535db15d67fc636e8bfa1f3458cdad6251107f192501195db55fcb232fc3931","mode":420},{"path":"bin/control-plane","size":29165914,"sha256":"bc7b83b4a2fc6769334efb6ece81a563124fbeb7787b18f42c5c325c4304ee77","mode":493},{"path":"bin/control-plane-recovery","size":19980840,"sha256":"fef213c3954bf3959d1e069f2cd4e499317e179dacf629618e68c1f0ba8364fb","mode":493},{"path":"bin/guest-agent","size":7685780,"sha256":"656c6a33e6c4f8d32b8c7ae075bf440659d4850066487c5fc7839f459fe7f356","mode":493},{"path":"bin/node-agent","size":29029844,"sha256":"b2aab4a4ea0c082f595275adee928d16d6176ebe6c9af66008fadbf181b0f4b9","mode":493},{"path":"bin/vmctl","size":22218846,"sha256":"68c46778c87143c8bafbb88ffc6477931beb5b5f4ea56eba61df21238f8f79d4","mode":493},{"path":"sbom/control-plane-recovery.spdx.json","size":23500,"sha256":"6beeb5d3785d73763f8f41e5aa5d9f8e449cbf9aea41324658bb5435ef5416e9","mode":420},{"path":"sbom/control-plane.spdx.json","size":59835,"sha256":"7d865b9a1143002702ac8cdf40caf12d80dd15ff4751627aafc5c6065f63a99c","mode":420},{"path":"sbom/guest-agent.spdx.json","size":3486,"sha256":"24c8654d81fc90149a651d08febb547d5db8609950cd9fac7c72fa205c5a0c20","mode":420},{"path":"sbom/node-agent.spdx.json","size":22230,"sha256":"e0e63557be5c1c24f948ddf437a4ffb4f748790ac62848f38e76e85fb0375e80","mode":420},{"path":"sbom/vmctl.spdx.json","size":24040,"sha256":"4941fb0becc277b39a15d9877971c82805594361240d29e2bbea5baae1c07d73","mode":420},{"path":"share/systemd/agents-cloud-control-plane.service","size":2802,"sha256":"6178afe76a9017ea54b966648e57d1e02f9507173e3bfa128251def59ae8f696","mode":420},{"path":"share/sysusers.d/agents-cloud-control-plane.conf","size":648,"sha256":"648519acd4569dcfde2e61e528a42a86dcc79a403ded6265831bd3467e33663d","mode":420}]}
   ```

3. **The normalized supply-chain comparison**: the full `manifest-cmp.txt` output of the pinned
   `scripts/lab/m5_manifest_compare.py` (G11a), run as B.2 lists it. The file is byte-equal to the
   listing W1 ran on 21 November (SHA-256 `ae2a82ed9deda17d38ba6435fb033620a7b20a662c12d0eabebe6d03cc9fb65a`);
   its pin row in the runbook's pins table holds that value. The checked-out file hashed to that pin
   before the run. Result: `manifest_cmp=0`, and the output file's SHA-256 is
   `d2edcbef051f3309c5c68c8f04bd0d95a5f0f81155fe92c369418627dbca13ae`, byte-equal to the first W1
   attempt's run of the listing:

   ```text
   differs ['THIRD_PARTY_NOTICES', 'bin/node-agent', 'sbom/control-plane-recovery.spdx.json', 'sbom/control-plane.spdx.json', 'sbom/guest-agent.spdx.json', 'sbom/node-agent.spdx.json', 'sbom/vmctl.spdx.json']
   THIRD_PARTY_NOTICES normalized_equal
   sbom/control-plane-recovery.spdx.json normalized_equal
   sbom/control-plane.spdx.json normalized_equal
   sbom/guest-agent.spdx.json normalized_equal
   sbom/node-agent.spdx.json normalized_equal
   sbom/vmctl.spdx.json normalized_equal
   helper_a d9784ab021194f6563b5597d3b3e303368259e714e4482d31ea629a258912a8b
   helper_b b2aab4a4ea0c082f595275adee928d16d6176ebe6c9af66008fadbf181b0f4b9
   ```

   Every pass condition holds:
   - `manifest_cmp=0`;
   - `differs` lists exactly `THIRD_PARTY_NOTICES`, `bin/node-agent` and the five `sbom/*.spdx.json`;
   - each supply-chain file is `normalized_equal`.

4. **`HELPER_A` and `HELPER_B`**:
   - `HELPER_A` = `d9784ab021194f6563b5597d3b3e303368259e714e4482d31ea629a258912a8b` (29,031,378 bytes);
   - `HELPER_B` = `b2aab4a4ea0c082f595275adee928d16d6176ebe6c9af66008fadbf181b0f4b9` (29,029,844 bytes).

   Both are equal to §4.1. So are the other four binaries, in hash and size:
   - `control-plane` `bc7b83b4…`;
   - `control-plane-recovery` `fef213c3…`;
   - `guest-agent` `656c6a33…`;
   - `vmctl` `68c46778…`.

   The C.1 builder (an arm64 Mac container cross-compiling to linux/amd64) therefore produced the same
   binaries as the lab-host build of §4. There is no difference to explain.

5. **C.2 verification** of both releases on lab02, by the M5 payload `scripts/lab/m5_lab02/release-verify.sh`
   (G11a, SHA-256 `b85adbe6156211c7528eafbb84ec500e853a307e7e7fd2ee0225a0ef74f5bc16`, equal to its pin) with
   `VER_A` and `VER_B`.

   Each release was staged by the fresh-cycle `release-stage.sh` (`8460c6d7…`). The six files were uploaded,
   and the payload was sent once. Lab02 boot was `d7a1d856-0f6c-4926-9782-064907e41b68`.

   | Release | Extracted directory | Verify receipt SHA-256 / result | Extract receipt SHA-256 |
   | --- | --- | --- | --- |
   | A | `/opt/agents-cloud-lab/release-m3-188b31a0-20261121/extracted` | `cbcbf8d40ff47405846e51de095918779c6f3f966c761ba49dbd76abae34867c` / `verify 188b31a03ad5dff4b2e92017af84e300a2f1895c 8880aa692c52094d3a00a239fe46f47a4a4acb48055ee9f2e25849d394465398` | `cf7204f5a296295c864b667f1d8d9728b8f63fefc87abc987ef9ecaf3127ba2f` |
   | B | `/opt/agents-cloud-lab/release-m3-da882443-20261121/extracted` | `52c4a28c38c088c936c25c75c14cfc0b69ade4d6295718653204f5b7c60a3bcc` / `verify da88244332e20f834b4cbbe00158454df8918a09 d59fe9421dd781b7001a07330db44935648b8c343b2641a1a27bf99844a9c012` | `665bf287a58a6aa52e826c74a2a056e91e98926c0c7173f76e408221778c7916` |

   For each release the run showed, in order:
   - all six `sha256sum -c` lines `OK`;
   - `openssl_package_files_unmodified`;
   - the bootstrap receipt `verified: true`, `executed: false` for companion `68c46778…`;
   - `refused_as_expected v0.0.0-lab+other`, and `refused_as_expected v0.0.0-lab+m3.<REV8>` (the other
     profile tag);
   - the companion's `release verify` and `release extract`;
   - `release_verified_and_extracted`, exit 0.

   The extracted `bin/*` and `share/*` hashes equal the signed manifest's values:
   - `bin/node-agent` is `HELPER_A` in A and `HELPER_B` in B;
   - every other extracted file is identical between A and B.

   Each lab02 verify receipt is byte-equal to the receipt of W1's Mac `vmctl release verify` of the same
   release (A `cbcbf8d4…`, B `52c4a28c…`).

6. **`audit_evidence_sha256`**: the SHA-256 of this document once items 1–5 are filled in and committed, taken from the commit rather than a working copy: `git show <commit>:docs/runbooks/m5-helper-pair-audit.md | sha256sum`. A document cannot contain its own hash, so the value is recorded outside this file: in the M5-H2 approval, in the transition policy, and in the runbook's G9 row. The approver names the commit of this file that the hash covers.

## REV_S2/REV_T2 pair (2026-11-22)

This is the G9 audit for the re-freeze: step 4 of the runbook's
[re-freeze revision](m5-lab02-installed-transition.md#re-freeze-revision-22-november-rev_s2-after-the-f4-product-fix).
The marker files are reused byte for byte, and every hash is new. Sections 1–4 above describe the
first pair (`REV_S`/`REV_T`) and are not edited. Where this addendum and those sections disagree, this
addendum wins for the re-run. Sections 2 and 3 apply to the new pair unchanged, because the diff is the
same (A2.1).

### A2.1 Revisions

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

The two blobs are the ones in §2 (`index 00000000..9d289932` and `..a8a1cbe7`), so
`git diff REV_S2 REV_T2` is §2 byte for byte. As before, only `build_marker.go` is compiled into a release
binary. The marker text still says `parent REV_S 188b31a0…`. That is deliberate: the re-freeze reuses the
file unchanged, and the text only has to be bytes that differ. Its meaning plays no part in the proof.

### A2.2 Cold reproduction (lab host, release target)

- **Host:** the lab host (x86_64). Guards: the lab gate read `open` before each run, 182 GiB were free,
  at most two runs were concurrent, and no other container was touched.
- **Image:** `golang:1.27.3`, `sha256:e519d3b0a5b285e5aa53ab9eef02bc6bbb9cb04608389b743a136a9ce75f0d1e`
  (the image of §4), `go version go1.27.3 linux/amd64`.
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
  - Unlike §4.8, the module cache was not shared. Modules were downloaded into the empty `HOME` from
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

### A2.3 The difference is the marker and nothing else

The analysis ran in one more fresh container (`ac-revt2-analysis`, 12:39:30). It received
`git archive --prefix=s/ REV_S2` and `git archive --prefix=t/ REV_T2` concatenated, and built both trees
cold with an empty `HOME` per tree. Two follow-up containers (`ac-revt2-extra` 12:41:12 and
`ac-revt2-rodata` 12:42:15) rebuilt node-agent for both trees the same way to run the section checks.
Every rebuild gave `HELPER_A2` and `HELPER_B2`. The method is §4.2–§4.5 and §4.7, plus §4.8's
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

  Every other section is unchanged. The compressed DWARF compresses differently this time, so
  `HELPER_B2` is 458 bytes *larger*, where `HELPER_B` was 1,534 bytes smaller.
- **`.gopclntab`:** the only new strings are `github.com/ccycv/agents-cloud/cmd/node-agent/build_marker.go`
  and `main.init.0`, plus one 6-byte non-text run that changed by a prefix byte (`.U)<*>` →
  `0U)<*>`). The `+192` (against `+184`) is therefore table layout and padding, not new content.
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

### A2.4 What the M5-H2 approver checks for the re-run

1. `REV_T2^ = REV_S2`, and the diff is §2 byte for byte (A2.1).
2. §3 holds unchanged: the diff adds no behaviour.
3. Every binary except node-agent is identical between the pair. node-agent differs only by the
   marker, and both hashes were reproduced cold, twice each (A2.2, A2.3).
4. At W1′ (B.2/C.2 of release A2 and release B2), the signed manifests' `bin/node-agent` values must
   equal `HELPER_A2` and `HELPER_B2`, and `manifest_cmp` must be 0.
   - Those values belong in the W1′ report, not in this document, so this addendum's
     `audit_evidence_sha256` stays valid.
   - A mismatch stops the run until it is explained and re-audited, with a new addendum and a new hash.
5. `audit_evidence_sha256` for the re-run is computed as in Pending B.2 item 6, over this file with this
   addendum, taken from the commit that holds it:

   ```sh
   git show <commit>:docs/runbooks/m5-helper-pair-audit.md | sha256sum
   ```

   - The document cannot contain its own value. The value goes in the M5-H2 approval, the transition
     policy and the runbook's G9 row, together with the commit it was taken from.
   - The hash depends only on the file's bytes. Any later commit whose copy of the file is
     byte-identical (for example the merge of this addendum) gives the same value.
   - A merge that changes the file gives a new value, which must be recomputed.
