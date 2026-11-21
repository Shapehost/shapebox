# M5 helper-pair audit (G9)

This document is the helper-pair audit evidence for the M5 installed transition. It is defined in
[m5-lab02-installed-transition.md](m5-lab02-installed-transition.md): see
[B.1](m5-lab02-installed-transition.md#b1-two-source-revisions),
[C](m5-lab02-installed-transition.md#c-helper-pair-audit-no-lab-access) and gap G9.
The approver of **M5-H2** reads it. Its SHA-256, taken over the completed document, is the
transition policy's `audit_evidence_sha256`.

**Status: parts 1 and 2 are complete (part 2 filled by window W1 on 21 November).**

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
