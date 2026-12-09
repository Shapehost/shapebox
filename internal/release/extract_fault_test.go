package release

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// REL-10: extraction under injected filesystem faults. Every fault before publication
// must leave nothing at the destination and no staging directory, report a typed
// *ExtractError that wraps the injected errno, and leave the call retryable.

var faultWant = Expectation{Version: "v1.2.3", OS: "linux", Arch: "amd64"}

// faultRelease has nested directories and a file large enough for several writes of
// extract's 32 KiB copy buffer.
func faultRelease(t *testing.T) (fixture, map[string][]byte) {
	t.Helper()
	big := bytes.Repeat([]byte("node agent payload\n"), 6000) // 114000 bytes, four writes
	f := multiFileFixture(t, []releaseFile{{"bin/node-agent", 0755, big}, {"bin/shapebox", 0755, []byte("shapebox\n")}, {"share/x/notes.txt", 0644, []byte("notes\n")}})
	files := map[string][]byte{}
	for _, e := range format4Files(t, "v1.2.3", []releaseFile{{"bin/node-agent", 0755, big}, {"bin/shapebox", 0755, []byte("shapebox\n")}, {"share/x/notes.txt", 0644, []byte("notes\n")}}) {
		files[e.path] = e.data
	}
	return f, files
}

func setFault(t *testing.T, fn func(op, name string) error) {
	t.Helper()
	extractFault = fn
	t.Cleanup(func() { extractFault = nil })
}

// faultOps maps every seam step to the errno a real filesystem would return there.
var faultOps = map[string]unix.Errno{
	"stage": unix.ENOSPC, "mkdir": unix.ENOSPC, "create": unix.ENOSPC, "write": unix.ENOSPC,
	"chmod": unix.EPERM, "sync": unix.EIO, "dirsync": unix.EIO, "stagesync": unix.EIO,
	"rename": unix.EXDEV, "parentsync": unix.EIO,
}

func countOps(t *testing.T, f fixture) map[string]int {
	t.Helper()
	counts := map[string]int{}
	setFault(t, func(op, _ string) error { counts[op]++; return nil })
	dest := filepath.Join(protectedTestParent(t), "release")
	if _, e := Extract(context.Background(), f.mp, f.sp, f.ap, f.pub, faultWant, dest); e != nil {
		t.Fatal("clean extract", e)
	}
	extractFault = nil
	return counts
}

func assertNothingPublished(t *testing.T, parent string) {
	t.Helper()
	entries, e := os.ReadDir(parent)
	if e != nil || len(entries) != 0 {
		t.Fatalf("fault left entries in the parent: %v %v", entries, e)
	}
}

func assertTree(t *testing.T, dest string, files map[string][]byte) {
	t.Helper()
	n := 0
	e := filepath.WalkDir(dest, func(p string, d os.DirEntry, e error) error {
		if e != nil || d.IsDir() {
			return e
		}
		rel, _ := filepath.Rel(dest, p)
		b, e := os.ReadFile(p)
		if e != nil || !bytes.Equal(b, files[rel]) {
			return fmt.Errorf("%s differs: %v", rel, e)
		}
		n++
		return nil
	})
	if e != nil || n != len(files) {
		t.Fatalf("published tree: %d files, %v", n, e)
	}
}

func TestExtractFaultAtEveryStepPublishesNothingAndRetries(t *testing.T) {
	f, files := faultRelease(t)
	counts := countOps(t, f)
	for op := range faultOps {
		if counts[op] == 0 {
			t.Fatalf("seam step %s never ran; counts %v", op, counts)
		}
	}
	// bin, sbom, share and share/x; three files, two SBOMs and three licence files.
	if counts["write"] < 6 || counts["mkdir"] != 4 || counts["create"] != 8 {
		t.Fatalf("fixture does not exercise multiple writes and directories: %v", counts)
	}
	for op, errno := range faultOps {
		for k := 1; k <= counts[op]; k++ {
			t.Run(fmt.Sprintf("%s_%d", op, k), func(t *testing.T) {
				parent := protectedTestParent(t)
				dest := filepath.Join(parent, "release")
				seen := 0
				setFault(t, func(o, _ string) error {
					if o == op {
						seen++
						if seen == k {
							return errno
						}
					}
					return nil
				})
				_, e := Extract(context.Background(), f.mp, f.sp, f.ap, f.pub, faultWant, dest)
				var xe *ExtractError
				if !errors.As(e, &xe) || xe.Op != op || xe.Published || !errors.Is(e, errno) {
					t.Fatalf("fault %s#%d: got %v", op, k, e)
				}
				assertNothingPublished(t, parent)
				extractFault = nil
				if _, e = Extract(context.Background(), f.mp, f.sp, f.ap, f.pub, faultWant, dest); e != nil {
					t.Fatal("retry after fault", e)
				}
				assertTree(t, dest, files)
			})
		}
	}
}

// A parent fsync failure after the rename moves the tree back, so it too is
// retryable. Only if that move back fails is the complete tree left published.
func TestExtractParentSyncFailureUnpublishes(t *testing.T) {
	f, files := faultRelease(t)
	parent := protectedTestParent(t)
	dest := filepath.Join(parent, "release")
	setFault(t, func(op, _ string) error {
		if op == "parentsync" || op == "unpublish" {
			return unix.EIO
		}
		return nil
	})
	_, e := Extract(context.Background(), f.mp, f.sp, f.ap, f.pub, faultWant, dest)
	var xe *ExtractError
	if !errors.As(e, &xe) || xe.Op != "parentsync" || !xe.Published || !strings.Contains(e.Error(), "complete tree left") {
		t.Fatal("unrecoverable parent fsync", e)
	}
	assertTree(t, dest, files)
	if entries, _ := os.ReadDir(parent); len(entries) != 1 {
		t.Fatal("staging left beside the published tree", entries)
	}
}

func signRaw(t *testing.T, f fixture, m Manifest) {
	t.Helper()
	b, e := json.Marshal(m)
	if e != nil {
		t.Fatal(e)
	}
	b = append(b, '\n')
	if e = os.WriteFile(f.mp, b, 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(f.sp, ed25519.Sign(f.key, append([]byte(domain), b...)), 0600); e != nil {
		t.Fatal(e)
	}
}

// Size bounds are enforced on the signed manifest before any staging, and a member
// larger than its signed entry is refused before its bytes are trusted.
func TestExtractSizeCapsPublishNothing(t *testing.T) {
	agent := func(m Manifest) int {
		for i, e := range m.Files {
			if e.Path == "bin/node-agent" {
				return i
			}
		}
		t.Fatal("fixture has no bin/node-agent")
		return -1
	}
	cases := map[string]func(f fixture) Manifest{
		"member_over_max": func(f fixture) Manifest {
			m := f.m
			m.Files = append([]Entry(nil), f.m.Files...)
			m.Files[agent(m)].Size = MaxFileBytes + 1
			return m
		},
		// Five more files at the per-file bound, every other format-4 rule kept.
		"total_over_cap": func(f fixture) Manifest {
			m := f.m
			m.Files = append([]Entry(nil), f.m.Files...)
			for i := 0; i < 5; i++ {
				m.Files = append(m.Files, Entry{Path: fmt.Sprintf("share/f%d", i), Size: MaxFileBytes, SHA256: strings.Repeat("0", 64), Mode: 0644})
			}
			sort.Slice(m.Files, func(i, j int) bool { return m.Files[i].Path < m.Files[j].Path })
			return m
		},
		"member_larger_than_signed": func(f fixture) Manifest {
			m := f.m
			m.Files = append([]Entry(nil), f.m.Files...)
			m.Files[agent(m)].Size--
			return m
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f, files := faultRelease(t)
			staged := 0
			setFault(t, func(op, _ string) error {
				if op == "stage" {
					staged++
				}
				return nil
			})
			signRaw(t, f, mutate(f))
			parent := protectedTestParent(t)
			dest := filepath.Join(parent, "release")
			if _, e := Extract(context.Background(), f.mp, f.sp, f.ap, f.pub, faultWant, dest); !errors.Is(e, ErrInvalid) {
				t.Fatal("oversize accepted", e)
			}
			if name != "member_larger_than_signed" && staged != 0 {
				t.Fatal("manifest bound checked only after staging")
			}
			assertNothingPublished(t, parent)
			f.sign(t)
			if _, e := Extract(context.Background(), f.mp, f.sp, f.ap, f.pub, faultWant, dest); e != nil {
				t.Fatal("retry with the correct manifest", e)
			}
			assertTree(t, dest, files)
		})
	}
}

// A crash mid-extract (the process dies during a write) can leave only the private
// .release-* staging tree. The destination is never visible, a retry publishes the
// complete release, and the retry does not touch the stale staging tree, which it
// does not own.
func TestExtractCrashMidWriteLeavesOnlyStaging(t *testing.T) {
	f, files := faultRelease(t)
	parent := protectedTestParent(t)
	dest := filepath.Join(parent, "release")
	cmd := exec.Command(os.Args[0], "-test.run=^TestExtractCrashHelper$")
	cmd.Env = append(os.Environ(), "REL10_CRASH="+strings.Join([]string{f.mp, f.sp, f.ap, hex.EncodeToString(f.pub), dest}, "|"))
	if out, e := cmd.CombinedOutput(); e == nil || !strings.Contains(string(out), "crash-at-write") {
		t.Fatalf("helper did not crash mid-write: %v %s", e, out)
	}
	if _, e := os.Lstat(dest); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("crash published the destination", e)
	}
	entries, e := os.ReadDir(parent)
	if e != nil || len(entries) != 1 || !strings.HasPrefix(entries[0].Name(), ".release-") {
		t.Fatal("expected one stale staging tree", entries, e)
	}
	stale := filepath.Join(parent, entries[0].Name())
	if _, e := os.Stat(filepath.Join(stale, "bin/node-agent")); e != nil {
		t.Fatal("crash did not leave the partial file", e)
	}
	if _, e := Extract(context.Background(), f.mp, f.sp, f.ap, f.pub, faultWant, dest); e != nil {
		t.Fatal("retry after crash", e)
	}
	assertTree(t, dest, files)
	if _, e := os.Stat(filepath.Join(stale, "bin/node-agent")); e != nil {
		t.Fatal("retry touched the stale staging tree", e)
	}
}

func TestExtractCrashHelper(t *testing.T) {
	env := os.Getenv("REL10_CRASH")
	if env == "" {
		t.Skip("subprocess helper for TestExtractCrashMidWriteLeavesOnlyStaging")
	}
	p := strings.Split(env, "|")
	pub, _ := hex.DecodeString(p[3])
	writes := 0
	// The second write of bin/node-agent: the licence files and notices before it
	// in the archive are one write each.
	extractFault = func(op, name string) error {
		if op == "write" && strings.HasSuffix(name, "node-agent") {
			if writes++; writes == 2 {
				fmt.Println("crash-at-write")
				os.Exit(3)
			}
		}
		return nil
	}
	Extract(context.Background(), p[0], p[1], p[2], ed25519.PublicKey(pub), faultWant, p[4])
	t.Fatal("extract completed without reaching the crash point")
}
