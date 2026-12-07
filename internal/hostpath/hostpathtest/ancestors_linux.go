//go:build linux

package hostpathtest

// SEC-82 ancestor and root races. RunRecords exchanges only the record
// itself; its ancestor and foreign-root cases are static (planted before the
// call). A reader that checks a directory and then opens below it by path
// passes those and still loses when the directory is exchanged between the
// check and the open. RunAncestorRaces exchanges each ancestor directory of
// the record below the root, and the root itself, with a symlink to a
// faithful copy of that directory in the sentinel tree (same modes, owners
// and record bytes, so a reader that followed the link would accept it),
// while the reader is called repeatedly.
//
// A writer (Record.Writes, SEC-90) runs the same races: its record must be
// created, renamed, removed and fsynced in the genuine tree, never in the
// copy, so it passes when no call blocks, every error is its typed refusal
// and the sentinel tree is neither touched nor changed.
//
// A reader passes when no call blocks, every error is its typed refusal and
// the copy is never opened or read: an accepted call then read the genuine
// tree. A reader that loses and is listed in known (reader name to the
// finding that records the loss) is skipped with that reason, unless
// AGENTS_CLOUD_KNOWN_DEFECTS=fail; a race is not certain to lose in its
// window, so a listed reader that did not lose this run is only logged.

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// mirror copies the tree at src to dst with the same types, permissions and
// owners (regular files byte for byte, symlinks with the same target,
// FIFOs and devices recreated; sockets are left out).
func mirror(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.Walk(src, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		to := filepath.Join(dst, rel)
		st := info.Sys().(*syscall.Stat_t)
		mode := info.Mode()
		switch {
		case mode.IsDir():
			if err = os.Mkdir(to, 0o700); err != nil {
				return err
			}
		case mode.IsRegular():
			in, err := os.Open(p)
			if err != nil {
				return err
			}
			out, err := os.OpenFile(to, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
			if err == nil {
				_, err = io.Copy(out, in)
				if e := out.Close(); err == nil {
					err = e
				}
			}
			in.Close()
			if err != nil {
				return err
			}
		case mode&os.ModeSymlink != 0:
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			return os.Symlink(target, to)
		case mode&os.ModeNamedPipe != 0:
			if err = unix.Mkfifo(to, 0o600); err != nil {
				return err
			}
		case mode&os.ModeDevice != 0:
			if err = unix.Mknod(to, st.Mode, int(st.Rdev)); err != nil {
				return err
			}
		default:
			return nil
		}
		if err = os.Lchown(to, int(st.Uid), int(st.Gid)); err != nil {
			return err
		}
		return unix.Fchmodat(unix.AT_FDCWD, to, uint32(mode.Perm()|mode&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky)), 0)
	})
	if err != nil {
		t.Fatalf("mirror %s: %v", src, err)
	}
}

// problems is Check without failing: the sentinel events and the tree
// change since Arm. For a writer (writes) it is CheckOutside without
// failing: only the sentinel tree must be unchanged.
func (l *Layout) problems(t *testing.T, writes bool) []string {
	t.Helper()
	var out []string
	if events := l.watch.drain(t); len(events) > 0 {
		out = append(out, "sentinel directory touched: "+strings.Join(events, ", "))
	}
	before, after := l.before, Snapshot(t, l.Base)
	if writes {
		before, after = outsideOnly(before), outsideOnly(after)
	}
	if d := Diff(before, after); d != "" {
		out = append(out, "tree changed: "+d)
	}
	return out
}

// raceDirectories lists the record's ancestors below the root, outermost
// first, then the root.
func raceDirectories(fx Record) []string {
	return append(ancestors(fx.Root, fx.Target), fx.Root)
}

func RunAncestorRaces(t *testing.T, readers []Reader, known map[string]string) {
	for _, r := range readers {
		t.Run(r.Name, func(t *testing.T) {
			l, fx := build(t, r)
			l.Close()
			for i, dir := range raceDirectories(fx) {
				rel, _ := filepath.Rel(fx.Root, dir)
				name := fmt.Sprintf("race-ancestor-%d-%s", i, filepath.Base(dir))
				if rel == "." {
					name = "race-root"
				}
				t.Run(name, func(t *testing.T) {
					l, fx := build(t, r)
					defer l.Close()
					d := filepath.Join(fx.Root, rel)
					copy := filepath.Join(l.Outside, "s82-"+filepath.Base(d))
					mirror(t, d, copy)
					swap := filepath.Join(l.Base, "swap")
					if err := os.Mkdir(swap, 0o700); err != nil {
						t.Fatal(err)
					}
					alt := filepath.Join(swap, "alt")
					if err := os.Symlink(copy, alt); err != nil {
						t.Fatal(err)
					}
					l.Arm(t)
					var lost []string
					if bad := exchangeAt(t, fx, d, alt); bad != "" {
						lost = append(lost, bad)
					}
					lost = append(lost, l.problems(t, fx.Writes)...)
					if len(lost) == 0 {
						return
					}
					finding, listed := known[r.Name]
					if listed && os.Getenv("AGENTS_CLOUD_KNOWN_DEFECTS") != "fail" {
						t.Skipf("KNOWN DEFECT %s (set AGENTS_CLOUD_KNOWN_DEFECTS=fail to fail): %s lost the race on %s: %s", finding, r.Name, name, strings.Join(lost, "; "))
					}
					t.Errorf("%s: %s", name, strings.Join(lost, "; "))
				})
			}
			if finding, listed := known[r.Name]; listed {
				t.Logf("%s is listed as known defect %s", r.Name, finding)
			}
		})
	}
}

// ExchangeLoop exchanges target and alt (renameat2 RENAME_EXCHANGE) in a loop
// for d while check is called repeatedly, restores the tree and returns the
// first non-empty result of check. SEC-86 uses it with a relative symlink that
// stays beneath the root, which RESOLVE_BENEATH alone would follow and only
// RESOLVE_NO_SYMLINKS refuses (the RunAncestorRaces links point outside the
// root).
func ExchangeLoop(t *testing.T, target, alt string, d time.Duration, check func() string) string {
	t.Helper()
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var swaps int
	var swapErr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			if err := unix.Renameat2(unix.AT_FDCWD, target, unix.AT_FDCWD, alt, unix.RENAME_EXCHANGE); err != nil {
				swapErr = err
				return
			}
			swaps++
		}
	}()
	bad, calls := "", 0
	for deadline := time.Now().Add(d); time.Now().Before(deadline) && bad == ""; calls++ {
		bad = check()
	}
	close(stop)
	wg.Wait()
	if swapErr != nil {
		t.Fatalf("exchange: %v", swapErr)
	}
	if swaps%2 == 1 {
		if err := unix.Renameat2(unix.AT_FDCWD, target, unix.AT_FDCWD, alt, unix.RENAME_EXCHANGE); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("exchange loop: %d calls over %d exchanges", calls, swaps)
	return bad
}
