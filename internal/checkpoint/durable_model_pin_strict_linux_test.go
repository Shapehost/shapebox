//go:build linux

package checkpoint

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// dfFatalTB records the first fatal report of a recorder and stops its
// goroutine, so a test can assert that the recorder refused.
type dfFatalTB struct {
	testing.TB
	msg string
}

func (f *dfFatalTB) Helper() {}
func (f *dfFatalTB) Fatal(a ...any) {
	f.msg = fmt.Sprint(a...)
	runtime.Goexit()
}
func (f *dfFatalTB) Fatalf(format string, a ...any) {
	f.msg = fmt.Sprintf(format, a...)
	runtime.Goexit()
}

// dfExpectFatal runs fn with a recording TB and returns its fatal message
// ("" when fn returned normally).
func dfExpectFatal(t *testing.T, fn func(tb testing.TB)) string {
	t.Helper()
	tb := &dfFatalTB{TB: t}
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn(tb)
	}()
	<-done
	return tb.msg
}

func dfOpenFDs(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}

// dfPinTree writes a small tree under the matrix's parent filesystem and
// records it as fully durable.
func dfPinTree(t *testing.T) (*dfModel, *dfRecorder) {
	t.Helper()
	src, err := os.MkdirTemp(dfPinParent(t), ".checkpoint-df-strict-src-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(src) })
	if err = os.Mkdir(filepath.Join(src, "d"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a", "d/c"} {
		if err = os.WriteFile(filepath.Join(src, name), []byte("payload "+name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	model := newDFModel()
	base := newDFRecorder(t, model, src)
	t.Cleanup(base.close)
	return model, base
}

// TestDFRecorderRefusesUnpinnedIdentity pins the recorder's strictness: a
// materialised inode the initial walk did not reach, a pin that cannot be
// opened and a pin that holds a different inode each stop the test instead
// of leaving an unpinned identity behind, and every pin is released.
func TestDFRecorderRefusesUnpinnedIdentity(t *testing.T) {
	model, base := dfPinTree(t)
	baseline := dfOpenFDs(t)

	materialise := func() (string, map[dfID]uint64) {
		dst, err := os.MkdirTemp(dfPinParent(t), ".checkpoint-df-strict-dst-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(dst) })
		inodes, err := model.materialize(base.last, base.rootID, dst)
		if err != nil {
			t.Fatal(err)
		}
		return dst, inodes
	}

	t.Run("close releases every pin", func(t *testing.T) {
		dst, inodes := materialise()
		rec := newDFRecorderFrom(t, model, dst, inodes, base.dDirs, base.dData)
		if got := len(rec.pins); got != len(inodes) {
			t.Errorf("%d pins for %d materialised inodes", got, len(inodes))
		}
		if got := dfOpenFDs(t); got != baseline+len(inodes) {
			t.Errorf("%d open descriptors, want %d", got, baseline+len(inodes))
		}
		rec.close()
		if got := dfOpenFDs(t); got != baseline {
			t.Errorf("%d open descriptors after close, want %d", got, baseline)
		}
	})

	t.Run("materialised inode not reached", func(t *testing.T) {
		dst, inodes := materialise()
		// A logical node whose materialised inode is not in the tree.
		var stray unix.Stat_t
		if err := unix.Lstat(dfPinParent(t), &stray); err != nil {
			t.Fatal(err)
		}
		inodes[model.next+100] = stray.Ino
		msg := dfExpectFatal(t, func(tb testing.TB) {
			rec := newDFRecorderFrom(tb, model, dst, inodes, base.dDirs, base.dData)
			rec.close()
		})
		if !strings.Contains(msg, "1 materialised inodes were not reached") {
			t.Errorf("unreached materialised inode was accepted: %q", msg)
		}
		if got := dfOpenFDs(t); got != baseline {
			t.Errorf("%d open descriptors after the refusal, want %d", got, baseline)
		}
	})

	t.Run("pin cannot be opened", func(t *testing.T) {
		dst, inodes := materialise()
		rec := newDFRecorderFrom(t, model, dst, inodes, base.dDirs, base.dData)
		defer rec.close()
		path := filepath.Join(dst, "a")
		var st unix.Stat_t
		if err := unix.Lstat(path, &st); err != nil {
			t.Fatal(err)
		}
		st.Ino = 1<<62 + 7 // an identity the recorder has not seen
		gone := filepath.Join(dst, "missing")
		msg := dfExpectFatal(t, func(tb testing.TB) {
			rec.t = tb
			rec.idFor(gone, &st)
		})
		rec.t = t
		if !strings.HasPrefix(msg, "pin "+gone+":") {
			t.Errorf("unopenable pin was accepted: %q", msg)
		}
	})

	t.Run("pin holds another inode", func(t *testing.T) {
		dst, inodes := materialise()
		rec := newDFRecorderFrom(t, model, dst, inodes, base.dDirs, base.dData)
		defer rec.close()
		var st unix.Stat_t
		if err := unix.Lstat(filepath.Join(dst, "a"), &st); err != nil {
			t.Fatal(err)
		}
		st.Ino = 1<<62 + 8 // the walked stat no longer names the path's inode
		pins := len(rec.pins)
		msg := dfExpectFatal(t, func(tb testing.TB) {
			rec.t = tb
			rec.idFor(filepath.Join(dst, "a"), &st)
		})
		rec.t = t
		if !strings.Contains(msg, "inode changed while pinning") {
			t.Errorf("mismatched pin was accepted: %q", msg)
		}
		if len(rec.pins) != pins {
			t.Errorf("mismatched pin was kept")
		}
		if got := dfOpenFDs(t); got != baseline+pins {
			t.Errorf("%d open descriptors, want %d (mismatched pin leaked)", got, baseline+pins)
		}
	})
}
