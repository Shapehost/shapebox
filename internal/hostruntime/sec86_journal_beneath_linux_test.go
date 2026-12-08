//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime/debug"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/guestexec"
	"github.com/shapehost/shapebox/internal/hostpath/hostpathtest"
)

// SEC-86: the journal directory is opened with RESOLVE_NO_SYMLINKS, not only
// RESOLVE_BENEATH. The pool directory is exchanged, while the pool is read,
// with a relative symlink to a copy that holds a claim and stays beneath the
// workspace (RESOLVE_BENEATH alone would follow it); the genuine directory is
// empty. No read may return the copy's claim.
func TestSEC86PoolRefusesSymlinkBeneathWorkspace(t *testing.T) {
	fx := sec65PoolReader(t)
	root := fx.Root
	dir := filepath.Join(root, "persistent-network")
	if err := os.Rename(dir, filepath.Join(root, "persistent-network-copy")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	alt := filepath.Join(filepath.Dir(root), "alt")
	if err := os.Symlink("persistent-network-copy", alt); err != nil {
		t.Fatal(err)
	}
	if records, err := readPool(root); err != nil || len(records) != 0 {
		t.Fatalf("control: %v %v", records, err)
	}
	if bad := hostpathtest.ExchangeLoop(t, dir, alt, 2*time.Second, func() string {
		if records, err := readPool(root); err == nil && len(records) != 0 {
			return "read the copy's claim through a symlink beneath the workspace"
		}
		return ""
	}); bad != "" {
		t.Fatal(bad)
	}
}

// SEC-86: every helper journal reader closes the root and journal directory
// descriptors it opens, on success and on refusal (the record replaced by a
// symlink). The garbage collector is off while descriptors are counted, so
// an *os.File left to its finalizer counts as a leak.
func TestSEC86HelperReadersCloseDescriptors(t *testing.T) {
	open := func() int {
		entries, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatal(err)
		}
		return len(entries)
	}
	for _, r := range append(sec65Readers(), sec82Readers()...) {
		t.Run(r.Name, func(t *testing.T) {
			if r.NeedsRoot && os.Geteuid() != 0 {
				t.Skip("reader requires root")
			}
			// Each phase reads its own fixture: the refused phase renames the
			// record, which changes its ctime and its directory's mtime, and a
			// reader that pins the tree's metadata (the ordinary cleanup shard
			// tree) then rightly refuses the old fixture (TST-141).
			for _, phase := range []string{"read", "refused"} {
				fx := r.Build(t)
				moved := fx.Target + ".sec86-moved"
				read := fx.Read
				if phase == "refused" {
					read = func() error {
						if err := os.Rename(fx.Target, moved); err != nil {
							t.Fatal(err)
						}
						if err := os.Symlink(moved, fx.Target); err != nil {
							t.Fatal(err)
						}
						err := fx.Read()
						if e := os.Remove(fx.Target); e != nil {
							t.Fatal(e)
						}
						if e := os.Rename(moved, fx.Target); e != nil {
							t.Fatal(e)
						}
						if err == nil {
							t.Fatal("read a symlinked record")
						}
						return nil
					}
				}
				if err := read(); err != nil {
					t.Fatalf("%s control: %v", phase, err)
				}
				gc := debug.SetGCPercent(-1)
				before := open()
				for range 20 {
					if err := read(); err != nil {
						t.Fatalf("%s: %v", phase, err)
					}
				}
				after := open()
				debug.SetGCPercent(gc)
				if after > before {
					t.Errorf("%s: %d descriptors open before 20 reads, %d after", phase, before, after)
				}
			}
		})
	}
}

// SEC-86: the guest exec expiry and the guest file terminal repair unlink
// below the journal descriptor they read through. The journal directory is
// moved away after it is opened and a directory holding the same record
// name takes its path; the repair must remove the opened directory's record
// and leave the one now at the path.
func TestSEC86RepairsUnlinkBelowJournalDescriptor(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	id := hostpathtest.ValidID
	now := time.Now().UTC()
	cases := []struct {
		name   string
		dir    func(string) (string, error)
		record string
		repair func(*os.File) error
	}{
		{"guest-exec-expiry", execDirectory, id + ".result.json", func(journal *os.File) error {
			in := guestExecIntent{Version: 1, ExecID: id, CommandSHA256: sec16Hash, StartOperationID: id[:31] + "1", StartedAt: now.Add(-2 * time.Hour), RetainUntil: now.Add(-time.Hour)}
			_, err := execExpireAt(journal, in)
			return err
		}},
		{"guest-file-terminal", fileDirectory, id + ".result.json", func(journal *os.File) error {
			return fileRemovePrivateAt(context.Background(), journal, id+".result.json")
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := hostpathtest.NewRoot(t)
			dir, err := c.dir(root)
			if err != nil {
				t.Fatal(err)
			}
			record := guestexec.Result{Version: 1, ExecID: id, CommandSHA256: sec16Hash, Status: "succeeded"}
			if err = writeExclusive(dir, c.record, record); err != nil {
				t.Fatal(err)
			}
			journal, err := openTrustedJournal(root, filepath.Base(dir))
			if err != nil {
				t.Fatal(err)
			}
			defer journal.Close()
			moved := dir + "-opened"
			if err = os.Rename(dir, moved); err != nil {
				t.Fatal(err)
			}
			if err = os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err = writeExclusive(dir, c.record, record); err != nil {
				t.Fatal(err)
			}
			if err = c.repair(journal); err != nil {
				t.Fatalf("repair: %v", err)
			}
			if _, err = os.Lstat(filepath.Join(moved, c.record)); !os.IsNotExist(err) {
				t.Errorf("the opened journal's record was not removed: %v", err)
			}
			if _, err = os.Lstat(filepath.Join(dir, c.record)); err != nil {
				t.Errorf("the record now at the journal's path was removed: %v", err)
			}
		})
	}
}

// SEC-86: a refused or failed open below the journal descriptor never falls
// back to the journal's path. The opened journal directory is moved away and
// a directory holding a record the opened one lacks takes its path; reading
// that record below the descriptor must report it missing.
func TestSEC86JournalOpenHasNoPathFallback(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	root := hostpathtest.NewRoot(t)
	dir, err := execDirectory(root)
	if err != nil {
		t.Fatal(err)
	}
	journal, err := openTrustedJournal(root, filepath.Base(dir))
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	if err = os.Rename(dir, dir+"-opened"); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	id := hostpathtest.ValidID
	name := id + ".expired.json"
	if err = writeExclusive(dir, name, guestexec.Result{Version: 1, ExecID: id, CommandSHA256: sec16Hash, Status: "rejected", ErrorCode: "result_expired"}); err != nil {
		t.Fatal(err)
	}
	if f, err := openJournalAt(journal, name, os.O_RDONLY); !os.IsNotExist(err) {
		if f != nil {
			f.Close()
		}
		t.Errorf("openJournalAt: %v, want not exist", err)
	}
	var r guestexec.Result
	if err := execReadAt(journal, name, &r); !os.IsNotExist(err) {
		t.Errorf("execReadAt: %v, want not exist (read %+v)", err, r)
	}
	if _, err := readJournalAt(journal, name, false); !os.IsNotExist(err) {
		t.Errorf("readJournalAt: %v, want not exist", err)
	}
}

// SEC-86: the checks trusted, execDirectory and fileDirectory made by path
// are made on the guest exec and guest file journal descriptors. Each reader
// refuses a journal directory that is group-writable or owned by another
// user (errUntrustedNamespace), or that is not mode 0700
// (ErrRecoveryRequired); the restored tree reads again.
func TestSEC86TrustedJournalDirectoryChecksOnDescriptor(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	for _, r := range []hostpathtest.Reader{
		{Name: "guest-exec-intents", Build: sec65GuestExecReader},
		{Name: "guest-file-intents", Build: sec65GuestFileReader},
	} {
		t.Run(r.Name, func(t *testing.T) {
			fx := r.Build(t)
			journal := filepath.Dir(fx.Target)
			if err := fx.Read(); err != nil {
				t.Fatalf("control: %v", err)
			}
			restoreMode := func() error { return os.Chmod(journal, 0o700) }
			for _, c := range []struct {
				name           string
				apply, restore func() error
				want           error
			}{
				{"mode-0750", func() error { return os.Chmod(journal, 0o750) }, restoreMode, ErrRecoveryRequired},
				{"mode-0711", func() error { return os.Chmod(journal, 0o711) }, restoreMode, ErrRecoveryRequired},
				{"group-writable", func() error { return os.Chmod(journal, 0o720) }, restoreMode, errUntrustedNamespace},
				{"foreign-owner", func() error { return os.Lchown(journal, 65534, -1) }, func() error { return os.Lchown(journal, 0, -1) }, errUntrustedNamespace},
			} {
				if err := c.apply(); err != nil {
					t.Fatal(err)
				}
				err := fx.Read()
				if e := c.restore(); e != nil {
					t.Fatal(e)
				}
				if !errors.Is(err, c.want) {
					t.Errorf("%s: %v, want %v", c.name, err, c.want)
				}
				if err := fx.Read(); err != nil {
					t.Errorf("%s restored: %v", c.name, err)
				}
			}
		})
	}
}
