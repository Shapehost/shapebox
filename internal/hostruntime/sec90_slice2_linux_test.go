//go:build linux

package hostruntime

// SEC-90 slice 2: the root helper's coverage gaps and dropped barriers the
// slice 1 review (rv979) left. The pool directory is created below the
// pinned workspace (createPoolBeneath); Exec and File inventory and expire
// the journal they opened, never one reopened by path; and the barriers of
// writeExclusiveAt, createTrustedJournalAt and writePool (create and replay)
// are seen through durableHook, so dropping one fails a test even where the
// replay's power-loss model tolerates it.

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/ccycv/agents-cloud/internal/guestexec"
	"github.com/ccycv/agents-cloud/internal/hostpath/hostpathtest"
)

func sec90Ino(t *testing.T, path string) uint64 {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		t.Fatal(err)
	}
	return st.Ino
}

// sec90Trace runs write with durableHook installed and returns its
// operations in order: "kind label" for a namespace change or a write, and
// "kind name" for a barrier, name being the entry of dirs (path to name)
// whose inode the descriptor holds, or "record" for any other file.
func sec90Trace(t *testing.T, dirs map[string]string, write func() error) []string {
	t.Helper()
	inodes := map[uint64]string{}
	for path, name := range dirs {
		inodes[sec90Ino(t, path)] = name
	}
	var out []string
	durableHook = func(op durableOp) error {
		if op.Done {
			return nil
		}
		if op.Kind != "fsync" && op.Kind != "dirfsync" {
			out = append(out, op.Kind+" "+op.Label)
			return nil
		}
		var st unix.Stat_t
		if err := unix.Fstat(op.FD, &st); err != nil {
			return err
		}
		name, ok := inodes[st.Ino]
		if !ok {
			name = "record"
		}
		out = append(out, op.Kind+" "+name)
		return nil
	}
	err := write()
	durableHook = nil
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// SEC-90 slice 2 (rv979: the record create, journal and pool directory
// create and pool replay barriers survived a drop): each helper writer
// makes exactly its barriers, on the objects they protect, in order.
func TestSEC90HelperWriterBarriers(t *testing.T) {
	t.Run("write-exclusive", func(t *testing.T) {
		path := t.TempDir()
		dir, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer dir.Close()
		got := sec90Trace(t, map[string]string{path: "journal"}, func() error { return writeExclusiveAt(dir, "r.json", 1) })
		want := []string{"create exclusive:r.json", "write exclusive:r.json", "fsync record", "dirfsync journal"}
		if !slices.Equal(got, want) {
			t.Errorf("trace %q, want %q", got, want)
		}
	})
	t.Run("pool", func(t *testing.T) {
		root := hostpathtest.NewRoot(t)
		owner, err := poolOwner()
		if err != nil {
			t.Fatal(err)
		}
		claim := poolClaim{Version: 1, ID: sec90ID(0), Namespace: "ac-persistent-" + sec90ID(0), Slot: 1, Owner: owner, Uplink: "eth0", CreatedAt: time.Now().UTC()}
		if err = os.Mkdir(filepath.Join(root, "persistent-network"), 0o700); err != nil {
			t.Fatal(err)
		}
		dirs := map[string]string{root: "workspace", filepath.Join(root, "persistent-network"): "pool"}
		name := claim.ID + ".intent.json"
		got := sec90Trace(t, dirs, func() error { return writePool(root, ".intent.json", claim) })
		want := []string{"dirfsync workspace", "create exclusive:" + name, "write exclusive:" + name, "fsync record", "dirfsync pool"}
		if !slices.Equal(got, want) {
			t.Errorf("create: trace %q, want %q", got, want)
		}
		got = sec90Trace(t, dirs, func() error { return writePool(root, ".intent.json", claim) })
		want = []string{"dirfsync workspace", "fsync record", "dirfsync pool", "dirfsync pool"}
		if !slices.Equal(got, want) {
			t.Errorf("replay: trace %q, want %q", got, want)
		}
	})
	t.Run("trusted-journal", func(t *testing.T) {
		if os.Geteuid() != 0 {
			t.Skip("the journals require root-owned ancestors")
		}
		root := hostpathtest.NewRoot(t)
		journal := filepath.Join(root, "guest-exec")
		created := false
		got := sec90Trace(t, map[string]string{root: "workspace"}, func() error {
			hook := durableHook
			durableHook = func(op durableOp) error {
				if !op.Done && op.Kind == "dirfsync" {
					_, err := os.Lstat(journal)
					created = err == nil
				}
				return hook(op)
			}
			dir, err := createTrustedJournalAt(root, "guest-exec")
			if err == nil {
				dir.Close()
			}
			return err
		})
		if want := []string{"dirfsync workspace"}; !slices.Equal(got, want) || !created {
			t.Errorf("trace %q (journal created first: %v), want %q", got, created, want)
		}
	})
}

// SEC-90 slice 2 (rv979 gap): the pool directory is created below the
// pinned workspace. The workspace is moved away after it is pinned and
// another directory takes its path ("replaced") or none does ("missing"):
// the pool directory must be created in the pinned workspace (a mkdir by
// path creates it in the other, and the open below the pinned workspace
// then fails).
func TestSEC90PoolDirectoryCreatedBelowPinnedWorkspace(t *testing.T) {
	for _, phase := range []string{"replaced", "missing"} {
		t.Run(phase, func(t *testing.T) {
			root := hostpathtest.NewRoot(t)
			pinned, err := openJournalRoot(root)
			if err != nil {
				t.Fatal(err)
			}
			defer pinned.Close()
			moved := root + "-opened"
			if err = os.Rename(root, moved); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.RemoveAll(moved) })
			if phase == "replaced" {
				if err = os.Mkdir(root, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			dir, err := createPoolBeneath(pinned)
			if err != nil {
				t.Fatal(err)
			}
			dir.Close()
			if _, err = os.Lstat(filepath.Join(moved, "persistent-network")); err != nil {
				t.Errorf("the pool directory was not created in the pinned workspace: %v", err)
			}
			if _, err = os.Lstat(filepath.Join(root, "persistent-network")); !os.IsNotExist(err) {
				t.Errorf("the pool directory was created at the workspace's path: %v", err)
			}
		})
	}
}

// sec90MoveOnCreate installs a one-shot durableHook: when the journal
// writer has created its journal and fsynced the workspace entry
// (createTrustedJournalAt's last step), the journal is moved away and
// nothing takes its path. Every later step of the call must act below the
// descriptor it holds: a reopen by path finds no journal.
func sec90MoveOnCreate(t *testing.T, workspace, journal string) string {
	t.Helper()
	path := filepath.Join(workspace, journal)
	moved := path + "-opened"
	fired := false
	durableHook = func(op durableOp) error {
		if !fired && op.Done && op.Kind == "dirfsync" && op.Label == "dir:"+filepath.Base(workspace) {
			fired = true
			if err := os.Rename(path, moved); err != nil {
				return err
			}
		}
		return nil
	}
	t.Cleanup(func() { durableHook = nil })
	return moved
}

// SEC-90 slice 2 (rv979 gap): Exec and File inventory, and Exec expires,
// the journal they created and opened, never one reopened by path. The
// journal is moved away as soon as it is created; the call must still
// succeed and leave every record in the opened journal.
func TestSEC90ExecAndFileActOnOpenedJournal(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	check := func(t *testing.T, moved, path string, want []string) {
		t.Helper()
		if got := sec90Names(t, moved); !slices.Equal(got, want) {
			t.Errorf("opened journal holds %v, want %v", got, want)
		}
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("a journal was recreated at its path: %v", err)
		}
	}
	t.Run("guest-exec", func(t *testing.T) {
		root := hostpathtest.NewRoot(t)
		_, _, c, exec := sec90ExecManager(t, root)
		moved := sec90MoveOnCreate(t, root, "guest-exec")
		if r, err := exec(c); err != nil || r.Status != "completed" {
			t.Fatalf("exec: %+v %v", r, err)
		}
		durableHook = nil
		check(t, moved, filepath.Join(root, "guest-exec"), []string{c.ExecID + ".intent.json", c.ExecID + ".result.json", c.ExecID + ".terminal.json"})
	})
	t.Run("guest-exec-expired", func(t *testing.T) {
		m, b, c, s := execFixture(t)
		c.IssuedAt = time.Now().UTC().Add(-21 * time.Minute)
		c.ExpiresAt = c.IssuedAt.Add(5 * time.Minute)
		hash, _ := c.SHA256()
		dir, err := execDirectory(m.p.Workspace)
		if err != nil {
			t.Fatal(err)
		}
		in := guestExecIntent{1, c.ExecID, hash, c.StartOperationID, c.IssuedAt, c.ExpiresAt.Add(guestexec.ResultLifetime), 0}
		zero := 0
		for name, v := range map[string]any{c.ExecID + ".intent.json": in, c.ExecID + ".result.json": guestexec.Result{Version: 1, ExecID: c.ExecID, CommandSHA256: hash, Status: "completed", ExitCode: &zero, Stdout: []byte("secret-output"), StartedAt: c.IssuedAt, CompletedAt: c.IssuedAt.Add(time.Second)}} {
			if err = writeExclusive(dir, name, v); err != nil {
				t.Fatal(err)
			}
		}
		moved := sec90MoveOnCreate(t, m.p.Workspace, "guest-exec")
		r, err := m.Exec(context.Background(), c, execGrant(t, c, s), s.PublicKey())
		durableHook = nil
		if err != nil || r.ErrorCode != "result_expired" || len(r.Stdout) != 0 {
			t.Fatalf("expired exec: %+v %v", r, err)
		}
		if b.calls != 0 {
			t.Fatal("expired execution rerun")
		}
		names := sec90Names(t, moved)
		if !slices.Contains(names, c.ExecID+".expired.json") || !slices.Contains(names, c.ExecID+".intent.json") || slices.Contains(names, c.ExecID+".result.json") {
			t.Errorf("opened journal holds %v, want the intent and its expiry tombstone only", names)
		}
		if _, err := os.Lstat(dir); !os.IsNotExist(err) {
			t.Errorf("a journal was recreated at its path: %v", err)
		}
	})
	t.Run("guest-file", func(t *testing.T) {
		root := hostpathtest.NewRoot(t)
		m, _, c, s := fileFixture(t)
		m.p.Workspace = root
		lock, err := persistentLock(root)
		if err != nil {
			t.Fatal(err)
		}
		m.lock = lock
		defer lock.Close()
		moved := sec90MoveOnCreate(t, root, "guest-files")
		r, err := m.File(context.Background(), c, fileGrant(t, c, s), s.PublicKey())
		durableHook = nil
		if err != nil || r.Status != "completed" {
			t.Fatalf("file: %+v %v", r, err)
		}
		check(t, moved, filepath.Join(root, "guest-files"), []string{c.FileID + ".intent.json", c.FileID + ".result.json"})
	})
}
