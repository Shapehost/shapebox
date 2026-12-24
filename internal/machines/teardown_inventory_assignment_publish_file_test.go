//go:build unix

package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Cancel at the first context check after exclusive creation, without
// racing a goroutine against the write.
type cancelAfterAssignmentCreate struct {
	context.Context
	path    string
	cancel  context.CancelFunc
	created os.FileInfo
}

func (c *cancelAfterAssignmentCreate) Err() error {
	if c.created == nil {
		if info, err := os.Lstat(c.path); err == nil {
			c.created = info
			c.cancel()
		}
	}
	return c.Context.Err()
}

func TestAssignmentDestination(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	stopped, stop := context.WithCancel(ctx)
	stop()
	raw := []byte("retained assignment")
	pin := sha256.Sum256(raw)
	other := []byte("competing publisher")
	must := func(t *testing.T, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	setup := func(t *testing.T) (string, string) {
		t.Helper()
		base, err := filepath.EvalSymlinks(t.TempDir())
		must(t, err)
		dir := filepath.Join(base, "private")
		must(t, os.Mkdir(dir, 0700))
		return dir, filepath.Join(dir, "record")
	}
	absent := func(t *testing.T, path string) {
		t.Helper()
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatal("expected absent destination", path, err)
		}
	}
	check := func(t *testing.T, path string, want []byte) {
		t.Helper()
		info, err := os.Lstat(path)
		must(t, err)
		if info.Mode() != 0600 {
			t.Fatal("expected private regular file", info.Mode())
		}
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatal("unexpected file contents", err)
		}
	}
	open := func(t *testing.T, path string) *assignmentDestination {
		t.Helper()
		d, err := openAssignmentDestination(ctx, path)
		must(t, err)
		t.Cleanup(func() {
			if err := d.close(); err != nil {
				t.Error(err)
			}
		})
		absent(t, path)
		return d
	}
	t.Run("preflight", func(t *testing.T) {
		dir, path := setup(t)
		refuse := func(c context.Context, name string) {
			t.Helper()
			d, err := openAssignmentDestination(c, name)
			if d != nil {
				d.close()
			}
			if err == nil || d != nil {
				t.Fatal("accepted invalid destination", name)
			}
		}
		refuse(nil, path)
		refuse(stopped, path)
		refuse(ctx, "record")
		refuse(ctx, dir+"/./record")
		refuse(ctx, filepath.Join(dir, "missing", "record"))
		must(t, os.Symlink(dir, dir+".link"))
		refuse(ctx, filepath.Join(dir+".link", "record"))
		must(t, os.Chmod(dir, 0750))
		refuse(ctx, path)
		must(t, os.Chmod(dir, 0700))
		absent(t, path)
		must(t, os.WriteFile(path, other, 0600))
		refuse(ctx, path)
		check(t, path, other)
		must(t, os.Symlink(path+".missing", path+".link"))
		refuse(ctx, path+".link")
		absent(t, path+".missing")
	})
	t.Run("cancel after create", func(t *testing.T) {
		_, path := setup(t)
		d := open(t, path)
		step, cancel := context.WithCancel(ctx)
		defer cancel()
		probe := &cancelAfterAssignmentCreate{Context: step, path: path, cancel: cancel}
		if d.write(probe, raw) == nil || probe.created == nil || d.matches(ctx, pin) {
			t.Fatal("cancellation did not stop publication")
		}
		info, err := os.Lstat(path)
		if err != nil || !os.SameFile(probe.created, info) || info.Mode() != 0600 {
			t.Fatal("lost the original private file after cancellation", err)
		}
	})
	t.Run("exclusive", func(t *testing.T) {
		_, path := setup(t)
		first, second := open(t, path), open(t, path)
		must(t, first.write(ctx, raw))
		if !first.matches(ctx, pin) || first.matches(ctx, sha256.Sum256(other)) || first.matches(stopped, pin) {
			t.Fatal("incorrect publication verification")
		}
		if second.write(ctx, other) == nil || second.matches(ctx, pin) || first.write(ctx, other) == nil {
			t.Fatal("publication did not remain exclusive")
		}
		check(t, path, raw)
	})
	for _, race := range []string{"cancel", "permission", "replace parent", "symlink leaf"} {
		t.Run(race, func(t *testing.T) {
			dir, path := setup(t)
			d := open(t, path)
			step := ctx
			switch race {
			case "cancel":
				step = stopped
			case "permission":
				must(t, os.Chmod(dir, 0750))
			case "replace parent":
				must(t, os.Rename(dir, dir+".held"))
				must(t, os.Mkdir(dir, 0700))
			case "symlink leaf":
				must(t, os.WriteFile(path+".target", other, 0600))
				must(t, os.Symlink(path+".target", path))
			}
			if d.write(step, raw) == nil || d.matches(ctx, pin) {
				t.Fatal("published despite destination change")
			}
			if race == "symlink leaf" {
				target, err := os.Readlink(path)
				if err != nil || target != path+".target" {
					t.Fatal("changed the competing link", err)
				}
				check(t, target, other)
				return
			}
			absent(t, path)
			if race == "replace parent" {
				absent(t, filepath.Join(dir+".held", "record"))
			}
		})
	}
	for _, change := range []string{"same bytes new file", "same size edit", "additional link", "public file"} {
		t.Run(change, func(t *testing.T) {
			_, path := setup(t)
			d := open(t, path)
			must(t, d.write(ctx, raw))
			if !d.matches(ctx, pin) {
				t.Fatal("missing publication")
			}
			switch change {
			case "same bytes new file":
				must(t, os.Rename(path, path+".held"))
				must(t, os.WriteFile(path, raw, 0600))
			case "same size edit":
				changed := bytes.Clone(raw)
				changed[0] ^= 1
				must(t, os.WriteFile(path, changed, 0600))
			case "additional link":
				must(t, os.Link(path, path+".link"))
			case "public file":
				must(t, os.Chmod(path, 0644))
			}
			if d.matches(ctx, pin) {
				t.Fatal("accepted changed publication")
			}
			if change == "same bytes new file" {
				check(t, path+".held", raw)
				check(t, path, raw)
			}
		})
	}
}
