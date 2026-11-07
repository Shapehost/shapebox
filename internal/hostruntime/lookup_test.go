package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
)

func TestLookupMissingDoesNotAllocate(t *testing.T) {
	p, _ := fixture(t)
	if _, e := lookup(context.Background(), p, testID); !errors.Is(e, ErrNotFound) {
		t.Fatal(e)
	}
	entries, e := os.ReadDir(p.Workspace)
	if e != nil || len(entries) != 0 {
		t.Fatal("lookup mutated workspace", e)
	}
}
func TestLookupHistoricalReceiptIgnoresCurrentProfile(t *testing.T) {
	p, f := fixture(t)
	want, e := run(context.Background(), p, testID, f, fixedGeneration)
	if e != nil {
		t.Fatal(e)
	}
	p.UID++
	p.Kernel = Artifact{Path: "/missing/kernel", SHA256: profileHash(Profile{})}
	got, e := lookup(context.Background(), p, testID)
	if e != nil || !reflect.DeepEqual(got, want) || f.calls != 1 {
		t.Fatal("historical lookup failed", e)
	}
	if _, e = lookup(context.Background(), p, "1123456789abcdef0123456789abcdef"); !errors.Is(e, ErrNotFound) {
		t.Fatal(e)
	}
}
func TestLookupRejectsAnyUnsafeJournalEntry(t *testing.T) {
	for _, kind := range []string{"unfinished", "corrupt", "symlink", "unknown", "empty"} {
		t.Run(kind, func(t *testing.T) {
			p, f := fixture(t)
			if _, e := run(context.Background(), p, testID, f, fixedGeneration); e != nil {
				t.Fatal(e)
			}
			dir := filepath.Join(p.Workspace, "operations")
			var e error
			switch kind {
			case "unfinished":
				e = os.Remove(filepath.Join(dir, testID+".receipt.json"))
			case "corrupt":
				e = os.WriteFile(filepath.Join(dir, testID+".receipt.json"), []byte("{"), 0600)
			case "symlink":
				e = os.Symlink(filepath.Join(dir, testID+".receipt.json"), filepath.Join(dir, "1123456789abcdef0123456789abcdef.receipt.json"))
			case "unknown":
				e = os.WriteFile(filepath.Join(dir, "unknown"), []byte("x"), 0600)
			case "empty":
				e = os.RemoveAll(dir)
				if e == nil {
					e = os.Mkdir(dir, 0700)
				}
			}
			if e != nil {
				t.Fatal(e)
			}
			if _, e = lookup(context.Background(), p, testID); !errors.Is(e, ErrRecoveryRequired) {
				t.Fatal("unsafe journal accepted", kind, e)
			}
			if f.calls != 1 {
				t.Fatal("lookup launched runtime")
			}
		})
	}
}
func TestLookupBusy(t *testing.T) {
	p, _ := fixture(t)
	fd, e := syscall.Open(p.Workspace, syscall.O_RDONLY|syscall.O_DIRECTORY, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer syscall.Close(fd)
	if e = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		t.Fatal(e)
	}
	defer syscall.Flock(fd, syscall.LOCK_UN)
	if _, e = lookup(context.Background(), p, testID); !errors.Is(e, ErrBusy) {
		t.Fatal(e)
	}
}
