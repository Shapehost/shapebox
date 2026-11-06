//go:build linux

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestPinnedCopiesAreIndependentAndRejectDrift(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "source")
	original := []byte("immutable-template")
	os.WriteFile(source, original, 0600)
	sum := sha256.Sum256(original)
	a := Artifact{Path: source, SHA256: hex.EncodeToString(sum[:])}
	dest := filepath.Join(dir, "copy")
	if e := copyPinned(context.Background(), a, dest, 0600, uint32(os.Geteuid()), uint32(os.Getegid())); e != nil {
		t.Fatal(e)
	}
	os.WriteFile(dest, []byte("changed"), 0600)
	b, e := os.ReadFile(source)
	if e != nil || string(b) != string(original) {
		t.Fatal("template mutated")
	}
	a.SHA256 = string(make([]byte, 64))
	if e = copyPinned(context.Background(), a, filepath.Join(dir, "wrong"), 0600, uint32(os.Geteuid()), uint32(os.Getegid())); e == nil {
		t.Fatal("accepted drift")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if e = copyPinned(ctx, a, filepath.Join(dir, "canceled"), 0600, uint32(os.Geteuid()), uint32(os.Getegid())); e == nil {
		t.Fatal("ignored cancellation")
	}
}
func TestSerialBoundAndNoResourceAdoption(t *testing.T) {
	var output serialBound
	if _, e := output.Write(make([]byte, 2<<20)); e != nil {
		t.Fatal(e)
	}
	if _, e := output.Write([]byte("x")); e == nil || !output.over() {
		t.Fatal("serial unbounded")
	}
	p := filepath.Join(t.TempDir(), "existing")
	os.WriteFile(p, nil, 0600)
	if absent(p) == nil {
		t.Fatal("adopted existing resource")
	}
}
func TestPinnedCopyRejectsOversizedSourceBeforeCopy(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "oversized")
	f, e := os.Create(path)
	if e != nil {
		t.Fatal(e)
	}
	if e = f.Truncate((512 << 20) + 1); e != nil {
		f.Close()
		t.Fatal(e)
	}
	f.Close()
	dest := filepath.Join(dir, "copy")
	if e = copyPinned(context.Background(), Artifact{Path: path}, dest, 0600, uint32(os.Geteuid()), uint32(os.Getegid())); e == nil {
		t.Fatal("accepted oversized source")
	}
	if _, e = os.Stat(dest); !os.IsNotExist(e) {
		t.Fatal("created output for oversized source")
	}
}
