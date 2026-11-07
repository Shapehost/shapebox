//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"testing"
)

func TestReflinkFailureHasNoCopyFallback(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "source")
	data := []byte("pinned source")
	if e := os.WriteFile(src, data, 0600); e != nil {
		t.Fatal(e)
	}
	dest := filepath.Join(dir, "clone")
	calls := 0
	e := reflinkPinned(context.Background(), Artifact{Path: src, SHA256: generationDigest(data)}, dest, uint32(os.Getuid()), uint32(os.Getgid()), func(int, int) error { calls++; return errors.New("unsupported clone") })
	if e == nil || calls != 1 {
		t.Fatal("clone failure hidden", e, calls)
	}
	b, e := os.ReadFile(dest)
	if e != nil || len(b) != 0 {
		t.Fatal("fell back to copy", e)
	}
	b, e = os.ReadFile(src)
	if e != nil || string(b) != string(data) {
		t.Fatal("source changed", e)
	}
}
func TestReflinkDoesNotOverwriteAndVerifiesContents(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "source")
	data := []byte("pinned source")
	os.WriteFile(src, data, 0600)
	dest := filepath.Join(dir, "clone")
	os.WriteFile(dest, []byte("preserve"), 0600)
	clone := func(out, in int) error { _, e := unix.Pwrite(out, []byte("wrong data"), 0); return e }
	a := Artifact{Path: src, SHA256: generationDigest(data)}
	if e := reflinkPinned(context.Background(), a, dest, uint32(os.Getuid()), uint32(os.Getgid()), clone); e == nil {
		t.Fatal("overwrote existing destination")
	}
	b, _ := os.ReadFile(dest)
	if string(b) != "preserve" {
		t.Fatal("existing destination changed")
	}
	if e := reflinkPinned(context.Background(), a, filepath.Join(dir, "bad-clone"), uint32(os.Getuid()), uint32(os.Getgid()), clone); e == nil {
		t.Fatal("wrong cloned contents accepted")
	}
}
func TestCanceledCloneAllocatesNothing(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	e := reflinkPinned(ctx, Artifact{}, filepath.Join(dir, "clone"), 0, 0, func(int, int) error { t.Fatal("called ioctl after cancellation"); return nil })
	if !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Fatal("allocated on canceled request")
	}
}
