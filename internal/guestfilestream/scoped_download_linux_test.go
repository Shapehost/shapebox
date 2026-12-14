//go:build linux

package guestfilestream

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

type interruptedDownload struct{}

func (interruptedDownload) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
func (interruptedDownload) Close() error              { return nil }

// The same transfer reads only its immutable spool after interruption. A new
// transfer must reevaluate the basename against the current workspace.
func TestScopedDownloadSymlinkSwapAfterInterruption(t *testing.T) {
	e, root := engineFixture(t)
	ctx := t.Context()
	get := engineCommand("1", nil)
	get.Action, get.ContentSHA256, get.MaxBytes = ActionGet, "", MaxFileBytes
	workspace := filepath.Join(root, "workspace")
	if err := os.Mkdir(workspace, 0755); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(workspace, get.Name)
	if err := os.WriteFile(source, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	d, err := e.Prepare(ctx, get)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := e.Read(ctx, get, d, interruptedDownload{}); !errors.Is(err, ErrUncertain) || r.State != "" {
		t.Fatal("interruption produced a receipt", err)
	}
	outside := filepath.Join(root, "outside")
	if err := os.WriteFile(outside, []byte("foreign"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(source, source+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, source); err != nil {
		t.Fatal(err)
	}
	out := &bufferCloser{}
	if r, err := e.Read(ctx, get, d, out); err != nil || r.State != "streamed" || out.String() != "original" {
		t.Fatal("retry departed from the original spool", err)
	}
	if r, err := e.Release(ctx, get); err != nil || r.State != "released" {
		t.Fatal("release", err)
	}
	if _, err := e.Read(ctx, get, d, &bufferCloser{}); err == nil {
		t.Fatal("released bytes remained readable")
	}
	next := engineCommand("2", nil)
	next.Action, next.ContentSHA256, next.MaxBytes = ActionGet, "", MaxFileBytes
	if _, err := e.Prepare(ctx, next); err == nil {
		t.Fatal("new download followed substituted symlink")
	}
	if target, err := os.Readlink(source); err != nil || target != outside {
		t.Fatal("cleanup changed the replacement link", err)
	}
	if data, err := os.ReadFile(outside); err != nil || string(data) != "foreign" {
		t.Fatal("cleanup affected an unrelated file", err)
	}
}
