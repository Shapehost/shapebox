package main

import (
	"bytes"
	"github.com/shapehost/shapebox/internal/guestfile"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"testing"
)

func TestFileLocalIOBoundsAndNoOverwrite(t *testing.T) {
	// Resolve the test root on Darwin, where /var commonly aliases /private/var.
	dir, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	data := bytes.Repeat([]byte{0, 255}, guestfile.MaxFileBytes/2)
	input := filepath.Join(dir, "input")
	if e = os.WriteFile(input, data, 0600); e != nil {
		t.Fatal(e)
	}
	got, e := readUpload(input)
	if e != nil || !bytes.Equal(got, data) {
		t.Fatal("bounded binary read", e)
	}
	output := filepath.Join(dir, "output")
	if e = writeDownload(output, got); e != nil {
		t.Fatal(e)
	}
	info, e := os.Stat(output)
	if e != nil || info.Mode().Perm() != 0600 {
		t.Fatal("output permissions", e)
	}
	if writeDownload(output, []byte("replacement")) == nil {
		t.Fatal("overwrote existing output")
	}
	preserved, _ := os.ReadFile(output)
	if !bytes.Equal(preserved, data) {
		t.Fatal("output changed")
	}
	if e = os.WriteFile(input, make([]byte, guestfile.MaxFileBytes+1), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = readUpload(input); e == nil {
		t.Fatal("oversized input accepted")
	}
	link := filepath.Join(dir, "link")
	if e = os.Symlink(output, link); e != nil {
		t.Fatal(e)
	}
	if _, e = readUpload(link); e == nil {
		t.Fatal("input symlink followed")
	}
	if writeDownload(link, nil) == nil {
		t.Fatal("output symlink followed")
	}
	fifo := filepath.Join(dir, "fifo")
	if e = unix.Mkfifo(fifo, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = readUpload(fifo); e == nil {
		t.Fatal("FIFO accepted")
	}
	parent := filepath.Join(dir, "alias")
	if e = os.Symlink(dir, parent); e != nil {
		t.Fatal(e)
	}
	if _, e = readUpload(filepath.Join(parent, "output")); e == nil {
		t.Fatal("parent symlink followed")
	}
	empty := filepath.Join(dir, "empty")
	if e = writeDownload(empty, nil); e != nil {
		t.Fatal(e)
	}
	b, e := readUpload(empty)
	if e != nil || len(b) != 0 {
		t.Fatal("empty roundtrip", e)
	}
}
func TestFileInvalidIntervalDoesNotCreateStateOrOutput(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	output := filepath.Join(dir, "output")
	var out bytes.Buffer
	e := userCommandInput([]string{"file-get", "--origin", "http://127.0.0.1:1", "--dev-loopback", "--state-dir", state, "--name", "sample", "--output", output, "--interval", "0s"}, bytes.NewReader(nil), &out)
	if e == nil {
		t.Fatal("invalid interval accepted")
	}
	for _, p := range []string{state, output} {
		if _, e = os.Stat(p); !os.IsNotExist(e) {
			t.Fatal("invalid request created local files")
		}
	}
}
