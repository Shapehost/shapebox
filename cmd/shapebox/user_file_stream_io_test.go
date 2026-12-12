package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func streamTestDir(t *testing.T) string {
	t.Helper()
	p, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	return p
}
func TestStreamUploadStableFDAndBounds(t *testing.T) {
	dir := streamTestDir(t)
	p := filepath.Join(dir, "input")
	data := bytes.Repeat([]byte("payload"), 10000)
	if e := os.WriteFile(p, data, 0600); e != nil {
		t.Fatal(e)
	}
	f, size, hash, e := openStreamUpload(context.Background(), p)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	sum := sha256.Sum256(data)
	if size != int64(len(data)) || hash != hex.EncodeToString(sum[:]) {
		t.Fatal("hash/size differs")
	}
	if e = os.Rename(p, p+"-original"); e != nil {
		t.Fatal(e)
	}
	os.WriteFile(p, []byte("replacement"), 0600)
	head := make([]byte, 7)
	if _, e = f.Read(head); e != nil || string(head) != "payload" {
		t.Fatal("path substitution changed input")
	}
	large := filepath.Join(dir, "large")
	lf, _ := os.Create(large)
	lf.Truncate((64 << 20) + 1)
	lf.Close()
	if _, _, _, e = openStreamUpload(context.Background(), large); e == nil {
		t.Fatal("oversize allowed")
	}
	link := filepath.Join(dir, "link")
	os.Symlink(p, link)
	if _, _, _, e = openStreamUpload(context.Background(), link); e == nil {
		t.Fatal("symlink allowed")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, _, e = openStreamUpload(ctx, p); e == nil {
		t.Fatal("canceled hash allowed")
	}
}
func TestStreamDownloadAtomicCreateOnlyAndCleanup(t *testing.T) {
	dir := streamTestDir(t)
	p := filepath.Join(dir, "out")
	d, e := newStreamDownload(p)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(p); !os.IsNotExist(e) {
		t.Fatal("output visible before commit")
	}
	// The temporary file beside the output carries the product's name.
	if !strings.HasPrefix(d.temp, ".shapebox-download-") || len(d.temp) != len(".shapebox-download-")+32 {
		t.Fatalf("temporary name %q", d.temp)
	}
	if st, e := os.Lstat(filepath.Join(dir, d.temp)); e != nil || !st.Mode().IsRegular() {
		t.Fatal("temporary file missing", e)
	}
	d.file.Write([]byte("verified"))
	if e = d.publish(); e != nil {
		t.Fatal(e)
	}
	if e = d.close(); e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(p)
	if e != nil || string(raw) != "verified" {
		t.Fatal("output differs")
	}
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0600 {
		t.Fatal("output not private")
	}
	if _, e = newStreamDownload(p); e == nil {
		t.Fatal("existing output passed preflight")
	}
	// A destination created after preflight must still never be overwritten.
	racePath := filepath.Join(dir, "race")
	d, e = newStreamDownload(racePath)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(racePath, []byte("existing"), 0600); e != nil {
		t.Fatal(e)
	}
	d.file.Write([]byte("overwrite"))
	if e = d.publish(); e == nil {
		t.Fatal("overwritten")
	}
	if e = d.close(); e != nil {
		t.Fatal(e)
	}
	raw, _ = os.ReadFile(p)
	if string(raw) != "verified" {
		t.Fatal("existing changed")
	}
	d, e = newStreamDownload(filepath.Join(dir, "aborted"))
	if e != nil {
		t.Fatal(e)
	}
	temp := filepath.Join(dir, d.temp)
	d.file.Write([]byte("partial"))
	if e = d.close(); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(temp); !os.IsNotExist(e) {
		t.Fatal("partial retained")
	}
}
func TestStreamDownloadDoesNotDeleteSubstitutedStaging(t *testing.T) {
	dir := streamTestDir(t)
	d, e := newStreamDownload(filepath.Join(dir, "out"))
	if e != nil {
		t.Fatal(e)
	}
	temp := filepath.Join(dir, d.temp)
	if e = os.Rename(temp, temp+"-owned"); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(temp, []byte("foreign"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = d.publish(); e == nil {
		t.Fatal("substitution published")
	}
	if e = d.close(); e == nil {
		t.Fatal("substitution cleanup accepted")
	}
	raw, e := os.ReadFile(temp)
	if e != nil || string(raw) != "foreign" {
		t.Fatal("foreign path deleted")
	}
}

func TestStreamExistingOutputRejectedBeforeClientState(t *testing.T) {
	dir := streamTestDir(t)
	output := filepath.Join(dir, "out")
	state := filepath.Join(dir, "state")
	if e := os.WriteFile(output, []byte("original"), 0600); e != nil {
		t.Fatal(e)
	}
	var stdout bytes.Buffer
	e := userFileStreamCommand([]string{"file-download", "--origin", "http://127.0.0.1:1", "--dev-loopback", "--state-dir", state, "--output", output, "--name", "sample", "--request", "retry"}, &stdout)
	if e == nil || stdout.Len() != 0 {
		t.Fatal("existing output admitted")
	}
	if _, e = os.Stat(state); !os.IsNotExist(e) {
		t.Fatal("client state created before refusal")
	}
}

func TestStreamDownloadRejectsModeAndHardlinkBeforePublication(t *testing.T) {
	for _, kind := range []string{"mode", "link"} {
		t.Run(kind, func(t *testing.T) {
			dir := streamTestDir(t)
			d, e := newStreamDownload(filepath.Join(dir, "out"))
			if e != nil {
				t.Fatal(e)
			}
			if kind == "mode" {
				if e = d.file.Chmod(0644); e != nil {
					t.Fatal(e)
				}
			} else {
				if e = os.Link(filepath.Join(dir, d.temp), filepath.Join(dir, "alias")); e != nil {
					t.Fatal(e)
				}
			}
			if d.owned() {
				t.Fatal("unsafe staging reported owned")
			}
			if e = d.publish(); e == nil {
				t.Fatal("unsafe staging published")
			}
			if e = d.close(); e == nil {
				t.Fatal("unsafe staging silently removed")
			}
			if _, e = os.Stat(filepath.Join(dir, "out")); !os.IsNotExist(e) {
				t.Fatal("output appeared")
			}
		})
	}
}
