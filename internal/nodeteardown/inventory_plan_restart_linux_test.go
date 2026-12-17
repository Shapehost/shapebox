//go:build integration

package nodeteardown

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func requirePairedScratch(t *testing.T) {
	t.Helper()
	if dir := os.Getenv("GOTMPDIR"); dir != "" && dir != "/root" {
		t.Fatal("unexpected paired record scratch root")
	}
	var root, scratch unix.Statfs_t
	var st unix.Stat_t
	if os.Getenv("SHAPEBOX_TEST_ISOLATED_TEARDOWN") != "1" || os.Geteuid() != 0 || os.TempDir() != "/root" ||
		unix.Statfs("/", &root) != nil || root.Flags&unix.ST_RDONLY == 0 ||
		unix.Statfs("/root", &scratch) != nil || scratch.Type != unix.TMPFS_MAGIC ||
		unix.Lstat("/root", &st) != nil || st.Mode != unix.S_IFDIR|0700 || st.Uid != 0 || st.Gid != 0 {
		t.Fatal("requires the isolated teardown container and private /root tmpfs")
	}
}

// The writer receives only the bounded record on stdin. A fresh
// reviewer must reopen the file after the writer exits, with no shared fd.
func writePairedRecord(t *testing.T, ctx context.Context, dir string, raw []byte) {
	t.Helper()
	requirePairedScratch(t)
	if len(raw) == 0 || len(raw) > maxPairedRecordBytes {
		t.Fatal("invalid paired record size")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestPairedRecordWriter$", "-test.v")
	cmd.Dir = filepath.Join(dir, "record")
	if err := os.Mkdir(cmd.Dir, 0700); err != nil {
		t.Fatal(err)
	}
	cmd.Env = []string{"TMPDIR=/root", "SHAPEBOX_TEST_ISOLATED_TEARDOWN=1", "SHAPEBOX_TEST_PAIRED_WRITER=1"}
	cmd.Stdin = bytes.NewReader(raw)
	out, err := cmd.Output()
	if err != nil || !bytes.Contains(out, []byte("\n--- PASS: TestPairedRecordWriter (")) {
		t.Fatal("paired record writer did not pass", err)
	}
	if !bytes.Equal(readPairedRecord(t, dir), raw) {
		t.Fatal("writer changed review")
	}
}
func readPairedRecord(t *testing.T, dir string) []byte {
	t.Helper()
	path := filepath.Join(dir, "record", "review")
	var st unix.Stat_t
	if unix.Lstat(path, &st) != nil || st.Mode != unix.S_IFREG|0600 || st.Uid != 0 || st.Gid != 0 || st.Nlink != 1 {
		t.Fatal("unexpected paired record metadata")
	}
	got, err := ReadProtectedFile(path, int64(maxPairedRecordBytes))
	if err != nil || len(got) == 0 {
		t.Fatal("paired record readback failed", err)
	}
	return got
}

func TestPairedRecordWriter(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_PAIRED_WRITER") != "1" {
		t.Skip("requires paired review parent")
	}
	requirePairedScratch(t)
	dir, err := os.Getwd()
	if err != nil || filepath.Base(dir) != "record" || filepath.Dir(filepath.Dir(filepath.Dir(dir))) != "/root" || !trustedChain(dir) {
		t.Fatal("expected a disposable review directory")
	}
	mount, err := statxMountID(unix.AT_FDCWD, "/root")
	current, other := statxMountID(unix.AT_FDCWD, dir)
	entries, errRead := os.ReadDir(dir)
	if err != nil || other != nil || mount != current || errRead != nil || len(entries) != 0 {
		t.Fatal("expected an empty directory on the private tmpfs")
	}
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, int64(maxPairedRecordBytes)+1))
	if err != nil || len(raw) == 0 || len(raw) > maxPairedRecordBytes {
		t.Fatal("invalid paired record input")
	}
	if err := WritePlanFile(filepath.Join(dir, "review"), raw, nil); err != nil {
		t.Fatal(err)
	}
}
