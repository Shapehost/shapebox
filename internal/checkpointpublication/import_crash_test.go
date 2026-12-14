package checkpointpublication

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const importCrashEnv = "SHAPEBOX_IMPORT_SCRATCH_TEST_CHILD"

// Only the parent opens test files. The child receives scratch descriptors
// and a bounded synthetic body. It dies before closing or acknowledging.
func runImportCrashWriter(t *testing.T, boundary string) {
	t.Helper()
	file := os.NewFile(3, "scratch data")
	parent := os.NewFile(4, "scratch parent")
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, maxImportRecordBytes+1))
	if err != nil || len(raw) == 0 || len(raw) > maxImportRecordBytes {
		t.Fatal("child input", err)
	}
	if n, err := file.WriteAt(raw, 0); err != nil || n != len(raw) {
		t.Fatal(n, err)
	}
	if err := file.Sync(); err != nil {
		t.Fatal(err)
	}
	if boundary == "journal" {
		fd := int(parent.Fd())
		if err := unix.Renameat(fd, "progress.next", fd, "progress"); err != nil {
			t.Fatal(err)
		}
	}
	if err := parent.Sync(); err != nil {
		t.Fatal(err)
	}
	fmt.Println("synced", boundary)
	if err := unix.Kill(os.Getpid(), unix.SIGKILL); err != nil {
		t.Fatal(err)
	}
	t.Fatal("writer survived kill")
}

func crashImportWriter(t *testing.T, name string, raw []byte, boundary string) {
	t.Helper()
	file, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	parent, err := os.Open(filepath.Dir(name))
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestImportReplay$", "-test.count=1")
	cmd.Env = []string{importCrashEnv + "=" + boundary, "GOMAXPROCS=2"}
	cmd.Stdin = bytes.NewReader(raw)
	cmd.ExtraFiles = []*os.File{file, parent}
	output, err := cmd.CombinedOutput()
	if cmd.ProcessState == nil {
		t.Fatal("child did not start", err)
	}
	status, ok := cmd.ProcessState.Sys().(syscall.WaitStatus)
	if !ok || err == nil || !status.Signaled() || status.Signal() != syscall.SIGKILL || ctx.Err() != nil ||
		string(output) != "synced "+boundary+"\n" {
		t.Fatalf("missed crash boundary %q: %v %q", boundary, err, output)
	}
}
