package checkpoint

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The second Read occurs only after Publish has written the first chunk.
// Blocking here models process death with an incomplete, unpublished artifact.
type crashBoundaryReader struct{ first bool }

func (r *crashBoundaryReader) Read(p []byte) (int, error) {
	if !r.first {
		r.first = true
		n := 1024
		if len(p) < n {
			n = len(p)
		}
		for i := 0; i < n; i++ {
			p[i] = 'x'
		}
		return n, nil
	}
	fmt.Println("partial-written")
	time.Sleep(time.Minute)
	return 0, errors.New("crash boundary deadline")
}
func TestStoreKilledWriterRetainsUncertainStage(t *testing.T) {
	if root := os.Getenv("CHECKPOINT_STORE_CRASH_ROOT"); root != "" {
		var m Manifest
		if err := json.Unmarshal([]byte(os.Getenv("CHECKPOINT_STORE_CRASH_MANIFEST")), &m); err != nil {
			t.Fatal(err)
		}
		s, err := Open(root, testOwner())
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		_, err = s.Publish(context.Background(), m, Sources{Root: &crashBoundaryReader{}})
		t.Fatalf("unexpected publication return: %v", err)
	}
	s, root, m, _ := storeFixture(t)
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestStoreKilledWriterRetainsUncertainStage$")
	cmd.Env = append(os.Environ(), "CHECKPOINT_STORE_CRASH_ROOT="+root, "CHECKPOINT_STORE_CRASH_MANIFEST="+string(raw))
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	defer func() {
		if !waited {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || line != "partial-written\n" {
		t.Fatalf("boundary %q: %v", line, err)
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 1 || !strings.HasPrefix(entries[0].Name(), ".checkpoint-stage-") {
		t.Fatalf("staging inventory: %v %v", entries, err)
	}
	stage := filepath.Join(root, entries[0].Name())
	info, err := os.Stat(filepath.Join(stage, RootFileName))
	if err != nil || info.Size() != 1024 {
		t.Fatalf("partial artifact: %v %v", info, err)
	}
	if _, err = os.Stat(filepath.Join(stage, "manifest.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("premature manifest: %v", err)
	}
	if err = cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	err = cmd.Wait()
	waited = true
	if err == nil {
		t.Fatal("writer unexpectedly succeeded")
	}
	if _, err = s.Verify(context.Background(), m.CheckpointID, m.SHA256()); err == nil {
		t.Fatal("partial checkpoint verified")
	}
	denied := forbiddenReader{t}
	if _, err = s.Publish(context.Background(), m, Sources{denied, denied, denied, denied}); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatalf("uncertain stage adopted: %v", err)
	}
	after, err := os.Stat(filepath.Join(stage, RootFileName))
	if err != nil || !os.SameFile(info, after) || after.Size() != 1024 {
		t.Fatalf("uncertain artifact changed: %v", err)
	}
}
