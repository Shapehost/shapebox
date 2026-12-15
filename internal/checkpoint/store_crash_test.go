package checkpoint

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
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
		src := faultSources()
		switch os.Getenv("CHECKPOINT_STORE_CRASH_ARTIFACT") {
		case RootFileName:
			src.Root = &crashBoundaryReader{}
		case DataFileName:
			src.Data = &crashBoundaryReader{}
		case MemoryFileName:
			src.Memory = &crashBoundaryReader{}
		case StateFileName:
			src.State = &crashBoundaryReader{}
		default:
			t.Fatal("missing crash artifact")
		}
		_, err = s.Publish(context.Background(), m, src)
		t.Fatalf("unexpected publication return: %v", err)
	}
	for i, item := range artifactList(fixtureManifest()) {
		t.Run(item.name, func(t *testing.T) { killPartialWriter(t, i) })
	}
}

func killPartialWriter(t *testing.T, index int) {
	s, root, m, _ := storeFixture(t)
	items := artifactList(m)
	name := items[index].name
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestStoreKilledWriterRetainsUncertainStage$")
	cmd.Env = append(os.Environ(),
		"CHECKPOINT_STORE_CRASH_ROOT="+root,
		"CHECKPOINT_STORE_CRASH_ARTIFACT="+name,
		"CHECKPOINT_STORE_CRASH_MANIFEST="+string(raw))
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
	before := make([]os.FileInfo, index+1)
	for i, item := range items[:index+1] {
		before[i], err = os.Lstat(filepath.Join(stage, item.name))
		if err != nil {
			t.Fatal(err)
		}
	}
	if before[index].Size() != 1024 {
		t.Fatalf("partial artifact: %v", before[index])
	}
	if _, err = os.Stat(filepath.Join(stage, "manifest.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("premature manifest: %v", err)
	}
	if err = cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	err = cmd.Wait()
	waited = true
	status, ok := cmd.ProcessState.Sys().(syscall.WaitStatus)
	if err == nil || !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL || ctx.Err() != nil {
		t.Fatalf("writer did not stop as requested: %v", err)
	}
	if _, err = s.Verify(context.Background(), m.CheckpointID, m.SHA256()); err == nil {
		t.Fatal("partial checkpoint verified")
	}
	denied := forbiddenReader{t}
	if _, err = s.Publish(context.Background(), m, Sources{denied, denied, denied, denied}); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatalf("uncertain stage adopted: %v", err)
	}
	next := m
	next.CheckpointID = strings.Repeat("9", 32)
	next.Source.Generation++
	if _, err = s.Publish(t.Context(), next, Sources{denied, denied, denied, denied}); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatalf("unattributed stage did not block next generation: %v", err)
	}
	for _, id := range []string{m.CheckpointID, next.CheckpointID} {
		if got := traceOf(t, root, id); got != (PublicationTrace{Stage: true}) {
			t.Fatalf("unexpected publication trace for %s: %+v", id, got)
		}
	}
	entries, err = os.ReadDir(root)
	if err != nil || len(entries) != 1 || entries[0].Name() != filepath.Base(stage) {
		t.Fatalf("unexpected store after retries: %v %v", entries, err)
	}
	entries, err = os.ReadDir(stage)
	if err != nil || len(entries) != len(before) {
		t.Fatalf("remaining artifacts: %v %v", entries, err)
	}
	for i, item := range items[:index+1] {
		path := filepath.Join(stage, item.name)
		after, err := os.Lstat(path)
		if err != nil || !after.Mode().IsRegular() || !os.SameFile(before[i], after) {
			t.Fatalf("%s replaced: %v", item.name, err)
		}
		want := item.artifact
		if i == index {
			want = Artifact{1024, artifactDigest([]byte(strings.Repeat("x", 1024)))}
		}
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		h := sha256.New()
		n, err := io.Copy(h, f)
		f.Close()
		if err != nil || n != want.Bytes || hex.EncodeToString(h.Sum(nil)) != want.SHA256 {
			t.Fatalf("%s changed after interruption: %v", item.name, err)
		}
	}
}
