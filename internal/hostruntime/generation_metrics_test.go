package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestGenerationMeasurementFreshHashAndPrivateLabels(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private-token-artifact")
	raw := []byte("original bytes")
	if e := os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	digest := sha256.Sum256(raw)
	a := Artifact{Path: path, SHA256: hex.EncodeToString(digest[:])}
	m := &GenerationMetrics{}
	run := func() error {
		_, e := m.Measure(context.Background(), "export", func(ctx context.Context) (GenerationObservation, error) {
			return GenerationObservation{}, verifyArtifact(generationArtifactContext(ctx, 3), a)
		})
		return e
	}
	if e := run(); e != nil {
		t.Fatal(e)
	}
	original, e := os.Stat(path)
	if e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(path, []byte("modified bytes"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Chtimes(path, original.ModTime(), original.ModTime()); e != nil {
		t.Fatal(e)
	}
	changed, e := os.Stat(path)
	if e != nil || changed.Size() != original.Size() || !changed.ModTime().Equal(original.ModTime()) {
		t.Fatal("same-size restored-timestamp precondition failed", e)
	}
	if e := run(); e == nil {
		t.Fatal("measurement reused old validation")
	}
	v := m.Snapshot()
	if v.Operations[1].Count != 2 || v.Artifacts[1][3].Bytes != uint64(len(raw)+len("modified bytes")) || v.Artifacts[1][3].Outcomes[0] != 1 || v.Artifacts[1][3].Outcomes[1] != 1 {
		t.Fatal(v)
	}
	encoded, _ := json.Marshal(v)
	if strings.Contains(string(encoded), path) || strings.Contains(string(encoded), a.SHA256) {
		t.Fatal("private metadata leaked")
	}
}
func TestGenerationMeasurementConcurrentCancellationDoesNotHoldCollectorLock(t *testing.T) {
	m := &GenerationMetrics{}
	ctx, cancel := context.WithCancel(context.Background())
	entered := make(chan struct{}, 2)
	var group sync.WaitGroup
	for i := 0; i < 2; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			_, err := m.Measure(ctx, "untrusted-path-secret", func(ctx context.Context) (GenerationObservation, error) {
				entered <- struct{}{}
				<-ctx.Done()
				return GenerationObservation{}, ctx.Err()
			})
			if !errors.Is(err, context.Canceled) {
				t.Error(err)
			}
		}()
	}
	<-entered
	<-entered
	v := m.Snapshot()
	if v.Active != 2 || v.MaxActive != 2 {
		t.Fatal(v)
	}
	cancel()
	group.Wait()
	v = m.Snapshot()
	if v.Active != 0 || v.Operations[3].Outcomes[2] != 2 {
		t.Fatal(v)
	}
}
