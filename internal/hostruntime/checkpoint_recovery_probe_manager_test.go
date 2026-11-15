package hostruntime

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func probeTree(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		value := fmt.Sprintf("%v:%d:%d", info.Mode(), info.Size(), info.ModTime().UnixNano())
		if info.Mode().IsRegular() && info.Size() <= 65536 {
			b, e := os.ReadFile(path)
			if e != nil {
				return e
			}
			value += fmt.Sprintf(":%x", sha256.Sum256(b))
		}
		out[path] = value
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}
func TestCheckpointRecoveryProbeReadOnlyAndExact(t *testing.T) {
	m, c, g := deadResumeFixture(t)
	now := time.Now().UTC()
	q := CheckpointRecoveryProbe{Version: 1, ChallengeID: strings.Repeat("8", 32), Resume: g.resumed[c.StartOperationID], IssuedAt: now, ExpiresAt: now.Add(25 * time.Second)}
	if !q.Valid() {
		t.Fatal("probe fixture invalid")
	}
	before := probeTree(t, m.p.Workspace)
	calls := 0
	validate := func(context.Context, Profile, PersistentOwnership, LaunchedOwnership) error { calls++; return nil }
	result, err := m.probeCheckpointRecovery(context.Background(), q, validate)
	if err != nil || !result.ValidFor(q) || calls != 1 {
		t.Fatal("read-only probe", err, calls)
	}
	if !reflect.DeepEqual(before, probeTree(t, m.p.Workspace)) {
		t.Fatal("probe mutated retained files")
	}
	for _, kind := range []string{"receipt", "expired", "live", "cancel", "shutdown"} {
		t.Run(kind, func(t *testing.T) {
			candidate := q
			ctx := context.Background()
			proof := validate
			switch kind {
			case "receipt":
				candidate.Resume.CompletedAt = candidate.Resume.CompletedAt.Add(time.Nanosecond)
			case "expired":
				candidate.IssuedAt = now.Add(-time.Minute)
				candidate.ExpiresAt = now.Add(-time.Second)
			case "live":
				proof = func(context.Context, Profile, PersistentOwnership, LaunchedOwnership) error { return ErrBusy }
			case "cancel":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				defer cancel()
				proof = func(context.Context, Profile, PersistentOwnership, LaunchedOwnership) error { cancel(); return nil }
			case "shutdown":
				dir := filepath.Join(m.p.Workspace, "persistent-shutdown")
				if err := os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
				defer os.RemoveAll(dir)
				if err := os.WriteFile(filepath.Join(dir, c.StartOperationID+".intent.json"), []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			baseline := probeTree(t, m.p.Workspace)
			if _, err := m.probeCheckpointRecovery(ctx, candidate, proof); err == nil {
				t.Fatal("unsafe probe accepted")
			}
			if !reflect.DeepEqual(baseline, probeTree(t, m.p.Workspace)) {
				t.Fatal("refused probe mutated files")
			}
		})
	}
}
