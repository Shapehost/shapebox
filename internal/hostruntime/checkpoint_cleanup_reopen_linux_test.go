//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func checkReopenedCleanupHold(t *testing.T, f *PersistentFleet, workspace string, target CleanupDamageTarget, valid bool) {
	t.Helper()
	restarted := &PersistentFleet{ctx: t.Context(), p: f.p, dir: f.dir, limits: f.limits, managers: map[string]*PersistentManager{}}
	before := strictDamageTree(t, workspace)
	first, err := restarted.reopenCleanupHold(t.Context(), target)
	if valid {
		raw, readErr := os.ReadFile(filepath.Join(workspace, "checkpoint-deletions", cleanupHoldName))
		var hold cleanupHold
		if err != nil || readErr != nil || decode(raw, &hold) != nil || first == "" || first != hold.Challenge {
			t.Fatal("lost original cleanup marker after restart", err, readErr)
		}
		latest := strings.Repeat("cd", 16)
		for _, due := range []bool{false, true} {
			state := "pending"
			if due {
				state = "recorded"
			}
			next, err := restarted.recoverCleanupContinuation(t.Context(), target, func(call context.Context, query []byte) (io.ReadCloser, error) {
				lock, err := persistentLock(workspace)
				if err != nil {
					t.Fatal("status request held workspace lock", err)
				}
				lock.Close()
				raw, err := json.Marshal(cleanupProgress{first, latest, state, due})
				if err != nil {
					return nil, err
				}
				return io.NopCloser(bytes.NewReader(raw)), nil
			})
			if due {
				if err != nil || next == nil || *next != (cleanupContinuation{first, latest}) {
					t.Fatal("lost chain position", err)
				}
			} else if next != nil || !errors.Is(err, ErrRecoveryRequired) {
				t.Fatal("continued pending hold", err)
			}
		}
		other := target
		other.Cleanup.OperationID = strings.Repeat("34", 16)
		if !other.Valid() {
			t.Fatal("invalid alternate delete")
		}
		if got, err := restarted.reopenCleanupHold(t.Context(), other); got != "" || !errors.Is(err, ErrRecoveryRequired) {
			t.Fatal("recovered challenge for another delete", err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if got, err := restarted.reopenCleanupHold(ctx, target); got != "" || err == nil {
			t.Fatal("returned challenge after cancellation")
		}
	} else if first != "" || !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("recovered missing or corrupt cleanup marker", err)
	}
	if !slices.Equal(before, strictDamageTree(t, workspace)) || len(restarted.checkpointActivities) != 0 || len(restarted.managers) != 0 {
		t.Fatal("marker recovery changed workspace or leaked activity")
	}
}
