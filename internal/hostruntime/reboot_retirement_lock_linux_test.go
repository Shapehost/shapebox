//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func TestRebootRetirementInventoryHoldsFleetExclusion(t *testing.T) {
	q, add := inventoryFixture(t)
	owner := strings.Repeat("a", 32)
	add(owner, owner, 65536)
	q.Owners = []RecoveryOwnerClaim{{owner, strings.Repeat("d", 32), strings.Repeat("e", 32)}}
	called := false
	refusal := errors.New("callback refusal")
	_, err := inspectRecoveryInventoryHeld(context.Background(), q, func(g RecoveryGraph) error {
		called = true
		for _, dir := range []string{q.FleetProfile.Workspace, filepath.Join(q.FleetProfile.Workspace, "fleet"), filepath.Join(q.FleetProfile.Workspace, "fleet", owner)} {
			f, e := persistentLock(dir)
			if e == nil {
				f.Close()
				t.Fatal("ordinary writer acquired retained lock")
			}
		}
		return refusal
	})
	if !called || !errors.Is(err, refusal) {
		t.Fatal("callback/error lost", err)
	}
	f, err := persistentLock(filepath.Join(q.FleetProfile.Workspace, "fleet"))
	if err != nil {
		t.Fatal("lock leaked", err)
	}
	f.Close()
}
