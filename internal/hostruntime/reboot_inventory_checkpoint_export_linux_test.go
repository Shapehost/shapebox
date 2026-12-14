//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

func TestRebootInventoryCheckpointExportHold(t *testing.T) {
	q, suspended, resume, _, _ := inventoryCheckpointFixtureClaim(t, nil, false, false)
	root := q.FleetProfile.Workspace
	// Keep only the suspended source. No resume was requested in this history.
	if err := os.Remove(filepath.Join(root, "fleet", resume.Command.Identity.OperationID+".json")); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	before, err := InspectRecoveryInventory(ctx, q)
	if err != nil || !before.Valid() {
		t.Fatal("suspended source", err)
	}
	m := suspended.Manifest
	base := "fleet/" + q.Owners[0].OwnerOperationID + "/checkpoint-artifacts/"
	hold := checkpoint.ExportHold{CheckpointID: m.CheckpointID, ManifestSHA256: m.SHA256(), OperationID: strings.Repeat("3", 32), CommandSHA256: strings.Repeat("4", 64)}
	change := func(begin bool) {
		t.Helper()
		s, err := openTestOwnedCheckpointStore(filepath.Join(root, base))
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if begin {
			err = s.BeginExportHold(ctx, hold)
		} else {
			err = s.ReleaseExportHold(ctx, hold)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	change(true)
	name := base + m.CheckpointID + ".export-hold.json"
	expectCheckpointHistory(t, q, name, "checkpoint_export_history")
	change(false)
	after, err := InspectRecoveryInventory(ctx, q)
	if err != nil || after.SHA256() != before.SHA256() {
		t.Fatal("changed source after release", err)
	}
	// A malformed record must refuse just as a live one does.
	inventoryJSON(t, root, name, map[string]bool{"contradiction": true})
	expectCheckpointHistory(t, q, name, "checkpoint_export_history")
}

func expectCheckpointHistory(t *testing.T, q RecoveryInventoryRequest, name, reason string) {
	t.Helper()
	file := filepath.Join(q.FleetProfile.Workspace, name)
	before, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	for _, inspect := range []func(context.Context, RecoveryInventoryRequest) (RecoveryGraph, error){InspectRecoveryInventory, InspectTeardownInventory} {
		g, err := inspect(t.Context(), q)
		var refusal *RecoveryInventoryRefusal
		if !errors.As(err, &refusal) || !errors.Is(err, ErrRecoveryRequired) || refusal.Path != name || refusal.Reason != reason || g.Valid() {
			t.Errorf("want %s at %s, got %#v %v", reason, name, refusal, err)
		}
	}
	after, err := os.ReadFile(file)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("inventory changed evidence", err)
	}
}

func TestRebootInventoryCheckpointTransferHistory(t *testing.T) {
	q, add := inventoryFixture(t)
	owner := strings.Repeat("a", 32)
	add(owner, owner, 65536)
	q.Owners = []RecoveryOwnerClaim{{owner, strings.Repeat("d", 32), strings.Repeat("e", 32)}}
	base := "fleet/" + owner + "/checkpoint-artifacts/" + strings.Repeat("c", 32)
	// These markers have no installed writer yet. A name or phase is
	// sufficient to keep them out of the ordinary registration path.
	for _, tc := range []struct {
		name, reason string
		record       any
	}{
		{base + ".ownership.json", "checkpoint_export_history", map[string]any{"phase": "relinquished", "version": 1}},
		{base + ".ownership.json", RecoveryRefusalTransitionHistory, map[string]any{"phase": "relinquished", "version": 3}},
		{base + "/import.json", "checkpoint_import_history", map[string]any{"version": 1}},
	} {
		inventoryJSON(t, q.FleetProfile.Workspace, tc.name, tc.record)
		expectCheckpointHistory(t, q, tc.name, tc.reason)
		if err := os.Remove(filepath.Join(q.FleetProfile.Workspace, tc.name)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRebootInventoryCheckpointTransferPaths(t *testing.T) {
	owner := "fleet/" + strings.Repeat("a", 32) + "/"
	base := owner + "checkpoint-artifacts/"
	id := strings.Repeat("c", 32)
	for name, reason := range map[string]string{
		base + id + ".export-hold.json":                   "checkpoint_export_history",
		base + id + "/import.json":                        "checkpoint_import_history",
		base + id + ".ownership.json":                     "",
		base + id + "/manifest.json":                      "",
		base + id + "/nested/import.json":                 "",
		base + id + ".export-hold.json.bak":               "",
		base + "bad.export-hold.json":                     "",
		base + "bad/import.json":                          "",
		owner + "persistent-disks/" + id + "/import.json": "",
	} {
		err := RecoveryInventoryPathVerdict(name)
		if reason == "" {
			if err != nil {
				t.Errorf("%s unexpectedly classified: %v", name, err)
			}
			continue
		}
		var refusal *RecoveryInventoryRefusal
		if !errors.As(err, &refusal) || refusal.Path != name || refusal.Reason != reason {
			t.Errorf("%s got %#v", name, refusal)
		}
	}
}

func TestRebootInventoryRelinquishedOrdering(t *testing.T) {
	base := "fleet/" + strings.Repeat("a", 32) + "/checkpoint-artifacts/"
	first := base + strings.Repeat("1", 32) + ".ownership.json"
	second := base + strings.Repeat("2", 32) + ".ownership.json"
	phase := []byte(`{"phase":"relinquished"}`)
	s := recoveryInventorySnapshot{files: map[string]*recoveryInventoryFile{
		second:                      {raw: phase},
		first:                       {raw: phase},
		base + "bad.ownership.json": {raw: phase},
		base + strings.Repeat("0", 32) + ".collection-intent.json": {raw: phase},
	}}
	for _, want := range []string{first, second} {
		var refusal *RecoveryInventoryRefusal
		if err := s.refuseRelinquishedHistory(); !errors.As(err, &refusal) || refusal.Path != want || refusal.Reason != "checkpoint_export_history" {
			t.Fatalf("expected %s, got %v", want, err)
		}
		delete(s.files, want)
	}
	if err := s.refuseRelinquishedHistory(); err != nil {
		t.Fatal(err)
	}
}
