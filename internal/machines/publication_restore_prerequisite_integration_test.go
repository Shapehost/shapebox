//go:build integration

package machines

import (
	"errors"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestPublicationRestoreMissingBootPrerequisite(t *testing.T) {
	s, db, ctx, cert, snap, backend := publicationFixture(t)
	if snap.Command.InitrdSHA256 != "" {
		t.Fatal("requires a capture without an initramfs")
	}
	p, _, err := s.CreatePublication(ctx, "operator", "project", snap.ID, "publish", backend)
	if err != nil {
		t.Fatal(err)
	}
	export, err := s.NextPublication(ctx, cert, backend)
	if err != nil || export == nil {
		t.Fatal(err)
	}
	completion, _, err := s.CompletePublication(ctx, cert, PublicationResult{Command: *export, ManifestSHA256: strings.Repeat("e", 64)})
	if err != nil {
		t.Fatal(err)
	}
	check := func(state string) {
		t.Helper()
		v, err := s.SnapshotRecovery(ctx, "operator", "project", backend)
		if err != nil || len(v.Publications) != 1 {
			t.Fatal("missing recovery", err)
		}
		item := v.Publications[0]
		if item.Publication.State != state || item.RemoteReservedMiB != 256 {
			t.Fatal("wrong publication or charge")
		}
		if action := item.Actions["restore"]; action.Eligible || !strings.Contains(action.Reason, "pinned immutable initramfs") {
			t.Error(state, "missing prerequisite", action)
		}
		if got, replayed, err := s.RestorePublication(ctx, "operator", "project", p.ID, "restore", backend); got.ID != "" || replayed || !errors.Is(err, ErrSnapshotInitramfsRequired) || !errors.Is(err, ErrNoCapacity) {
			t.Error(state, "missing typed refusal", err)
		}
	}
	check("verified")
	receipt := hostruntime.ExportStatus{Version: 1, Command: *export, CommandSHA256: export.SHA256(), State: "released", Decision: &completion.Decision}
	if _, _, err = s.CompletePublicationRelease(ctx, cert, receipt); err != nil {
		t.Fatal(err)
	}
	op, _, err := s.DeleteSnapshot(ctx, "operator", "project", snap.ID, "cleanup")
	if err != nil {
		t.Fatal(err)
	}
	result := hostruntime.SnapshotResult{Version: 1, OperationID: op.OperationID, CommandSHA256: op.CommandSHA256, SnapshotID: snap.ID, State: "deleted", Manifest: snap.Manifest, ManifestSHA256: snap.ManifestSHA256}
	if _, _, err = s.CompleteSnapshot(ctx, cert, result); err != nil {
		t.Fatal(err)
	}
	check("released")
	if _, _, err := s.RestorePublication(ctx, "viewer", "project", p.ID, "restore", backend); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("viewer", err)
	}
	backend.Enabled = false
	if _, _, err := s.RestorePublication(ctx, "operator", "project", p.ID, "restore", backend); err != ErrNoCapacity {
		t.Fatal("disabled backend", err)
	}
	var untouched bool
	if err := db.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT FROM operations WHERE action='machine.restore.publication')
 AND NOT EXISTS(SELECT FROM publication_restore_references)
 AND (SELECT count(*) FROM machines)=1
 AND (SELECT count(*) FROM machine_reservations)=1`).Scan(&untouched); err != nil || !untouched {
		t.Error("restore side effects", err)
	}
}
