//go:build integration

package machines

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestSnapshotRecoveryNeedsVerifiedExportReceipt(t *testing.T) {
	s, db, ctx, _, snap, p, backend := publicationRestoreFixture(t)
	target, _, err := s.RestorePublication(ctx, "operator", "project", p.ID, "existing-import", backend)
	if err != nil {
		t.Fatal(err)
	}
	// One active import per node. A second target ensures capacity cannot
	// hide an inconsistent export receipt at admission.
	reassignmentFixture(t, db, ctx)
	if err := s.ConfigureCapacity(ctx, "admin", "node-b", Capacity{VCPUs: 4, MemoryMiB: 4096, DiskMiB: 4096}); err != nil {
		t.Fatal(err)
	}
	var command, completion []byte
	var digest string
	if err = db.QueryRowContext(ctx, `SELECT command,command_sha256,completion FROM snapshot_publication_dispatch WHERE publication_id=$1`, p.ID).Scan(&command, &digest, &completion); err != nil {
		t.Fatal(err)
	}
	check := func(t *testing.T, eligible bool) {
		t.Helper()
		view, err := s.SnapshotRecovery(ctx, "operator", "project", backend)
		if err != nil || len(view.Snapshots) != 1 || len(view.Publications) != 1 || len(view.Restores) != 1 {
			t.Fatal("incomplete recovery view", err)
		}
		item, ref := view.Publications[0], view.Restores[0]
		if !view.Snapshots[0].LocalAvailable || view.Snapshots[0].Snapshot.ID != snap.ID || item.Publication.ID != p.ID || item.RemoteReservedMiB != p.RemoteMiB || item.StagingReservedMiB != 0 || item.RestoreReferences != 1 || ref.MachineID != target.ID || !ref.ReferenceHeld || ref.StagingReservedMiB != PublicationStagingMiB {
			t.Fatal("changed dependency or reservation")
		}
		if action := item.Actions["restore"]; action.Eligible != eligible || (!eligible && !strings.Contains(action.Reason, "verification")) {
			t.Error("wrong restore eligibility", action)
		}
		if raw, err := json.Marshal(view); err != nil || bytes.Contains(raw, []byte("PRIVATE_PAYLOAD")) {
			t.Fatal("unexpected recovery payload", err)
		}
	}
	check(t, true)
	t.Run("source disk mismatch", func(t *testing.T) {
		// The catalog, export command and verification receipt agree with
		// each other, but describe different bytes from the captured pair.
		var export hostruntime.ExportCommand
		var receipt PublicationCompletion
		if err := json.Unmarshal(command, &export); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(completion, &receipt); err != nil {
			t.Fatal(err)
		}
		write := func() {
			t.Helper()
			receipt.CommandSHA256 = export.SHA256()
			receipt.Decision.CommandSHA256 = receipt.CommandSHA256
			if !receipt.ValidFor(export) {
				t.Fatal("invalid fixture receipt")
			}
			encode := func(value any) string {
				t.Helper()
				raw, err := json.Marshal(value)
				if err != nil {
					t.Fatal(err)
				}
				return string(raw)
			}
			if _, err := db.ExecContext(ctx, `WITH changed AS (
				UPDATE snapshot_publications SET source_spec=$2 WHERE id=$1 RETURNING id
			) UPDATE snapshot_publication_dispatch SET command=$3,command_sha256=$4,completion=$5
			WHERE publication_id IN (SELECT id FROM changed)`, p.ID, encode(export.Source), encode(export), export.SHA256(), encode(receipt)); err != nil {
				t.Fatal(err)
			}
		}
		export.Source.Root.SHA256 = strings.Repeat("c", 64)
		if export.Source.Root.SHA256 == snap.Manifest.Root.SHA256 {
			t.Fatal("fixture needs a different root digest")
		}
		write()
		defer func() {
			export.Source = p.Source
			write()
			check(t, true)
		}()
		check(t, false)
		if m, replay, err := s.RestorePublication(ctx, "operator", "project", p.ID, "next-import", backend); !errors.Is(err, ErrConflict) || replay || m.ID != "" {
			t.Fatal("admitted a mismatched disk pair", err)
		}
		check(t, false) // Refusal must preserve the existing import and all holds.
	})
	for name, change := range map[string]string{
		"command":             `command='{"error":"PRIVATE_PAYLOAD"}'`,
		"command digest":      `command_sha256=repeat('0',64)`,
		"completion":          `completion='{"error":"PRIVATE_PAYLOAD"}'`,
		"oversize completion": `completion=completion||jsonb_build_object('error',repeat('PRIVATE_PAYLOAD',6000))`,
		"wrong receipt":       `completion=released_completion`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := db.ExecContext(ctx, "UPDATE snapshot_publication_dispatch SET "+change+" WHERE publication_id=$1", p.ID); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if _, err := db.ExecContext(ctx, `UPDATE snapshot_publication_dispatch SET command=$2,command_sha256=$3,completion=$4 WHERE publication_id=$1`, p.ID, string(command), digest, string(completion)); err != nil {
					t.Fatal(err)
				}
				check(t, true)
			}()
			check(t, false)
			if m, replay, err := s.RestorePublication(ctx, "operator", "project", p.ID, "next-import", backend); !errors.Is(err, ErrConflict) || replay || m.ID != "" {
				t.Fatal("restore of unverified publication", err)
			}
		})
	}
	if m, replay, err := s.RestorePublication(ctx, "operator", "project", p.ID, "next-import", backend); err != nil || replay || m.NodeID != "node-b" {
		t.Fatal("restore after verification evidence recovered", err)
	}
}
