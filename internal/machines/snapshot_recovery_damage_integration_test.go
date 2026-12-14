//go:build integration

package machines

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestSnapshotRecoveryIsolatesDamagedManifest(t *testing.T) {
	s, db, ctx, cert, c := snapshotFixture(t, true, true)
	healthy := snapshotReady(t, s, ctx, cert, c, "healthy")
	broken := snapshotReady(t, s, ctx, cert, c, "damaged")
	if err := s.ConfigurePublicationQuota(ctx, "admin", "project", PublicationQuota{RemoteMiB: 2048, PendingLimit: 8}); err != nil {
		t.Fatal(err)
	}
	backend := PublicationBackend{ID: "lab-store", ConfigSHA256: strings.Repeat("a", 64), Scope: "local", Enabled: true}
	if _, _, err := s.CreatePublication(ctx, "operator", "project", broken.ID, "existing-export", backend); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.RestoreSnapshot(ctx, "operator", "project", broken.ID, "existing-fork"); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(broken.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	for name, query := range map[string]string{
		"wrong shape":     `manifest='{"error":"PRIVATE_PAYLOAD"}'`,
		"wrong disk type": `manifest=jsonb_set(manifest,'{data,bytes}','"PRIVATE_PAYLOAD"')`,
		"oversize":        `manifest=manifest||jsonb_build_object('error',repeat('PRIVATE_PAYLOAD',6000))`,
		"null":            `manifest='null'::jsonb`,
		"pin mismatch":    `manifest_sha256=repeat('f',64)`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := db.ExecContext(ctx, "UPDATE disk_snapshots SET "+query+" WHERE id=$1", broken.ID); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if _, err := db.ExecContext(ctx, "UPDATE disk_snapshots SET manifest=$2,manifest_sha256=$3 WHERE id=$1", broken.ID, string(raw), broken.ManifestSHA256); err != nil {
					t.Error(err)
				}
			}()
			view, err := s.SnapshotRecovery(ctx, "operator", "project", backend)
			if err != nil || len(view.Snapshots) != 2 || len(view.Publications) != 1 {
				t.Fatal("catalog blocked", err)
			}
			encoded, err := json.Marshal(view)
			if err != nil || bytes.Contains(encoded, []byte("PRIVATE_PAYLOAD")) {
				t.Fatal("raw manifest in recovery response", err)
			}
			for _, item := range view.Snapshots {
				switch item.Snapshot.ID {
				case healthy.ID:
					if !item.LocalAvailable || item.Snapshot.ManifestSHA256 != healthy.ManifestSHA256 || !item.Actions["delete"].Eligible || !item.Actions["restore"].Eligible || !item.Actions["publish"].Eligible {
						t.Error("healthy item changed")
					}
				case broken.ID:
					r := item.Snapshot
					if !item.ManifestInvalid || r.ProjectID != broken.ProjectID || r.SourceMachineID != broken.SourceMachineID || r.Command.SHA256() != broken.Command.SHA256() || r.State != "ready" || r.Manifest != nil || r.ManifestSHA256 != "" || item.LocalAvailable || item.Consistency != "unknown" || item.Durability != "unknown" || item.LocalReservedMiB != 256 || item.RestoreReferences != 1 || item.TransferReferences != 1 {
						t.Error("damaged row lost identity or holds, or exposed unverified manifest")
					}
					for _, action := range []string{"restore", "delete", "publish"} {
						if a := item.Actions[action]; a.Eligible || !strings.Contains(a.Reason, "manifest") {
							t.Error("bad action", action, a)
						}
					}
				default:
					t.Error("wrong snapshot")
				}
			}
			if _, err := s.GetSnapshot(ctx, "operator", "project", broken.ID); !errors.Is(err, ErrConflict) {
				t.Error("accepted detail", err)
			}
			if _, err := s.ListSnapshots(ctx, "operator", "project"); !errors.Is(err, ErrConflict) {
				t.Error("accepted authoritative list", err)
			}
			if _, _, err := s.RestoreSnapshot(ctx, "operator", "project", broken.ID, "other-fork"); !errors.Is(err, ErrConflict) {
				t.Error("accepted restore", err)
			}
			if _, _, err := s.CreatePublication(ctx, "operator", "project", broken.ID, "other-export", backend); !errors.Is(err, ErrConflict) {
				t.Error("accepted publication", err)
			}
			if _, _, err := s.DeleteSnapshot(ctx, "operator", "project", broken.ID, "delete"); !errors.Is(err, ErrConflict) {
				t.Error("accepted delete", err)
			}
		})
	}
	if _, err := db.ExecContext(ctx, "UPDATE disk_snapshots SET command='{}' WHERE id=$1", broken.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SnapshotRecovery(ctx, "operator", "project", backend); !errors.Is(err, ErrConflict) {
		t.Error("invalid identity accepted", err)
	}
}

func TestSnapshotRecoveryPublicationNeedsSourceManifest(t *testing.T) {
	s, db, ctx, _, snap, p, backend := publicationRestoreFixture(t)
	if _, err := db.ExecContext(ctx, "UPDATE disk_snapshots SET manifest='{}' WHERE id=$1", snap.ID); err != nil {
		t.Fatal(err)
	}
	view, err := s.SnapshotRecovery(ctx, "operator", "project", backend)
	if err != nil || len(view.Publications) != 1 {
		t.Fatal("catalog unavailable", err)
	}
	v := view.Publications[0]
	if v.Publication.ID != p.ID || v.RemoteReservedMiB != 256 || v.Actions["restore"].Eligible || !strings.Contains(v.Actions["restore"].Reason, "manifest") {
		t.Error("publication restore advertised or charge lost")
	}
	if _, _, err := s.RestorePublication(ctx, "operator", "project", p.ID, "remote", backend); !errors.Is(err, ErrConflict) {
		t.Error("publication restore accepted", err)
	}
}
