//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

func transitionObservationDiskFixture(t *testing.T, kind string) (*PersistentFleet, TransitionOwnershipObservationRequest, string) {
	t.Helper()
	m, r, _ := transitionExecutionOnDiskFixture(t)
	c := r.Command
	execution := transitionPreparedExecutionFixture(c)
	key, err := executiongrant.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := executiongrant.NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	at := execution.Preparation.PreparedAt
	grant, err := signer.SignCheckpoint(executiongrant.CheckpointTransitionResumeScope, execution.SHA256(), c.Evidence.NodeID, c.Identity.NodeGenerationSHA256, c.Identity.OperationID, at, at.Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	authorization := TransitionExecutionAuthorization{Version: 1, Execution: execution, Grant: grant}
	raw, _ := json.Marshal(authorization)
	if err := os.WriteFile(filepath.Join(m.p.Workspace, "persistent-checkpoints", c.Identity.OperationID+".transition-execution.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if kind != "running" {
		backend := &transitionTerminalBackend{forbiddenCheckpointBackend: forbiddenCheckpointBackend{t: t}, runtime: r.Runtime}
		m.session = backend
		m.active = r.Status
		if kind == "graceful" {
			if _, err := m.stopCheckpointAuthorizedLocked(context.Background(), c.Identity.OperationID, c.SHA256(), strings.Repeat("e", 32)); err != nil {
				t.Fatal(err)
			}
		} else {
			if handled, err := m.stopCheckpointLocked(); err != nil || !handled {
				t.Fatal("fixture service exit", err)
			}
		}
	}
	if m.lock != nil {
		m.lock.Close()
		m.lock = nil
	}
	f := &PersistentFleet{ctx: context.Background(), p: m.p, dir: t.TempDir(), limits: FleetLimits{UIDBase: m.p.UID, GIDBase: m.p.GID}, managers: map[string]*PersistentManager{c.Manifest.Source.DiskOwnerOperationID: m}}
	for _, pair := range []struct{ id, hash string }{{c.Manifest.Source.StartOperationID, c.Manifest.Source.StartCommandSHA256}, {c.Identity.OperationID, c.SHA256()}} {
		entry := fleetEntry{Version: 1, OperationID: pair.id, CommandSHA256: pair.hash, Owner: c.Manifest.Source.DiskOwnerOperationID, ProfileSHA256: profileHash(m.p), RuntimeUID: m.p.UID, RuntimeGID: m.p.GID, NetworkMode: "isolated_no_nic", RuntimeProfile: m.p.RuntimeProfile, RuntimeProfileSHA256: m.p.RuntimeProfileSHA256}
		if err := writeExclusive(f.dir, pair.id+".json", entry); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC()
	q := TransitionOwnershipObservationRequest{Version: 1, ChallengeID: strings.Repeat("ab", 16), Resume: r, IssuedAt: now, ExpiresAt: now.Add(30 * time.Second)}
	return f, q, signer.PublicKey()
}

// All entries and metadata, plus complete protected small journals, are compared.
// Large snapshot bytes are not reread: this observer never opens payload files.
func transitionObservationTree(t *testing.T, root string) string {
	t.Helper()
	records := map[string]any{}
	if err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		var data []byte
		if info.Mode().IsRegular() && info.Size() <= 1<<20 {
			data, err = os.ReadFile(path)
			if err != nil {
				return err
			}
		}
		rel, _ := filepath.Rel(root, path)
		records[rel] = struct {
			Mode     fs.FileMode
			Size     int64
			Modified time.Time
			Bytes    []byte
		}{info.Mode(), info.Size(), info.ModTime(), data}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return snapshotHash(records)
}
func TestTransitionOwnershipObservationReadsGracefulAndServiceExitWithoutWrites(t *testing.T) {
	for _, kind := range []string{"graceful", "service"} {
		t.Run(kind, func(t *testing.T) {
			f, q, public := transitionObservationDiskFixture(t, kind)
			m := f.managers[q.Resume.Command.Manifest.Source.DiskOwnerOperationID]
			before := transitionObservationTree(t, m.p.Workspace)
			routes := transitionObservationTree(t, f.dir)
			baseline, err := readCheckpointAccountingProjection(context.Background(), m.p)
			if err != nil {
				t.Fatal(err)
			}
			result, err := f.ObserveTransitionOwnership(context.Background(), q, public)
			if err != nil || !result.ValidForIssuer(q, public) {
				t.Fatal("terminal observation", err)
			}
			after, err := readCheckpointAccountingProjection(context.Background(), m.p)
			if err != nil || after.diskMiB != baseline.diskMiB || after.active != baseline.active {
				t.Fatal("observation changed accounting", err)
			}
			if transitionObservationTree(t, m.p.Workspace) != before || transitionObservationTree(t, f.dir) != routes || m.lock != nil {
				t.Fatal("observation changed protected state or retained lock")
			}
			replay, err := f.ObserveTransitionOwnership(context.Background(), q, public)
			if err != nil || replay.Ownership.SHA256() != result.Ownership.SHA256() || replay.ExitProofSHA256 != result.ExitProofSHA256 {
				t.Fatal("read-only replay", err)
			}
		})
	}
}
func TestTransitionOwnershipObservationRefusesIncompleteOrSubstitutedHistory(t *testing.T) {
	for _, kind := range []string{"running", "missing-exit-journal", "missing-launch-authorization", "wrong-issuer", "different-runtime", "expired", "canceled", "missing-prepared"} {
		t.Run(kind, func(t *testing.T) {
			f, q, public := transitionObservationDiskFixture(t, kind)
			m := f.managers[q.Resume.Command.Manifest.Source.DiskOwnerOperationID]
			id := q.Resume.Command.Identity.OperationID
			ctx := context.Background()
			switch kind {
			case "missing-exit-journal":
				if err := os.Remove(filepath.Join(m.p.Workspace, "persistent-checkpoints", id+".resume-exited.json")); err != nil {
					t.Fatal(err)
				}
			case "missing-launch-authorization":
				if err := os.Remove(filepath.Join(m.p.Workspace, "persistent-checkpoints", id+".transition-execution.json")); err != nil {
					t.Fatal(err)
				}
			case "wrong-issuer":
				key, _ := executiongrant.GenerateKey()
				signer, _ := executiongrant.NewSigner(key)
				public = signer.PublicKey()
			case "different-runtime":
				q.Resume.Runtime.StartTicks++
			case "expired":
				q.IssuedAt = time.Now().UTC().Add(-time.Minute)
				q.ExpiresAt = q.IssuedAt.Add(30 * time.Second)
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "missing-prepared":
				if err := os.Remove(filepath.Join(m.p.Workspace, "persistent-ownership", id+".prepared.json")); err != nil {
					t.Fatal(err)
				}
			}
			before := transitionObservationTree(t, m.p.Workspace)
			if _, err := f.ObserveTransitionOwnership(ctx, q, public); err == nil {
				t.Fatal("invalid observation accepted")
			}
			if transitionObservationTree(t, m.p.Workspace) != before || m.lock != nil {
				t.Fatal("refusal mutated state")
			}
			f.mu.Lock()
			activities := len(f.checkpointActivities)
			f.mu.Unlock()
			if activities != 0 {
				t.Fatal("refusal leaked activity")
			}
		})
	}
}
