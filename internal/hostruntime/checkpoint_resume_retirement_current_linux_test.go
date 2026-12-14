//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
)

// Synthetic signed capture and claimed-resume metadata, real protected files and
// actual /proc/self/exe inode. No test here claims a real guest or installed run.
func currentRetirementFixture(t *testing.T) (*PersistentFleet, CheckpointResumeRetirementCommand, *currentRetirementAuthority) {
	t.Helper()
	f, c, a, _ := currentRetirementSignedFixture(t)
	return f, c, a
}

func currentRetirementSignedFixture(t *testing.T) (*PersistentFleet, CheckpointResumeRetirementCommand, *currentRetirementAuthority, *executiongrant.Signer) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root protected fixture")
	}
	executable, err := os.Readlink("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	hash := generationDigest(raw)
	f, transition, public, _, signer := transitionProtectedPreparationSignedFixture(t, func(e *CheckpointTransitionEvidence) {
		for _, g := range []*HostGeneration{&e.Source.Root, &e.Source.Qualification} {
			g.HelperSHA256 = hash
			g.Artifacts.Helper = hash
			g.ResourceEnvelope.NodeExecutableSHA256 = hash
		}
	})
	m := f.managers[transition.Manifest.Source.DiskOwnerOperationID]
	id := transition.PriorOwnership.RetiredAttempts[0].Resume.OperationID
	dir := filepath.Join(m.p.Workspace, "persistent-checkpoints")
	var c CheckpointResumeRetirementCommand
	raw, err = os.ReadFile(filepath.Join(dir, id+".resume-retirement-intent.json"))
	if err != nil || decode(raw, &c) != nil {
		t.Fatal("retirement fixture", err)
	}
	for _, suffix := range []string{".resume-retirement-intent.json", ".resume-retired.json", ".resume-disposed.json"} {
		if err = os.Remove(filepath.Join(dir, id+suffix)); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"checkpoint-resume-retirements", "checkpoint-resume-disposals", "checkpoint-resume-quarantine"} {
		if err = os.RemoveAll(filepath.Join(m.p.Workspace, name)); err != nil {
			t.Fatal(err)
		}
	}
	c.HistoricalHelperSHA256 = hash
	c.HistoricalProvenanceSHA256 = transition.Evidence.Source.ProvenanceSHA256
	c.IssuedAt = time.Now().UTC()
	raw, _ = json.Marshal(c.ExpectedOwnership)
	if err = os.WriteFile(filepath.Join(m.p.Workspace, "checkpoint-artifacts", c.Resume.Manifest.CheckpointID+".ownership.json"), append(raw, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	entry := fleetEntry{Version: 1, OperationID: c.Resume.Identity.OperationID, CommandSHA256: c.Resume.SHA256(), Owner: c.Resume.Manifest.Source.DiskOwnerOperationID, ProfileSHA256: profileHash(f.p), RuntimeUID: m.p.UID, RuntimeGID: m.p.GID, NetworkMode: "isolated_no_nic", RuntimeProfile: m.p.RuntimeProfile, RuntimeProfileSHA256: m.p.RuntimeProfileSHA256}
	if err = writeExclusive(f.dir, entry.OperationID+".json", entry); err != nil {
		t.Fatal(err)
	}
	policy := CheckpointResumeRetirementPolicy{Version: 2, Contract: "current-qualified-helper-before-start-v1", HistoricalHelperPath: executable, HistoricalHelperSHA256: hash}
	if err = f.ConfigureCheckpointResumeRetirementPolicy(policy); err != nil {
		t.Fatal(err)
	}
	authority := &currentRetirementAuthority{public: public, observe: func(ctx context.Context, p Profile) (HostGeneration, checkpoint.Compatibility, error) {
		if p.Workspace == f.p.Workspace {
			return transition.Evidence.Source.Root, transition.Evidence.Source.Compatibility, ctx.Err()
		}
		return transition.Evidence.Source.Qualification, transition.Evidence.Source.Compatibility, ctx.Err()
	}}
	if !c.Valid() {
		t.Fatal("current retirement command invalid")
	}
	return f, c, authority, signer
}

func prepareCurrentFixture(t *testing.T, f *PersistentFleet, c CheckpointResumeRetirementCommand, a *currentRetirementAuthority) (CheckpointResumeRetirementExecution, error) {
	t.Helper()
	now := time.Now().UTC()
	q := CheckpointResumeRetirementPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	p, err := f.prepareCheckpointResumeRetirement(context.Background(), q, func(p CheckpointResumeRetirementPolicy) bool { return p.Version == 2 && p.Valid() }, func(context.Context, Profile) (checkpoint.Compatibility, error) {
		return c.Resume.CurrentCompatibility, nil
	}, a)
	return CheckpointResumeRetirementExecution{Command: c, Preparation: p}, err
}

func TestCurrentRetirementPinnedWriterAndSignedProvenance(t *testing.T) {
	for _, kind := range []string{"valid", "wrong-inode", "missing-acceptance", "foreign-issuer", "unknown-capture", "missing-intent", "changed-intent", "stale-observer", "wrong-writer-generation", "historical-self-hash"} {
		t.Run(kind, func(t *testing.T) {
			f, c, a := currentRetirementFixture(t)
			m := f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID]
			intent := filepath.Join(m.p.Workspace, "persistent-checkpoints", c.Resume.Identity.OperationID+".resume-intent.json")
			switch kind {
			case "wrong-inode":
				raw, _ := os.ReadFile("/proc/self/exe")
				path := filepath.Join(f.p.Workspace, "copied-helper")
				if err := os.WriteFile(path, raw, 0555); err != nil {
					t.Fatal(err)
				}
				f.resumeRetirementPolicy.HistoricalHelperPath = path
			case "missing-acceptance":
				os.Remove(filepath.Join(f.p.Workspace, "qualification-provenance", strings.Repeat("a1", 16)+".accepted.json"))
			case "foreign-issuer":
				a.public = strings.Repeat("A", 43)
			case "unknown-capture":
				c.HistoricalProvenanceSHA256 = strings.Repeat("f", 64)
			case "missing-intent":
				os.Remove(intent)
			case "changed-intent":
				os.WriteFile(intent, []byte(`{}`), 0600)
			case "stale-observer":
				original := a.observe
				a.observe = func(ctx context.Context, p Profile) (HostGeneration, checkpoint.Compatibility, error) {
					g, c, e := original(ctx, p)
					g.HelperSHA256 = strings.Repeat("f", 64)
					return g, c, e
				}
			case "wrong-writer-generation":
				c.Resume.Identity.NodeGenerationSHA256 = strings.Repeat("f", 64)
				identity := c.Resume.ResumeIdentity()
				c.ExpectedOwnership.Resume = &identity
			case "historical-self-hash":
				f.resumeRetirementPolicy.Version = 1
				f.resumeRetirementPolicy.Contract = "prepare-ownership-before-start-v1"
				f.resumeRetirementPolicy.HistoricalProvenanceSHA256 = c.HistoricalProvenanceSHA256
				now := time.Now().UTC()
				_, err := f.PrepareCheckpointResumeRetirement(context.Background(), CheckpointResumeRetirementPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)})
				if err == nil {
					t.Fatal("arbitrary historical self hash accepted")
				}
				return
			}
			execution, err := prepareCurrentFixture(t, f, c, a)
			if kind != "valid" {
				if err == nil {
					t.Fatal("unsafe current retirement accepted")
				}
				return
			}
			if err != nil {
				t.Fatal("prepare", err)
			}
			result, err := f.RetireCheckpointResume(context.Background(), execution)
			if err != nil || !result.ValidFor(c) {
				t.Fatal("retire", err)
			}
			replay, found, err := f.LookupCheckpointResumeRetirement(context.Background(), c)
			if err != nil || !found || replay.SHA256() != result.SHA256() {
				t.Fatal("durable replay", err)
			}
			disposal := CheckpointResumeDisposalCommand{Version: 1, OperationID: strings.Repeat("8", 32), Retirement: result, IssuedAt: time.Now().UTC()}
			now := time.Now().UTC()
			dq := CheckpointResumeDisposalPreparationRequest{Version: 1, Command: disposal, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
			dp, err := f.PrepareCheckpointResumeDisposal(context.Background(), dq)
			if err != nil {
				t.Fatal("disposal prepare", err)
			}
			dr, err := f.DisposeCheckpointResume(context.Background(), CheckpointResumeDisposalExecution{Command: disposal, Preparation: dp})
			if err != nil || !dr.ValidFor(disposal) {
				t.Fatal("typed disposal", err)
			}

		})
	}
}

func TestCurrentRetirementRevalidatesBeforeMutation(t *testing.T) {
	for _, kind := range []string{"intent", "generation", "retained-path"} {
		t.Run(kind, func(t *testing.T) {
			f, c, a := currentRetirementFixture(t)
			execution, err := prepareCurrentFixture(t, f, c, a)
			if err != nil {
				t.Fatal(err)
			}
			m := f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID]
			switch kind {
			case "intent":
				os.WriteFile(filepath.Join(m.p.Workspace, "persistent-checkpoints", c.Resume.Identity.OperationID+".resume-intent.json"), []byte(`{}`), 0600)
			case "generation":
				s := f.resumeRetirementSessions[execution.Preparation.SessionID]
				original := s.current.observe
				s.current.observe = func(ctx context.Context, p Profile) (HostGeneration, checkpoint.Compatibility, error) {
					g, c, e := original(ctx, p)
					g.CgroupInode++
					return g, c, e
				}
			case "retained-path":
				s := f.resumeRetirementSessions[execution.Preparation.SessionID]
				s.helperPath = filepath.Join(f.p.Workspace, "different-helper")
				raw, _ := os.ReadFile("/proc/self/exe")
				os.WriteFile(s.helperPath, raw, 0555)
			}
			if _, err = f.RetireCheckpointResume(context.Background(), execution); err == nil {
				t.Fatal("changed preparation executed")
			}
			if _, err = os.Stat(filepath.Join(m.p.Workspace, "persistent-checkpoints", c.Resume.Identity.OperationID+".resume-retirement-intent.json")); !os.IsNotExist(err) {
				t.Fatal("retirement fence mutated", err)
			}
		})
	}
}

func TestCurrentRetirementCrashRepairKeepsProvenanceGate(t *testing.T) {
	for _, boundary := range []string{"plan_published", "receipt_published"} {
		t.Run(boundary, func(t *testing.T) {
			f, c, a := currentRetirementFixture(t)
			execution, err := prepareCurrentFixture(t, f, c, a)
			if err != nil {
				t.Fatal(err)
			}
			_, err = f.retireCheckpointResume(context.Background(), execution, func(point string) error {
				if point == boundary {
					return ErrRecoveryRequired
				}
				return nil
			})
			if err == nil {
				t.Fatal("crash boundary missed")
			}
			execution, err = prepareCurrentFixture(t, f, c, a)
			if err != nil {
				t.Fatal("repair preparation", err)
			}
			result, err := f.RetireCheckpointResume(context.Background(), execution)
			if err != nil || !result.ValidFor(c) {
				t.Fatal("repair result", err)
			}
		})
	}
}

func TestCurrentRetirementPublicEntryRequiresResourceContext(t *testing.T) {
	f, c, a := currentRetirementFixture(t)
	now := time.Now().UTC()
	q := CheckpointResumeRetirementPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	observed := false
	_, err := f.PrepareCheckpointResumeRetirementWithProvenance(context.Background(), q, a.public, func(context.Context, string) (string, error) { observed = true; return "policy", nil })
	if err == nil || observed || len(f.resumeRetirementSessions) != 0 {
		t.Fatal("missing helper resource context proceeded", err)
	}
}
