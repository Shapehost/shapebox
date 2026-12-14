//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCurrentRetirementUnknownProvenance(t *testing.T) {
	f, c, a := currentRetirementFixture(t)
	workspace := f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID].p.Workspace
	owner := filepath.Join(workspace, "checkpoint-artifacts", c.Resume.Manifest.CheckpointID+".ownership.json")
	before, err := os.ReadFile(owner)
	if err != nil {
		t.Fatal(err)
	}
	bad := c
	bad.OperationID = strings.Repeat("7", 32)
	bad.HistoricalProvenanceSHA256 = strings.Repeat("f", 64)
	// Ordinary recovery shares the lookup but has no retirement command to refuse.
	root, err := pinQualificationWorkspace(f.p.Workspace)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = f.currentRetirementCapture(context.Background(), root, bad.HistoricalProvenanceSHA256, c.Resume.Manifest.Source.NodeID, a.public)
	root.Close()
	if err != ErrNotFound {
		t.Fatalf("ordinary recovery no-match: %v", err)
	}

	_, err = prepareCurrentFixture(t, f, bad, a)
	var refused *CheckpointResumeRetirementRefusedError
	if !errors.As(err, &refused) || refused.Refusal.ExistingResultSHA256 != "" || refused.Refusal.Result.Reason != ResumeRetirementRefusedProvenance || !refused.Refusal.Result.ValidFor(bad) {
		t.Fatalf("expected a fresh provenance refusal, got %v", err)
	}
	digest := refused.Refusal.Result.SHA256()
	_, err = prepareCurrentFixture(t, f, bad, a)
	if !errors.As(err, &refused) || !refused.Refusal.Replayed() || refused.Refusal.Result.SHA256() != digest {
		t.Fatalf("expected exact replay, got %v", err)
	}
	after, err := os.ReadFile(owner)
	if err != nil || string(before) != string(after) || len(f.resumeRetirementSessions) != 0 || retirementHistoryAbsent(workspace, c.Resume.Identity.OperationID) != nil {
		t.Fatalf("refusal changed ownership or retirement state: %v", err)
	}
	c.IssuedAt = time.Now().UTC()
	execution, err := prepareCurrentFixture(t, f, c, a)
	if err != nil {
		t.Fatal("corrected digest", err)
	}
	result, err := f.RetireCheckpointResume(context.Background(), execution)
	if err != nil || !result.ValidFor(c) {
		t.Fatal("corrected retirement", err)
	}
	found, err := readRetirementRefusal(workspace, bad)
	if err != nil || found == nil || found.SHA256() != digest {
		t.Fatal("lost original refusal", err)
	}
}

func TestCurrentRetirementUnconfirmedAbsence(t *testing.T) {
	for _, kind := range []string{"missing-directory", "empty", "orphan", "unpaired", "unsigned", "bad-issuer", "bad-name", "duplicate", "unreadable", "not-found", "barrier", "directory-changed", "history", "matching-incomplete"} {
		t.Run(kind, func(t *testing.T) {
			f, c, a := currentRetirementFixture(t)
			workspace := f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID].p.Workspace
			dir := filepath.Join(f.p.Workspace, "qualification-provenance")
			id := strings.Repeat("a1", 16)
			capture := filepath.Join(dir, id+".capture.json")
			acceptance := filepath.Join(dir, id+".accepted.json")
			if kind != "matching-incomplete" {
				c.HistoricalProvenanceSHA256 = strings.Repeat("f", 64)
			}
			var setup error
			hit := false
			switch kind {
			case "missing-directory", "empty":
				setup = os.RemoveAll(dir)
				if setup == nil && kind == "empty" {
					setup = os.Mkdir(dir, 0700)
				}
			case "orphan":
				setup = os.Remove(capture)
			case "unpaired", "matching-incomplete":
				setup = os.Remove(acceptance)
			case "unsigned":
				setup = os.WriteFile(acceptance, []byte("{}"), 0600)
			case "bad-issuer":
				a.public = strings.Repeat("A", 43)
			case "bad-name":
				setup = os.WriteFile(filepath.Join(dir, id), []byte("{}"), 0600)
			case "duplicate":
				raw, err := os.ReadFile(capture)
				if err != nil {
					t.Fatal(err)
				}
				setup = os.WriteFile(filepath.Join(dir, strings.Repeat("c3", 16)+".capture.json"), raw, 0600)
			case "unreadable":
				setup = os.Chmod(capture, 0000)
			case "history":
				setup = os.WriteFile(filepath.Join(workspace, "persistent-checkpoints", c.Resume.Identity.OperationID+".resume-retirement-intent.json"), []byte("{}"), 0600)
			case "not-found", "barrier", "directory-changed":
				defer func() { durableHook = nil }()
				durableHook = func(op durableOp) error {
					if op.Done {
						return nil
					}
					if kind == "not-found" && op.Label == "read:"+id+".capture.json" {
						hit = true
						return ErrNotFound
					}
					if kind != "not-found" && op.Label == "read:qualification-provenance" && op.Kind == "dirfsync" {
						hit = true
						if kind == "barrier" {
							return errors.New("injected directory sync failure")
						}
						return os.WriteFile(filepath.Join(dir, "late"), []byte("late entry"), 0600)
					}
					return nil
				}
			}
			if setup != nil {
				t.Fatal(setup)
			}
			_, err := prepareCurrentFixture(t, f, c, a)
			if (kind == "not-found" || kind == "barrier" || kind == "directory-changed") && !hit {
				t.Fatal("fault was not injected", err)
			}
			var refused *CheckpointResumeRetirementRefusedError
			if err == nil || errors.As(err, &refused) {
				t.Fatalf("unexpected preparation or settlement: %v", err)
			}
			if refusal, e := readRetirementRefusal(workspace, c); e != nil || refusal != nil {
				t.Fatal("unexpected refusal file", e)
			}
		})
	}
}

// A signature by the right issuer does not establish that the acceptance
// belongs to this node. Vary both positions so the check cannot depend on
// the order in which the filesystem enumerates the two pairs.
func TestCurrentRetirementSignedPairs(t *testing.T) {
	for _, foreign := range []string{"a1", "b2"} {
		t.Run("foreign-"+foreign, func(t *testing.T) {
			f, c, a, signer := currentRetirementSignedFixture(t)
			root, err := pinQualificationWorkspace(f.p.Workspace)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			node := c.Resume.Manifest.Source.NodeID
			c.HistoricalProvenanceSHA256 = strings.Repeat("f", 64)
			var selected QualificationProvenance
			var original QualificationProvenanceAcceptance
			for _, name := range []string{"a1", "b2"} {
				capture, err := readQualificationProvenance(root, strings.Repeat(name, 16))
				if err != nil {
					t.Fatal(err)
				}
				record, found, err := readQualificationAcceptance(root, capture, a.public)
				if err != nil || !found || record.Acceptance.NodeID != node || capture.SHA256() == c.HistoricalProvenanceSHA256 {
					t.Fatalf("invalid pair %s: %v", name, err)
				}
				if name == foreign {
					selected, original = capture, record.Acceptance
				}
			}
			writer := retentionCaptures{root: f.p.Workspace, signer: signer, node: "other-node"}
			writer.accept(t, selected, original.Epoch, original.AcceptedAt)
			record, found, err := readQualificationAcceptance(root, selected, a.public)
			if err != nil || !found || record.Acceptance.NodeID == node {
				t.Fatalf("expected a signed acceptance for another node: %v", err)
			}
			_, err = prepareCurrentFixture(t, f, c, a)
			var refused *CheckpointResumeRetirementRefusedError
			if !errors.Is(err, ErrRecoveryRequired) || errors.As(err, &refused) {
				t.Fatalf("wrong node permitted settlement: %v", err)
			}
			workspace := f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID].p.Workspace
			if r, err := readRetirementRefusal(workspace, c); err != nil || r != nil {
				t.Fatalf("unexpected durable refusal: %v", err)
			}

			// Keep the command, capture and issuer identical. Once both signed pairs
			// belong to the node, a complete no-match may stamp a fresh refusal.
			writer.node = node
			writer.accept(t, selected, original.Epoch, original.AcceptedAt)
			_, err = prepareCurrentFixture(t, f, c, a)
			if !errors.As(err, &refused) || refused.Refusal.ExistingResultSHA256 != "" || refused.Refusal.Result.Reason != ResumeRetirementRefusedProvenance || !refused.Refusal.Result.ValidFor(c) {
				t.Fatalf("corrected signed pairs did not yield a fresh refusal: %v", err)
			}
		})
	}
}
