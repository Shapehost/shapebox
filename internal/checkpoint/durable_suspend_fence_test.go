package checkpoint

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestLocalCheckpointCannotDeclareDurable(t *testing.T) {
	m := fixtureManifest()
	m.Durability = "durable"
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeManifest(raw); err == nil {
		t.Fatal("local manifest accepted as durable")
	}
}

func TestLocalResumeOwnershipFence(t *testing.T) {
	s, _, m, src := storeFixture(t)
	// A restarted source can still use the disk owned by its first start.
	m.Source.Generation = 2
	m.Source.DiskOwnerOperationID = strings.Repeat("9", 32)
	ctx := context.Background()
	pin := m.SHA256()
	if _, err := s.Publish(ctx, m, src); err != nil {
		t.Fatal(err)
	}
	proof := sourceProof(m)
	exited, err := s.RecordSourceExit(ctx, m.CheckpointID, pin, proof)
	if err != nil {
		t.Fatal(err)
	}
	r := resumeIdentity(m)
	collision := r
	collision.OperationID = m.Source.DiskOwnerOperationID
	forged := exited
	forged.Revision, forged.Phase, forged.Resume = 2, "resume_claimed", &collision
	if forged.ValidFor(m) {
		t.Error("stored claim reuses disk owner")
	}
	if _, fresh, err := s.ClaimResume(ctx, m.CheckpointID, pin, collision, m.Compatibility); fresh || !errors.Is(err, ErrConflict) {
		t.Errorf("disk owner claim fresh=%v err=%v", fresh, err)
	}

	receipt := UnlaunchedResumeRetirement{Version: 1, Resume: r, ManifestSHA256: pin, ReceiptSHA256: strings.Repeat("3", 64), QuarantineSHA256: strings.Repeat("4", 64), RetiredAt: m.CreatedAt.Add(2 * time.Second)}
	history := []UnlaunchedResumeRetirement{receipt}
	next := r
	next.MachineGeneration++
	next.AssignmentID = strings.Repeat("6", 32)
	next.CommandSHA256 = strings.Repeat("7", 64)
	next.PreviousRetirementSHA256 = receipt.SHA256()
	next.OperationID = strings.Repeat("5", 32)
	if !ResumeIdentityValidFor(next, m, history, proof) {
		t.Fatal("valid retry rejected")
	}
	next.OperationID = m.Source.DiskOwnerOperationID
	if ResumeIdentityValidFor(next, m, history, proof) {
		t.Error("retry reuses disk owner")
	}

	host, boot := m.Compatibility, m.Compatibility
	host.HostID = "host-other"
	boot.HostBootID = "12345678-1234-1234-1234-123456789abe"
	want := exited
	for _, first := range []bool{true, false} {
		for name, current := range map[string]Compatibility{"foreign host": host, "foreign boot": boot} {
			if _, fresh, err := s.ClaimResume(ctx, m.CheckpointID, pin, r, current); fresh || !errors.Is(err, ErrConflict) {
				t.Fatalf("%s first=%v fresh=%v err=%v", name, first, fresh, err)
			}
		}
		held, err := s.Ownership(ctx, m.CheckpointID, pin)
		if err != nil || OwnershipSHA256(held) != OwnershipSHA256(want) {
			t.Fatal("rejected claim changed ownership", err)
		}
		claimed, fresh, err := s.ClaimResume(ctx, m.CheckpointID, pin, r, m.Compatibility)
		if err != nil || fresh != first {
			t.Fatalf("local first=%v fresh=%v err=%v", first, fresh, err)
		}
		want = claimed
	}
}
