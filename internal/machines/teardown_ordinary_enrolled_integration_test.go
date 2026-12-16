//go:build integration

package machines

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"testing"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

func TestTeardownEnrolledOrdinaryHandoff(t *testing.T) {
	ordinaryEnrolledHandoff(t, "")
}

func TestTeardownJointEnrolledOrdinaryHandoff(t *testing.T) {
	ordinaryEnrolledHandoff(t, jointInventoryChild(t))
}

type enrolledDirectory struct {
	enrolled func()
	observe  func() teardownproof.Installation
	drift    func()
	finish   func()
}

func openEnrolledDirectory(t *testing.T, child, nodeID string) (*enrolledDirectory, teardownInstallationPins, string) {
	t.Helper()
	public, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	send, receive, finish := openJointFixture(t, child, "TestTeardownEnrolledDirectoryChild", public, "enrolled-directory")
	send(nodeID)
	var first teardownproof.Installation
	receive(&first)
	pins := jointInstallationPins(t, first, nodeID)
	expected := first
	return &enrolledDirectory{
		enrolled: func() { send("enrolled") },
		observe: func() teardownproof.Installation {
			send("observe")
			var current teardownproof.Installation
			receive(&current)
			if current != expected {
				t.Fatal("unexpected directory comparison")
			}
			return current
		},
		drift: func() {
			send("drift")
			expected = teardownproof.Installation{}
		},
		finish: func() { send("done"); finish() },
	}, pins, first.PlanDigest
}

func ordinaryEnrolledHandoff(t *testing.T, child string) {
	f, _, pool := assignmentReaderFixture(t)
	ctx := t.Context()
	node := newEnrolledTeardownNode(t, ctx, f.Owner, child)
	s, cert, pin := node.store, node.cert, node.pin
	cmd := execStoreMachine(t, s, ctx, cert, node.template, "initial")
	stop, _, err := s.Stop(ctx, "operator", execProject, cmd.MachineID, "stop")
	if err != nil {
		t.Fatal(err)
	}
	stopped := observeTeardownStop(t, ctx, s, f.Owner, cert, cmd)
	if _, _, err := s.CompleteStop(ctx, cert, StopResult{StopOperationID: stop.OperationID, CommandSHA256: cmd.SHA256(), Status: stopped.Status}); err != nil {
		t.Fatal(err)
	}
	d, _, err := s.Delete(ctx, "operator", execProject, cmd.MachineID, "delete")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AuthorizeDelete(ctx, cert, cmd.OperationID, cmd.SHA256()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CompleteDelete(ctx, cert, deleteReceipt(cmd, d, stopped)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetNodeMaintenanceMode(ctx, "admin", pin.NodeID, NodeMaintenanceTransition{From: NodeModeActive, To: NodeModeCordoned}); err != nil {
		t.Fatal(err)
	}

	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	var nonce [32]byte
	rand.Read(nonce[:])
	scope := teardownReviewScope{
		Installation: node.installation, Schema: f.Schema, Actor: "admin",
		NodeID: pin.NodeID, GenerationSHA256: pin.GenerationSHA256,
		QualificationChallengeID: pin.ChallengeID, InstallPlanSHA256: pin.InstallPlanSHA256,
		Challenge: hex.EncodeToString(nonce[:]), Snapshot: 1, Key: [32]byte(pub),
	}
	evidence, err := s.teardownEvidence(ctx, scope.Schema, scope.Actor, scope.NodeID, scope.GenerationSHA256, scope.QualificationChallengeID)
	if err != nil {
		t.Fatal(err)
	}
	scope.Installation.Enrollment, err = pin.enrollmentDigest(ctx, node.nodes, node.want, scope, evidence)
	if err != nil {
		t.Fatal(err)
	}
	checkEnrolledHandoff(t, node, pool, scope, key, false)
	if node.directory != nil {
		node.directory.finish()
	}
}

func jointInstallationPins(t *testing.T, first teardownproof.Installation, nodeID string) teardownInstallationPins {
	t.Helper()
	if first.NodeID != nodeID || !commandHash.MatchString(first.PlanDigest) || first.DataIdentity == [32]byte{} {
		t.Fatal("invalid original installation")
	}
	digest := func(value string) [32]byte {
		b, err := hex.DecodeString(value)
		if err != nil || len(b) != 32 || [32]byte(b) == [32]byte{} {
			t.Fatal("invalid installation digest")
		}
		return [32]byte(b)
	}
	return teardownInstallationPins{PlanFile: digest(first.PlanFile), Intent: digest(first.Intent), Complete: digest(first.Complete), DataIdentity: first.DataIdentity}
}
