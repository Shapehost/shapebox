package nodeteardown

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"os"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/teardownproof"
	"github.com/shapehost/shapebox/internal/teardownproof/assignmenttest"
)

// Exercise only the binding after a simulated mixed walk. The checkpoint
// covers the two ordinary assignments in TestMixedHistoryTerminalRefresh.
// No local journal or live authority supplies evidence in this fixture.
func TestMixedAssignmentEvidence(t *testing.T) {
	set, head := assignmenttest.Mixed()
	raw, err := os.ReadFile("../hostruntime/testdata/reboot-v3-contract.json")
	if err != nil {
		t.Fatal(err)
	}
	var golden struct {
		Registration hostruntime.RecoveryRootRegistration
	}
	if err := json.Unmarshal(raw, &golden); err != nil {
		t.Fatal(err)
	}
	g := golden.Registration.OldGeneration
	hash := func(s string) string { return FileSHA256([]byte(s)) }
	sum := func(s string) [32]byte { return sha256.Sum256([]byte(s)) }
	original := teardownproof.Installation{NodeID: set.NodeID, PlanDigest: set.InstallPlanSHA256, PlanFile: hash("installer"),
		Intent: hash("intent"), Complete: hash("completion"), DataIdentity: sum("original DATA")}
	const ws = "/var/lib/test/runtime"
	blocked := Plan{Version: PlanVersion, Kind: PlanKind, Scope: PlanScope,
		Host: Host{DataDir: "/var/lib/test", Hostname: "lab", MachineIDHash: g.MachineIDHash},
		Install: Install{Shape: ShapeComplete, PlanDigest: original.PlanDigest, InstallPlanFileSHA256: original.PlanFile,
			IntentSHA256: original.Intent, CompleteSHA256: original.Complete},
		CP: CP{NodeID: original.NodeID, Enrollment: EnrollmentEnrolled, Binding: BindingDecisionRecord,
			Use: UseLabDrill, Verification: VerificationCPUnverified, DecisionSHA256: hash("decision")},
		Objects: []Object{}, Retained: []Retained{},
		Unattributed: []Unattributed{{Object: ws + "/paired-snapshots", Reason: ReasonInventoryRequired},
			{Object: ws + "/snapshot-restores", Reason: ReasonInventoryRequired}}}
	blocked.Digest = blocked.digest()
	dir := Identity{Type: "directory", Device: 1, Inode: 2, Links: 3, Mode: 0700}
	candidate := blocked
	candidate.Applicable, candidate.Unattributed = true, []Unattributed{}
	candidate.Objects = []Object{{Path: ws, Identity: &dir, Class: ClassRuntime, State: "present",
		Disposition: DispositionRetain, Evidence: inventoryWorkspaceEvidence(hash("request"), hash("graph"))}}
	candidate.Retained = []Retained{{Object: ws, Reason: inventoryRetentionReason}}
	candidate.Digest = candidate.digest()
	encoded, err := Encode(candidate)
	if err != nil {
		t.Fatal(err)
	}
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	body := []byte("independently reviewed mixed inventory")
	signed := inventoryExport{Body: body, Signature: ed25519.Sign(key, body)}
	checkpoint := dvJSON(t, head)
	authority := teardownproof.Revalidation{
		Actor: "admin", SecondAdmin: "other", NodeID: set.NodeID, InstallPlanSHA256: set.InstallPlanSHA256, GenerationSHA256: set.GenerationSHA256,
		Challenge: hash("challenge"), ExportSHA256: FileSHA256(body), ApprovalSHA256: hash("approval"),
		QualificationChallengeID: hash("challenge id")[:32], QualificationReceiptSHA256: hash("receipt"),
		Snapshot: 1, IssuedAt: 1, ExpiresAt: 301, InventoryKey: [32]byte(key.Public().(ed25519.PublicKey)), Successor: head,
	}
	r := pairedInventoryReview{
		verifiedInventory: verifiedInventory{paired: true, signed: signed, assignmentAuthority: authority, responseKey: sum("response"),
			checkpointSHA256: FileSHA256(checkpoint), preview: inventoryPreview{Version: 2, NodeID: set.NodeID, InstallPlanSHA256: set.InstallPlanSHA256,
				ExportSHA256: authority.ExportSHA256, OldGeneration: g, QualificationReceiptSHA256: authority.QualificationReceiptSHA256}},
		inventoryPlanBinding: inventoryPlanBinding{requestSHA256: hash("request"), graphSHA256: hash("graph"), workspace: ws,
			identity: dir, blockedDigest: blocked.Digest, blockers: blocked.Unattributed},
	}
	want := teardownproof.AssignmentPlan{Plan: sha256.Sum256(encoded), Signature: sha256.Sum256(signed.Signature), PlanFile: sum("installer"),
		Intent: sum("intent"), Complete: sum("completion"), DataIdentity: original.DataIdentity, Request: sum("request"),
		Graph: sum("graph"), ResponseKey: sum("response"), Checkpoint: sha256.Sum256(checkpoint)}
	pin, err := authority.PlanCommitment(want)
	if err != nil {
		t.Fatal(err)
	}
	got, err := r.mixedAssignmentEvidence(candidate, original)
	if err != nil || got.plan != want || got.commitment != pin {
		t.Fatal("wrong mixed assignment commitment", err)
	}
	if _, err := r.assignmentEvidence(want.Plan, original); err != errInventoryPreview {
		t.Fatal("ordinary review accepted mixed evidence")
	}
	if _, err := r.planEvidence(candidate, original); err != errInventoryPreview {
		t.Fatal("journal-only review accepted mixed evidence")
	}
	for name, change := range map[string]func(*pairedInventoryReview){
		"ordinary":           func(v *pairedInventoryReview) { v.paired = false },
		"ambiguous":          func(v *pairedInventoryReview) { v.pairedAuthority.NodeID = set.NodeID },
		"missing checkpoint": func(v *pairedInventoryReview) { v.checkpointSHA256 = "" },
		"changed assignment": func(v *pairedInventoryReview) { v.assignmentAuthority.Successor.AssignmentsSHA256 = hash("changed") },
		"changed successor":  func(v *pairedInventoryReview) { v.assignmentAuthority.Successor.Anchor.Seq++ },
		"same admin":         func(v *pairedInventoryReview) { v.assignmentAuthority.SecondAdmin = authority.Actor },
		"changed receipt":    func(v *pairedInventoryReview) { v.preview.QualificationReceiptSHA256 = hash("changed") },
		"bad signature":      func(v *pairedInventoryReview) { v.signed.Signature = nil },
		"changed body":       func(v *pairedInventoryReview) { v.signed.Body = []byte("other") },
		"changed request":    func(v *pairedInventoryReview) { v.requestSHA256 = hash("changed") },
		"changed graph":      func(v *pairedInventoryReview) { v.graphSHA256 = hash("changed") },
		"changed blocker":    func(v *pairedInventoryReview) { v.blockers = v.blockers[:1] },
	} {
		t.Run(name, func(t *testing.T) {
			other := r
			change(&other)
			if got, err := other.mixedAssignmentEvidence(candidate, original); err != errInventoryPreview || got != (ordinaryAssignmentEvidence{}) {
				t.Fatal("released partial evidence", err)
			}
		})
	}
	// DATA comes from the independently checked original tuple. Even
	// when all retained file hashes match, its commitment must change.
	other := original
	other.DataIdentity = sum("different DATA")
	if moved, err := r.mixedAssignmentEvidence(candidate, other); err != nil || moved.commitment == pin {
		t.Fatal("commitment did not bind original DATA", err)
	}
	other = original
	other.Complete = hash("another installation")
	if got, err := r.mixedAssignmentEvidence(candidate, other); err != errInventoryPreview || got != (ordinaryAssignmentEvidence{}) {
		t.Fatal("accepted another installation", err)
	}
	candidate.CP.DecisionSHA256 = hash("different decision")
	candidate.Digest = candidate.digest()
	if got, err := r.mixedAssignmentEvidence(candidate, original); err != errInventoryPreview || got != (ordinaryAssignmentEvidence{}) {
		t.Fatal("accepted rehashed candidate", err)
	}
}
