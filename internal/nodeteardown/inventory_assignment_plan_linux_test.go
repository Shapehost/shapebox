package nodeteardown

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"reflect"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/teardownproof"
	"github.com/shapehost/shapebox/internal/teardownproof/assignmenttest"
)

func TestOrdinaryReviewPinsCanonicalPlan(t *testing.T) {
	f := newApplyFixture(t, applyOptions{workspace: true})
	drillTwoWorkspace(f.fixture)
	f.env.Lock = func(data string) (io.Closer, error) { return serviceinstall.LockInstallData(f.host(data)) }
	in := f.input(&f.decision)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	before, err := Build(ctx, f.env, in)
	if err != nil || !before.Applicable {
		t.Fatal("baseline", err)
	}
	raw, err := Encode(before)
	if err != nil {
		t.Fatal(err)
	}
	called := false
	got, err := buildForReview(ctx, f.env, in, nil, func(p *planner, _ Host, rebuild func() bool) error {
		called = true
		if p.ordinaryPlan != sha256.Sum256(raw) || p.blockedDigest != "" || !rebuild() {
			t.Fatal("wrong canonical plan or failed rebuild")
		}
		return nil
	})
	if err != nil || !called || !reflect.DeepEqual(got, Plan{}) || len(f.calls) != 0 || f.rollbacks != 0 {
		t.Fatal("ordinary review returned a plan or performed actions", err)
	}
}

// Use distinct inputs for every local digest, including the canonical
// checkpoint. No signature over the inventory authenticates the local graph.
func TestOrdinaryAssignmentEvidence(t *testing.T) {
	set, head := assignmenttest.Mixed()
	checkpoint, err := json.Marshal(head)
	if err != nil {
		t.Fatal(err)
	}
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	body := []byte("signed inventory")
	signed := inventoryExport{Body: body, Signature: ed25519.Sign(key, body)}
	digest := func(label string) [32]byte { return sha256.Sum256([]byte(label)) }
	b := teardownproof.AssignmentPlan{
		Plan: digest("plan"), Signature: sha256.Sum256(signed.Signature), PlanFile: digest("install"),
		Intent: digest("intent"), Complete: digest("complete"), DataIdentity: digest("DATA"), Request: digest("request"),
		Graph: digest("graph"), ResponseKey: digest("response"), Checkpoint: sha256.Sum256(checkpoint),
	}
	original := teardownproof.Installation{NodeID: set.NodeID, PlanDigest: set.InstallPlanSHA256, PlanFile: hex.EncodeToString(b.PlanFile[:]),
		Intent: hex.EncodeToString(b.Intent[:]), Complete: hex.EncodeToString(b.Complete[:]), DataIdentity: b.DataIdentity}
	a := teardownproof.Revalidation{
		Actor: "admin", SecondAdmin: "other", NodeID: set.NodeID, InstallPlanSHA256: set.InstallPlanSHA256, GenerationSHA256: set.GenerationSHA256,
		Challenge: FileSHA256([]byte("challenge")), ExportSHA256: FileSHA256(body), ApprovalSHA256: FileSHA256([]byte("approval")),
		QualificationChallengeID: set.GenerationSHA256[:32], QualificationReceiptSHA256: FileSHA256([]byte("receipt")),
		Snapshot: 1, IssuedAt: 1, ExpiresAt: 301, InventoryKey: [32]byte(key.Public().(ed25519.PublicKey)), Successor: head,
	}
	pin, err := a.PlanCommitment(b)
	if err != nil {
		t.Fatal(err)
	}
	r := pairedInventoryReview{
		verifiedInventory: verifiedInventory{signed: signed, assignmentAuthority: a, responseKey: b.ResponseKey, checkpointSHA256: FileSHA256(checkpoint),
			preview: inventoryPreview{Version: 2, NodeID: set.NodeID, InstallPlanSHA256: set.InstallPlanSHA256, ExportSHA256: a.ExportSHA256}},
		inventoryPlanBinding: inventoryPlanBinding{requestSHA256: hex.EncodeToString(b.Request[:]), graphSHA256: hex.EncodeToString(b.Graph[:])},
	}
	req := ordinaryAssignmentReview{original: original}
	got, err := r.assignmentEvidence(b.Plan, original)
	if err != nil || got.plan != b || got.commitment != pin || !req.matchesOriginal(b, b.Plan) {
		t.Fatal("wrong plan or commitment", err)
	}
	for name, change := range map[string]func(*teardownproof.AssignmentPlan){
		"plan":     func(p *teardownproof.AssignmentPlan) { p.Plan[0]++ },
		"install":  func(p *teardownproof.AssignmentPlan) { p.PlanFile[0]++ },
		"intent":   func(p *teardownproof.AssignmentPlan) { p.Intent[0]++ },
		"complete": func(p *teardownproof.AssignmentPlan) { p.Complete[0]++ },
		"DATA":     func(p *teardownproof.AssignmentPlan) { p.DataIdentity[0]++ },
	} {
		other := b
		change(&other)
		if req.matchesOriginal(other, b.Plan) {
			t.Fatal("accepted different local pin", name)
		}
	}
	for name, change := range map[string]func(*pairedInventoryReview){
		"paired":      func(v *pairedInventoryReview) { v.paired = true },
		"missing key": func(v *pairedInventoryReview) { v.responseKey = [32]byte{} },
		"checkpoint":  func(v *pairedInventoryReview) { v.checkpointSHA256 = v.requestSHA256 },
		"signature":   func(v *pairedInventoryReview) { v.signed.Signature = nil },
		"request":     func(v *pairedInventoryReview) { v.requestSHA256 = "" },
		"graph":       func(v *pairedInventoryReview) { v.graphSHA256 = "" },
	} {
		other := r
		change(&other)
		if got, err := other.assignmentEvidence(b.Plan, original); err == nil || got != (ordinaryAssignmentEvidence{}) {
			t.Fatal("returned partial evidence", name)
		}
	}
}
