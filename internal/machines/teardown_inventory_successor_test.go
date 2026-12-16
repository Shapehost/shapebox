package machines

import (
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
)

func TestTeardownSuccessorMatchesExactEvent(t *testing.T) {
	a := approvedTeardownExport{
		pins:      teardownExportPins{Scope: teardownReviewScope{Actor: "admin", NodeID: "node", InstallPlanSHA256: "plan", Challenge: "challenge"}, SecondAdmin: "second", Tip: teardownAssignmentAnchor{Seq: 1, Hash: [32]byte{42}}},
		inventory: "inventory", approval: "statement", issued: 10, expires: 20,
	}
	const details = `{"second_admin_id": "second", "install_plan_sha256":"plan","inventory_sha256":"inventory","approval_sha256":"statement"}`
	row := audit.Row{Seq: 2, PrevHash: a.pins.Tip.Hash[:], OccurredAt: time.Unix(10, 0), ActorKind: "user", ActorID: "admin", AuthnMethod: "none", PlatformAdmin: true, Action: "node.inventory.export", Outcome: "succeeded", TargetKind: "node", TargetID: "node", OperationID: "challenge", Details: []byte(details)}
	if !a.matches([]audit.Row{{}, row}) {
		t.Fatal("valid successor rejected")
	}
	session := row
	session.AuthnMethod, session.AuthSessionID = "session", strings.Repeat("a", 32)
	if !a.matches([]audit.Row{{}, session}) {
		t.Fatal("session successor rejected")
	}
	for name, change := range map[string]func(*audit.Row){
		"sequence":             func(r *audit.Row) { r.Seq++ },
		"prior hash":           func(r *audit.Row) { r.PrevHash = nil },
		"early":                func(r *audit.Row) { r.OccurredAt = time.Unix(9, 999999999) },
		"expired":              func(r *audit.Row) { r.OccurredAt = time.Unix(20, 0) },
		"session without id":   func(r *audit.Row) { r.AuthnMethod = "session" },
		"invalid session id":   func(r *audit.Row) { r.AuthnMethod = "session"; r.AuthSessionID = "invalid" },
		"unattributed session": func(r *audit.Row) { r.AuthSessionID = session.AuthSessionID },
		"node authentication":  func(r *audit.Row) { r.AuthnMethod = "node_mtls" },
		"node certificate":     func(r *audit.Row) { r.NodeCertFingerprint = make([]byte, 32) },
		"actor":                func(r *audit.Row) { r.ActorID = "other" },
		"role":                 func(r *audit.Row) { r.PlatformAdmin = false },
		"action":               func(r *audit.Row) { r.Action = "node.revoke" },
		"outcome":              func(r *audit.Row) { r.Outcome = "failed" },
		"project":              func(r *audit.Row) { r.ProjectID = "project" },
		"target":               func(r *audit.Row) { r.TargetID = "other" },
		"operation":            func(r *audit.Row) { r.OperationID = "other" },
		"extra detail":         func(r *audit.Row) { r.Details = []byte(`{"extra":true,` + details[1:]) },
	} {
		changed := row
		change(&changed)
		if a.matches([]audit.Row{{}, changed}) {
			t.Errorf("accepted changed %s", name)
		}
	}
	for _, value := range []string{"second", "plan", "inventory", "statement"} {
		changed := row
		changed.Details = []byte(strings.Replace(details, `"`+value+`"`, `"other"`, 1))
		if a.matches([]audit.Row{{}, changed}) {
			t.Errorf("accepted changed %s", value)
		}
	}
}
