package machines

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

func assignmentAnchorFixture(t *testing.T) assignmentIssuerAnchor {
	t.Helper()
	fixture := challengeAnchorFixture(t)
	r := fixture.Expected
	return assignmentIssuerAnchor{
		Pins: fixture.Pins, Witness: fixture.Witness, ResponseKey: fixture.ResponseKey,
		RecordSHA256: [32]byte{12}, PlanSHA256: [32]byte{13},
		Expected: teardownproof.Revalidation{
			Actor: r.Actor, SecondAdmin: r.SecondAdmin, NodeID: r.NodeID, InventoryKey: r.InventoryKey,
			InstallPlanSHA256: r.InstallPlanSHA256, GenerationSHA256: r.GenerationSHA256, Challenge: r.Challenge,
			ExportSHA256: r.ExportSHA256, ApprovalSHA256: r.ApprovalSHA256, Snapshot: r.Snapshot,
			QualificationChallengeID: r.QualificationChallengeID, QualificationReceiptSHA256: r.QualificationReceiptSHA256,
			IssuedAt: 1, ExpiresAt: 301,
			Successor: teardownproof.AssignmentHead{Anchor: r.Successor, AssignmentsSHA256: strings.Repeat("c", 64)},
		},
	}
}

func TestAssignmentIssuerAnchor(t *testing.T) {
	a := assignmentAnchorFixture(t)
	r := a.Expected
	const prefix = "shapebox/teardown-assignment-issuer-anchor/v1\x00"
	wire := func(v assignmentIssuerAnchor) []byte {
		t.Helper()
		body, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return append([]byte(prefix), body...)
	}
	roundTrip := func(v assignmentIssuerAnchor) ([]byte, [32]byte) {
		t.Helper()
		raw, pin, err := v.encode()
		if err != nil || !bytes.Equal(raw, wire(v)) || pin != sha256.Sum256(raw) {
			t.Fatal("unexpected assignment anchor encoding", err)
		}
		if got, err := decodeAssignmentIssuerAnchor(raw, pin); err != nil || got != v {
			t.Fatal("assignment anchor changed", err)
		}
		return raw, pin
	}
	refuse := func(raw []byte, pin [32]byte) {
		t.Helper()
		if got, err := decodeAssignmentIssuerAnchor(raw, pin); err != ErrConflict || got != (assignmentIssuerAnchor{}) {
			t.Fatal("invalid anchor returned material", err)
		}
	}
	raw, pin := roundTrip(a)
	refuse(raw, [32]byte{})
	for i := range raw {
		raw[i] ^= 1
		refuse(raw, pin)
		raw[i] ^= 1
	}
	// Recompute the digest to test canonical framing separately from custody.
	witness := []byte("\"Witness\":[10" + strings.Repeat(",0", 31) + "]")
	for _, bad := range [][]byte{
		nil, raw[:len(raw)-1], raw[len(prefix):], append(bytes.Clone(raw), '\n'),
		bytes.Replace(raw, []byte("/v1"), []byte("/v2"), 1),
		bytes.Replace(raw, []byte("{"), []byte("{\"Unknown\":1,"), 1),
		bytes.Replace(raw, []byte("{"), []byte("{\"Pins\":{},"), 1),
		bytes.Replace(raw, witness, []byte("\"Witness\":[10]"), 1),
		bytes.Replace(raw, witness, []byte("\"Witness\":[10"+strings.Repeat(",0", 32)+"]"), 1),
	} {
		refuse(bad, sha256.Sum256(bad))
	}

	boundary := a
	boundary.Pins.Scope.Schema += strings.Repeat("x", maxAssignmentAnchorSize-len(raw))
	roundTrip(boundary)
	for name, change := range map[string]func(*assignmentIssuerAnchor){
		"oversize":             func(v *assignmentIssuerAnchor) { *v = boundary; v.Pins.Scope.Schema += "x" },
		"nul schema":           func(v *assignmentIssuerAnchor) { v.Pins.Scope.Schema += "\x00" },
		"invalid utf8":         func(v *assignmentIssuerAnchor) { v.Pins.Scope.Schema += "\xff" },
		"missing enrollment":   func(v *assignmentIssuerAnchor) { v.Pins.Scope.Installation.Enrollment = [32]byte{} },
		"missing record":       func(v *assignmentIssuerAnchor) { v.RecordSHA256 = [32]byte{} },
		"missing plan":         func(v *assignmentIssuerAnchor) { v.PlanSHA256 = [32]byte{} },
		"same pins":            func(v *assignmentIssuerAnchor) { v.RecordSHA256 = v.PlanSHA256 },
		"missing witness":      func(v *assignmentIssuerAnchor) { v.Witness = [32]byte{} },
		"missing responder":    func(v *assignmentIssuerAnchor) { v.ResponseKey = [32]byte{} },
		"first administrator":  func(v *assignmentIssuerAnchor) { v.Expected.Actor = "other" },
		"second administrator": func(v *assignmentIssuerAnchor) { v.Expected.SecondAdmin = "other" },
		"node": func(v *assignmentIssuerAnchor) {
			v.Expected.NodeID = "other"
			v.Expected.Successor.Anchor.NodeID = "other"
		},
		"installation": func(v *assignmentIssuerAnchor) {
			v.Expected.InstallPlanSHA256 = r.GenerationSHA256
			v.Expected.Successor.Anchor.InstallPlanSHA256 = r.GenerationSHA256
		},
		"generation": func(v *assignmentIssuerAnchor) {
			v.Expected.GenerationSHA256 = r.InstallPlanSHA256
			v.Expected.Successor.Anchor.GenerationSHA256 = r.InstallPlanSHA256
		},
		"challenge":           func(v *assignmentIssuerAnchor) { v.Expected.Challenge = r.GenerationSHA256 },
		"qualification":       func(v *assignmentIssuerAnchor) { v.Expected.QualificationChallengeID = r.GenerationSHA256[:32] },
		"snapshot":            func(v *assignmentIssuerAnchor) { v.Expected.Snapshot++ },
		"invalid window":      func(v *assignmentIssuerAnchor) { v.Expected.ExpiresAt++ },
		"successor gap":       func(v *assignmentIssuerAnchor) { v.Expected.Successor.Anchor.Seq++ },
		"missing assignments": func(v *assignmentIssuerAnchor) { v.Expected.Successor.AssignmentsSHA256 = "" },
		"inventory mismatch":  func(v *assignmentIssuerAnchor) { v.Expected.InventoryKey[0] ^= 1 },
		"same admins":         func(v *assignmentIssuerAnchor) { v.Pins.Keys[1] = v.Pins.Keys[0] },
		"witness inventory":   func(v *assignmentIssuerAnchor) { v.Witness = r.InventoryKey },
		"witness first":       func(v *assignmentIssuerAnchor) { v.Witness = v.Pins.Keys[0] },
		"witness second":      func(v *assignmentIssuerAnchor) { v.Witness = v.Pins.Keys[1] },
		"responder inventory": func(v *assignmentIssuerAnchor) { v.ResponseKey = r.InventoryKey },
		"responder first":     func(v *assignmentIssuerAnchor) { v.ResponseKey = v.Pins.Keys[0] },
		"responder second":    func(v *assignmentIssuerAnchor) { v.ResponseKey = v.Pins.Keys[1] },
		"responder witness":   func(v *assignmentIssuerAnchor) { v.ResponseKey = v.Witness },
	} {
		t.Run(name, func(t *testing.T) {
			v := a
			change(&v)
			if raw, pin, err := v.encode(); err != ErrConflict || raw != nil || pin != [32]byte{} {
				t.Fatal("invalid assignment anchor encoded", err)
			}
			bad := wire(v)
			if name == "invalid utf8" {
				// Marshal replaces invalid bytes. Exercise the original bytes on read.
				bad = bytes.Replace(raw, []byte(a.Pins.Scope.Schema), []byte(v.Pins.Scope.Schema), 1)
			}
			if got, err := decodeAssignmentIssuerAnchor(bad, sha256.Sum256(bad)); err != ErrConflict || got != (assignmentIssuerAnchor{}) {
				t.Fatal("invalid assignment scope decoded", err)
			}
		})
	}
}
