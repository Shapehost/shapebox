package machines

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
)

func TestPairedIssuerAnchor(t *testing.T) {
	r, inv, approvals := pairedRecordFixture([]byte("export"))
	_, record, err := encodePairedRecord(r, inv, approvals)
	if err != nil {
		t.Fatal(err)
	}
	tip := r.Successor
	tip.Seq--
	tip.Hash = [32]byte{4}
	pins := teardownExportPins{
		Scope: teardownReviewScope{
			Installation: teardownInstallationPins{PlanFile: [32]byte{1}, Intent: [32]byte{2}, Complete: [32]byte{3}, DataIdentity: [32]byte{4}, Enrollment: [32]byte{5}},
			Schema:       "fixture", Actor: r.Actor, NodeID: r.NodeID, GenerationSHA256: r.GenerationSHA256,
			InstallPlanSHA256: r.InstallPlanSHA256, Challenge: r.Challenge, QualificationChallengeID: r.QualificationChallengeID,
			Snapshot: r.Snapshot, Key: r.InventoryKey,
		},
		Tip: tip, SecondAdmin: r.SecondAdmin, Keys: [2][32]byte{{6}, {7}},
	}
	a := pairedIssuerAnchor{Pins: pins, Expected: r, RecordPin: record, ReferencePin: [32]byte{8}, LockedReview: [32]byte{9}, Witness: [32]byte{10}, ResponseKey: [32]byte{11}}
	const prefix = "shapebox/teardown-paired-issuer-anchor/v1\x00"
	wire := func(v pairedIssuerAnchor) []byte {
		t.Helper()
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return append([]byte(prefix), b...)
	}
	roundTrip := func(v pairedIssuerAnchor) ([]byte, [32]byte) {
		t.Helper()
		raw, pin, err := v.encode()
		if err != nil || !bytes.Equal(raw, wire(v)) || pin != sha256.Sum256(raw) {
			t.Fatal("unexpected encoding", err)
		}
		got, err := decodePairedIssuerAnchor(raw, pin)
		if err != nil || got != v {
			t.Fatal("anchor changed", err)
		}
		return raw, pin
	}
	refuse := func(raw []byte, pin [32]byte) {
		t.Helper()
		if got, err := decodePairedIssuerAnchor(raw, pin); err != ErrConflict || got != (pairedIssuerAnchor{}) {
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
	// Supply matching digests to exercise canonical decoding independently of the pin.
	for _, bad := range [][]byte{
		nil, raw[:len(raw)-1], raw[len(prefix):], append(bytes.Clone(raw), '\n'),
		bytes.Replace(raw, []byte("/v1"), []byte("/v2"), 1),
		bytes.Replace(raw, []byte("{"), []byte(`{"Unknown":1,`), 1),
		bytes.Replace(raw, []byte("{"), []byte(`{"Pins":{},`), 1),
		bytes.Replace(raw, []byte(`"Witness":[10`+strings.Repeat(",0", 31)+"]"), []byte(`"Witness":[10]`), 1),
	} {
		refuse(bad, sha256.Sum256(bad))
	}
	boundary := a
	boundary.Pins.Scope.Schema += strings.Repeat("x", maxPairedIssuerAnchorSize-len(raw))
	roundTrip(boundary)
	for name, change := range map[string]func(*pairedIssuerAnchor){
		"oversize":             func(v *pairedIssuerAnchor) { *v = boundary; v.Pins.Scope.Schema += "x" },
		"missing record":       func(v *pairedIssuerAnchor) { v.RecordPin = [32]byte{} },
		"missing reference":    func(v *pairedIssuerAnchor) { v.ReferencePin = [32]byte{} },
		"missing review":       func(v *pairedIssuerAnchor) { v.LockedReview = [32]byte{} },
		"missing witness":      func(v *pairedIssuerAnchor) { v.Witness = [32]byte{} },
		"missing responder":    func(v *pairedIssuerAnchor) { v.ResponseKey = [32]byte{} },
		"missing enrollment":   func(v *pairedIssuerAnchor) { v.Pins.Scope.Installation.Enrollment = [32]byte{} },
		"first administrator":  func(v *pairedIssuerAnchor) { v.Expected.Actor = "another" },
		"second administrator": func(v *pairedIssuerAnchor) { v.Expected.SecondAdmin = "another" },
		"node":                 func(v *pairedIssuerAnchor) { v.Expected.NodeID = "other"; v.Expected.Successor.NodeID = "other" },
		"installation": func(v *pairedIssuerAnchor) {
			v.Expected.InstallPlanSHA256 = r.GenerationSHA256
			v.Expected.Successor.InstallPlanSHA256 = r.GenerationSHA256
		},
		"generation": func(v *pairedIssuerAnchor) {
			v.Expected.GenerationSHA256 = r.InstallPlanSHA256
			v.Expected.Successor.GenerationSHA256 = r.InstallPlanSHA256
		},
		"review challenge":        func(v *pairedIssuerAnchor) { v.Expected.Challenge = r.GenerationSHA256 },
		"qualification challenge": func(v *pairedIssuerAnchor) { v.Expected.QualificationChallengeID = r.GenerationSHA256[:32] },
		"snapshot":                func(v *pairedIssuerAnchor) { v.Expected.Snapshot++ },
		"successor gap":           func(v *pairedIssuerAnchor) { v.Expected.Successor.Seq++ },
		"invalid window":          func(v *pairedIssuerAnchor) { v.Expected.ExpiresAt++ },
		"inventory mismatch":      func(v *pairedIssuerAnchor) { v.Expected.InventoryKey[0] ^= 1 },
		"same admins":             func(v *pairedIssuerAnchor) { v.Pins.Keys[1] = pins.Keys[0] },
		"witness inventory":       func(v *pairedIssuerAnchor) { v.Witness = r.InventoryKey },
		"witness first":           func(v *pairedIssuerAnchor) { v.Witness = pins.Keys[0] },
		"witness second":          func(v *pairedIssuerAnchor) { v.Witness = pins.Keys[1] },
		"responder inventory":     func(v *pairedIssuerAnchor) { v.ResponseKey = r.InventoryKey },
		"responder first":         func(v *pairedIssuerAnchor) { v.ResponseKey = pins.Keys[0] },
		"responder second":        func(v *pairedIssuerAnchor) { v.ResponseKey = pins.Keys[1] },
		"responder witness":       func(v *pairedIssuerAnchor) { v.ResponseKey = v.Witness },
	} {
		t.Run(name, func(t *testing.T) {
			v := a
			change(&v)
			if raw, pin, err := v.encode(); err != ErrConflict || raw != nil || pin != [32]byte{} {
				t.Fatal("invalid anchor encoded", err)
			}
			bad := wire(v)
			if got, err := decodePairedIssuerAnchor(bad, sha256.Sum256(bad)); err != ErrConflict || got != (pairedIssuerAnchor{}) {
				t.Fatal("invalid scope decoded", err)
			}
		})
	}
}
