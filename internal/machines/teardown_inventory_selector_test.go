package machines

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
)

func qualifiedSelectorFixture(t *testing.T) (qualifiedIssuerSelector, pairedIssuerAnchor) {
	t.Helper()
	a := challengeAnchorFixture(t)
	node := strings.Repeat("c", 32)
	a.Pins.Scope.NodeID, a.Pins.Tip.NodeID = node, node
	a.Expected.NodeID, a.Expected.Successor.NodeID = node, node
	_, inventory, approvals := pairedRecordFixture([]byte("export"))
	_, record, err := encodePairedRecord(a.Expected, inventory, approvals)
	if err != nil {
		t.Fatal(err)
	}
	a.RecordPin = record
	_, anchor, err := a.encode()
	if err != nil {
		t.Fatal(err)
	}
	r := a.Expected
	return qualifiedIssuerSelector{
		Key: [32]byte{12}, Installation: a.Pins.Scope.Installation, Challenge: r.Challenge, Anchor: anchor,
		Enrollment: teardownEnrollmentPin{
			NodeID: node, InstallPlanSHA256: r.InstallPlanSHA256, GenerationSHA256: r.GenerationSHA256,
			Issuer: r.Actor, TicketID: strings.Repeat("d", 32), CSRSHA256: strings.Repeat("e", 64),
			TTLSeconds: 60, Certificate: [32]byte{13}, ChallengeID: r.QualificationChallengeID, ReceiptSHA256: r.QualificationReceiptSHA256,
		},
	}, a
}

func TestQualifiedIssuerSelector(t *testing.T) {
	s, a := qualifiedSelectorFixture(t)
	const domain = "shapebox/teardown-qualified-issuer-selector/v1\x00"
	wire := func(v qualifiedIssuerSelector) []byte {
		t.Helper()
		body, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return append([]byte(domain), body...)
	}
	raw, pin, err := s.encode()
	if err != nil || maxQualifiedSelectorSize != 4096 || len(raw) > maxQualifiedSelectorSize || !bytes.Equal(raw, wire(s)) || pin != sha256.Sum256(raw) {
		t.Fatal("unexpected persisted selector", err)
	}
	got, err := decodeQualifiedIssuerSelector(raw, pin)
	if err != nil || got != s || !got.matches(a) {
		t.Fatal("selector changed or disagrees with issuer", err)
	}
	refuse := func(t *testing.T, b []byte, digest [32]byte) {
		t.Helper()
		if got, err := decodeQualifiedIssuerSelector(b, digest); err != ErrConflict || got != (qualifiedIssuerSelector{}) {
			t.Fatal("invalid selector disclosed material", err)
		}
	}
	refuse(t, raw, [32]byte{})
	for i := range raw {
		raw[i] ^= 1
		refuse(t, raw, pin)
		raw[i] ^= 1
	}
	// Recompute the digest even for malformed bytes so that a pin mismatch
	// cannot explain refusal of an alternate serialization.
	for name, b := range map[string][]byte{
		"empty":               nil,
		"truncated":           raw[:len(raw)-1],
		"oversize":            append(bytes.Clone(raw), bytes.Repeat([]byte(" "), maxQualifiedSelectorSize+1-len(raw))...),
		"missing domain":      raw[len(domain):],
		"other version":       bytes.Replace(raw, []byte("/v1"), []byte("/v2"), 1),
		"trailing whitespace": append(bytes.Clone(raw), '\n'),
		"unknown field":       bytes.Replace(raw, []byte("{"), []byte(`{"Unknown":1,`), 1),
		"duplicate key":       bytes.Replace(raw, []byte("{"), []byte(`{"Key":[],`), 1),
		"case alias":          bytes.Replace(raw, []byte(`"Key"`), []byte(`"key"`), 1),
		"short key":           bytes.Replace(raw, []byte(`"Key":[12`+strings.Repeat(",0", 31)+"]"), []byte(`"Key":[12]`), 1),
	} {
		t.Run(name, func(t *testing.T) { refuse(t, b, sha256.Sum256(b)) })
	}
	for name, change := range map[string]func(*qualifiedIssuerSelector){
		"missing key":           func(v *qualifiedIssuerSelector) { v.Key = [32]byte{} },
		"missing anchor":        func(v *qualifiedIssuerSelector) { v.Anchor = [32]byte{} },
		"missing plan file":     func(v *qualifiedIssuerSelector) { v.Installation.PlanFile = [32]byte{} },
		"missing intent":        func(v *qualifiedIssuerSelector) { v.Installation.Intent = [32]byte{} },
		"missing completion":    func(v *qualifiedIssuerSelector) { v.Installation.Complete = [32]byte{} },
		"missing DATA":          func(v *qualifiedIssuerSelector) { v.Installation.DataIdentity = [32]byte{} },
		"missing enrollment":    func(v *qualifiedIssuerSelector) { v.Installation.Enrollment = [32]byte{} },
		"invalid challenge":     func(v *qualifiedIssuerSelector) { v.Challenge = "bad" },
		"invalid node":          func(v *qualifiedIssuerSelector) { v.Enrollment.NodeID = "node" },
		"invalid plan":          func(v *qualifiedIssuerSelector) { v.Enrollment.InstallPlanSHA256 = "bad" },
		"invalid generation":    func(v *qualifiedIssuerSelector) { v.Enrollment.GenerationSHA256 = "bad" },
		"invalid issuer":        func(v *qualifiedIssuerSelector) { v.Enrollment.Issuer = "other user" },
		"invalid ticket":        func(v *qualifiedIssuerSelector) { v.Enrollment.TicketID = "bad" },
		"invalid CSR":           func(v *qualifiedIssuerSelector) { v.Enrollment.CSRSHA256 = strings.Repeat("A", 64) },
		"short TTL":             func(v *qualifiedIssuerSelector) { v.Enrollment.TTLSeconds = 59 },
		"long TTL":              func(v *qualifiedIssuerSelector) { v.Enrollment.TTLSeconds = 3601 },
		"missing certificate":   func(v *qualifiedIssuerSelector) { v.Enrollment.Certificate = [32]byte{} },
		"invalid qualification": func(v *qualifiedIssuerSelector) { v.Enrollment.ChallengeID = "bad" },
		"invalid receipt":       func(v *qualifiedIssuerSelector) { v.Enrollment.ReceiptSHA256 = "bad" },
	} {
		t.Run(name, func(t *testing.T) {
			v := s
			change(&v)
			if b, h, err := v.encode(); err != ErrConflict || b != nil || h != [32]byte{} || v.matches(a) {
				t.Fatal("invalid selector accepted", err)
			}
			b := wire(v)
			refuse(t, b, sha256.Sum256(b))
		})
	}
}

func TestQualifiedIssuerSelectorMatches(t *testing.T) {
	s, a := qualifiedSelectorFixture(t)
	if !s.matches(a) {
		t.Fatal("fixture selector mismatch")
	}
	// These are all well-formed in isolation. Only comparison against the
	// retained anchor can exclude role reuse and a different installation.
	for name, change := range map[string]func(*qualifiedIssuerSelector){
		"inventory key":        func(v *qualifiedIssuerSelector) { v.Key = a.Pins.Scope.Key },
		"first administrator":  func(v *qualifiedIssuerSelector) { v.Key = a.Pins.Keys[0] },
		"second administrator": func(v *qualifiedIssuerSelector) { v.Key = a.Pins.Keys[1] },
		"witness":              func(v *qualifiedIssuerSelector) { v.Key = a.Witness },
		"responder":            func(v *qualifiedIssuerSelector) { v.Key = a.ResponseKey },
		"anchor":               func(v *qualifiedIssuerSelector) { v.Anchor[1] ^= 1 },
		"plan file":            func(v *qualifiedIssuerSelector) { v.Installation.PlanFile[1] ^= 1 },
		"intent":               func(v *qualifiedIssuerSelector) { v.Installation.Intent[1] ^= 1 },
		"completion":           func(v *qualifiedIssuerSelector) { v.Installation.Complete[1] ^= 1 },
		"DATA":                 func(v *qualifiedIssuerSelector) { v.Installation.DataIdentity[1] ^= 1 },
		"enrollment":           func(v *qualifiedIssuerSelector) { v.Installation.Enrollment[1] ^= 1 },
		"review challenge":     func(v *qualifiedIssuerSelector) { v.Challenge = strings.Repeat("f", 64) },
		"node":                 func(v *qualifiedIssuerSelector) { v.Enrollment.NodeID = strings.Repeat("f", 32) },
		"plan":                 func(v *qualifiedIssuerSelector) { v.Enrollment.InstallPlanSHA256 = strings.Repeat("f", 64) },
		"generation":           func(v *qualifiedIssuerSelector) { v.Enrollment.GenerationSHA256 = strings.Repeat("f", 64) },
		"qualification":        func(v *qualifiedIssuerSelector) { v.Enrollment.ChallengeID = strings.Repeat("f", 32) },
		"receipt":              func(v *qualifiedIssuerSelector) { v.Enrollment.ReceiptSHA256 = strings.Repeat("f", 64) },
	} {
		t.Run(name, func(t *testing.T) {
			v := s
			change(&v)
			if _, _, err := v.encode(); err != nil || v.matches(a) {
				t.Fatal("expected well-formed selector for a different anchor", err)
			}
		})
	}
	other := a
	other.LockedReview[0] ^= 1
	if _, _, err := other.encode(); err != nil || s.matches(other) {
		t.Fatal("changed locked review bypassed anchor pin", err)
	}
}
