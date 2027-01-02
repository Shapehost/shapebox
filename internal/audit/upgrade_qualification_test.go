package audit

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestCheckUpgradeQualification(t *testing.T) {
	node, challenge := "node-a", strings.Repeat("a", 32)
	generation, digest := strings.Repeat("b", 64), strings.Repeat("c", 64)
	fingerprint := bytes.Repeat([]byte{1}, 32)
	accepted := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	sampled := accepted.Add(time.Second)
	r := Row{
		Seq: 17, EventID: strings.Repeat("d", 32), Schema: Schema, OccurredAt: accepted,
		ActorKind: "node", ActorID: node, AuthnMethod: "node_mtls", NodeCertFingerprint: fingerprint,
		Action: "qualification.accept", Outcome: "succeeded", TargetKind: "node", TargetID: node,
		PrevHash: bytes.Repeat([]byte{2}, 32),
		Details:  []byte(`{"receipt_sha256": "` + digest + `", "challenge_id": "` + challenge + `", "generation_sha256": "` + generation + `"}`),
	}
	// Rehash each changed row so that a semantic mismatch must fail even
	// when the stored hash is correct. The database renders JSONB in its own order.
	seal := func(row Row) Row {
		t.Helper()
		canonical, err := CanonicalJSON(row.Details)
		if err != nil {
			t.Fatal(err)
		}
		forHash := row
		forHash.Details = canonical
		row.RowHash = Hash(forHash, row.PrevHash)
		return row
	}
	match := func(events ...Row) bool {
		return matchesUpgradeQualification(events, node, challenge, generation, digest, fingerprint, accepted, sampled)
	}
	r = seal(r)
	end := r
	end.OccurredAt = sampled
	if !match(r) || !match(seal(end)) || match() || match(r, r) {
		t.Fatal("expected exactly one acceptance in the inclusive window")
	}
	broken := r
	broken.RowHash = bytes.Repeat([]byte{3}, 32)
	if match(broken) {
		t.Fatal("accepted a damaged row")
	}
	for name, change := range map[string]func(*Row){
		"early":       func(v *Row) { v.OccurredAt = accepted.Add(-time.Microsecond) },
		"late":        func(v *Row) { v.OccurredAt = sampled.Add(time.Microsecond) },
		"actor":       func(v *Row) { v.ActorID = "node-b" },
		"target":      func(v *Row) { v.TargetID = "node-b" },
		"certificate": func(v *Row) { v.NodeCertFingerprint = bytes.Repeat([]byte{4}, 32) },
		"method":      func(v *Row) { v.AuthnMethod = "ticket" },
		"session":     func(v *Row) { v.AuthSessionID = "session" },
		"admin":       func(v *Row) { v.PlatformAdmin = true },
		"action":      func(v *Row) { v.Action = "qualification.retire" },
		"outcome":     func(v *Row) { v.Outcome = "refused" },
		"challenge": func(v *Row) {
			v.Details = bytes.ReplaceAll(v.Details, []byte(challenge), []byte(strings.Repeat("e", 32)))
		},
		"generation":  func(v *Row) { v.Details = bytes.ReplaceAll(v.Details, []byte(generation), []byte(digest)) },
		"digest":      func(v *Row) { v.Details = bytes.ReplaceAll(v.Details, []byte(digest), []byte(generation)) },
		"extra field": func(v *Row) { v.Details = bytes.ReplaceAll(v.Details, []byte("}"), []byte(`,"extra":true}`)) },
	} {
		v := r
		change(&v)
		if match(seal(v)) {
			t.Errorf("accepted mismatched %s", name)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if ok, err := CheckUpgradeQualification(ctx, new(sql.Tx), node, challenge, generation, digest, fingerprint, accepted, sampled); ok || !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation lost")
	}
}
