package executiongrant

import (
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testSigner(t *testing.T) *Signer {
	t.Helper()
	p, e := GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	s, e := NewSigner(p)
	if e != nil {
		t.Fatal(e)
	}
	return s
}
func TestGrantBindingExpiryAndSignature(t *testing.T) {
	s := testSigner(t)
	now := time.Now().UTC()
	h, generation, op := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 32)
	g, e := s.Sign(h, "node-a", generation, op, now)
	if e != nil {
		t.Fatal(e)
	}
	if e = VerifyFor(s.PublicKey(), g, h, "node-a", generation, op, now); e != nil {
		t.Fatal(e)
	}
	for _, when := range []time.Time{now.Add(MaxLifetime), now.Add(MaxLifetime + time.Second), now.Add(-6 * time.Second), {}} {
		if Verify(s.PublicKey(), g, when) == nil {
			t.Fatal("invalid time accepted", when)
		}
	}
	for _, tuple := range [][4]string{{strings.Repeat("d", 64), "node-a", generation, op}, {h, "node-b", generation, op}, {h, "node-a", strings.Repeat("d", 64), op}, {h, "node-a", generation, strings.Repeat("d", 32)}} {
		if VerifyFor(s.PublicKey(), g, tuple[0], tuple[1], tuple[2], tuple[3], now) == nil {
			t.Fatal("wrong binding accepted")
		}
	}
	if Verify(testSigner(t).PublicKey(), g, now) == nil {
		t.Fatal("wrong key accepted")
	}
	for _, mutate := range []func(*Grant){func(g *Grant) { g.Payload.NodeID = "node-b" }, func(g *Grant) { g.Payload.Scope = "other" }, func(g *Grant) { g.Signature += "=" }, func(g *Grant) { g.Payload.KeyID = strings.Repeat("0", 64) }} {
		bad := g
		mutate(&bad)
		if Verify(s.PublicKey(), bad, now) == nil {
			t.Fatal("tampering accepted")
		}
	}
	bad := g
	bad.Payload.ExpiresAt = now.Add(MaxLifetime + time.Second)
	bad.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.key, signingBytes(bad.Payload)))
	if Verify(s.PublicKey(), bad, now) == nil {
		t.Fatal("signed overlong grant accepted")
	}
	if _, e = s.Sign(h, "node-a", generation, op, time.Time{}); e == nil {
		t.Fatal("zero issuance accepted")
	}
}
func TestSignerProtectedKey(t *testing.T) {
	p, e := GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	for _, bad := range [][]byte{nil, []byte("invalid"), append(append([]byte(nil), p...), p...)} {
		if _, e = NewSigner(bad); e == nil {
			t.Fatal("invalid PEM accepted")
		}
	}
	path := filepath.Join(t.TempDir(), "signer.pem")
	if e = os.WriteFile(path, p, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = LoadSigner(path); e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(path, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e = LoadSigner(path); e == nil {
		t.Fatal("public readable key accepted")
	}
}

func TestExecutionSignerRotationPreservesOriginalGrant(t *testing.T) {
	old, next := testSigner(t), testSigner(t)
	at := time.Now().UTC()
	hash, generation, op := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 32)
	before, err := old.Sign(hash, "node-a", generation, op, at)
	if err != nil {
		t.Fatal(err)
	}
	cutover := at.Add(MaxLifetime / 2)
	after, err := next.Sign(hash, "node-a", generation, op, cutover)
	if err != nil {
		t.Fatal(err)
	}
	swapped := before
	swapped.Payload.KeyID = next.KeyID()
	for _, tc := range []struct {
		name   string
		signer *Signer
		grant  Grant
		now    time.Time
		want   bool
	}{
		{"original during overlap", old, before, cutover, true},
		{"replacement during overlap", next, after, cutover, true},
		{"stale verifier", old, after, cutover, false},
		{"old key removed", next, before, cutover, false},
		{"relabeled old signature", next, swapped, cutover, false},
		{"original expires", old, before, before.Payload.ExpiresAt, false},
		{"replacement still valid", next, after, before.Payload.ExpiresAt, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := VerifyFor(tc.signer.PublicKey(), tc.grant, hash, "node-a", generation, op, tc.now)
			if (err == nil) != tc.want {
				t.Fatalf("verification returned %v, want valid=%v", err, tc.want)
			}
		})
	}
}

func TestExecutionSignerRefusesDamagedPredecessor(t *testing.T) {
	raw, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	// pem.Decode may skip a damaged old key and silently choose a later key.
	if _, err := NewSigner(append([]byte("-----BEGIN PRIVATE KEY-----\nincomplete\n"), raw...)); err == nil {
		t.Fatal("loaded a replacement from a damaged key file")
	}
}
