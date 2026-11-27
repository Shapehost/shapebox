package transitiontest

import (
	"testing"
	"time"
)

// TestPreparationBuilderValid: the SEC-19 matrix bodies pass structural
// validation at any time and stay bound to their own policy.
func TestPreparationBuilderValid(t *testing.T) {
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.FixedZone("CET", 3600))
	p, e := Preparation(now)
	c, _ := Resume()
	if p.PolicyID == c.Policy.PolicyID || e.PolicySHA256 == c.Evidence.PolicySHA256 {
		t.Fatal("preparation reuses the fixture resume's policy")
	}
	if !p.ValidAt(now) || p.ValidAt(now.Add(25*time.Hour)) || p.ValidAt(now.Add(-2*time.Hour)) {
		t.Fatal("preparation policy window", p.NotBefore, p.ExpiresAt)
	}
	if e.PolicySHA256 != p.SHA256() || !e.Valid() {
		t.Fatal("preparation evidence not bound to its policy")
	}
}
