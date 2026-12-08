package executiongrant

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/guestdesktop"
	"strings"
	"testing"
	"time"
)

func desktopFixture(t *testing.T) (*Signer, guestdesktop.Discovery, guestdesktop.Open, time.Time) {
	t.Helper()
	pem, e := GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	s, e := NewSigner(pem)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	d := guestdesktop.Discovery{Version: 1, Runtime: guestdesktop.Runtime{ProjectID: strings.Repeat("1", 32), MachineID: strings.Repeat("2", 32), AssignmentID: strings.Repeat("3", 32), StartOperationID: strings.Repeat("4", 32), StartCommandSHA256: strings.Repeat("5", 64), NodeID: "node-1", NodeGenerationSHA256: strings.Repeat("6", 64), MachineGeneration: 1, AssignmentEpoch: 1}, Policy: guestdesktop.FixedPolicy(), SessionID: strings.Repeat("7", 32), ChallengeID: strings.Repeat("8", 32), Mode: guestdesktop.ModeView}
	q := guestdesktop.Open{Version: 1, Identity: guestdesktop.Identity{Runtime: d.Runtime, Policy: d.Policy, Epochs: guestdesktop.Epochs{GuestBootID: "11111111-1111-1111-1111-111111111111", AgentEpoch: strings.Repeat("9", 32), DesktopEpoch: strings.Repeat("a", 32)}, SessionID: d.SessionID, AttachmentID: strings.Repeat("b", 32), Mode: d.Mode}, ExpiresAt: now.Add(20 * time.Second)}
	return s, d, q, now
}
func TestDesktopGrantDomainAndIdentity(t *testing.T) {
	s, d, q, now := desktopFixture(t)
	discovery, e := s.SignDesktopDiscovery(d, now)
	if e != nil || VerifyDesktopDiscovery(s.PublicKey(), discovery, d, now) != nil {
		t.Fatal(e)
	}
	changed := d
	changed.ChallengeID = strings.Repeat("0", 32)
	if VerifyDesktopDiscovery(s.PublicKey(), discovery, changed, now) == nil {
		t.Fatal("changed challenge accepted")
	}
	g, e := s.SignDesktopOpen(q, now)
	if e != nil || VerifyDesktopOpen(s.PublicKey(), g, q, now) != nil {
		t.Fatal(e)
	}
	renew := guestdesktop.Renew{Version: q.Version, Identity: q.Identity, ExpiresAt: q.ExpiresAt}
	if VerifyDesktopRenew(s.PublicKey(), g, renew, now) == nil || VerifyDesktopDiscovery(s.PublicKey(), g, d, now) == nil {
		t.Fatal("cross-purpose grant accepted")
	}
	rg, e := s.SignDesktopRenew(renew, now)
	if e != nil || VerifyDesktopRenew(s.PublicKey(), rg, renew, now) != nil {
		t.Fatal(e)
	}
	if VerifyDesktopOpen(s.PublicKey(), rg, q, now) == nil {
		t.Fatal("renew opens new attachment")
	}
	for name, mutate := range map[string]func(*guestdesktop.Open){"mode": func(v *guestdesktop.Open) { v.Identity.Mode = guestdesktop.ModeControl }, "epoch": func(v *guestdesktop.Open) { v.Identity.DesktopEpoch = strings.Repeat("c", 32) }, "attachment": func(v *guestdesktop.Open) { v.Identity.AttachmentID = strings.Repeat("d", 32) }, "generation": func(v *guestdesktop.Open) { v.Identity.MachineGeneration++ }, "expiry": func(v *guestdesktop.Open) { v.ExpiresAt = v.ExpiresAt.Add(time.Second) }} {
		t.Run(name, func(t *testing.T) {
			v := q
			mutate(&v)
			if VerifyDesktopOpen(s.PublicKey(), g, v, now) == nil {
				t.Fatal("unbound desktop identity")
			}
		})
	}
	if VerifyDesktopOpen(s.PublicKey(), g, q, q.ExpiresAt) == nil {
		t.Fatal("expired grant accepted")
	}
	q.ExpiresAt = now.Add(31 * time.Second)
	if _, e = s.SignDesktopOpen(q, now); e == nil {
		t.Fatal("overlong lease signed")
	}
}
func TestDesktopFieldsCannotSmuggleIntoLegacyGrants(t *testing.T) {
	s, d, _, now := desktopFixture(t)
	legacy, e := s.Sign(d.StartCommandSHA256, d.NodeID, d.NodeGenerationSHA256, d.StartOperationID, now)
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(legacy.Payload)
	if strings.Contains(string(raw), "desktop_") {
		t.Fatal("legacy bytes changed")
	}
	bad := legacy
	bad.Payload.DesktopSessionID = d.SessionID
	bad.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.key, signingBytes(bad.Payload)))
	if Verify(s.PublicKey(), bad, now) == nil {
		t.Fatal("legacy scope accepted desktop fields")
	}
	g, e := s.SignDesktopDiscovery(d, now)
	if e != nil {
		t.Fatal(e)
	}
	g.Payload.ExpiresAt = now.Add(31 * time.Second)
	g.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.key, signingBytes(g.Payload)))
	if Verify(s.PublicKey(), g, now) == nil {
		t.Fatal("signed overlong desktop grant accepted")
	}
}

func TestDesktopDiscoveryDeadlineCap(t *testing.T) {
	s, d, _, now := desktopFixture(t)
	until := now.Add(3 * time.Second)
	g, e := s.SignDesktopDiscoveryUntil(d, now, until)
	if e != nil || !g.Payload.ExpiresAt.Equal(until) || VerifyDesktopDiscovery(s.PublicKey(), g, d, now) != nil {
		t.Fatal("deadline cap", e)
	}
	if VerifyDesktopDiscovery(s.PublicKey(), g, d, until) == nil {
		t.Fatal("expired principal-bound grant")
	}
	for _, expiry := range []time.Time{now, now.Add(-time.Second), now.Add(DesktopMaxLifetime + time.Nanosecond)} {
		if _, e := s.SignDesktopDiscoveryUntil(d, now, expiry); e == nil {
			t.Fatal("invalid discovery deadline signed")
		}
	}
}
