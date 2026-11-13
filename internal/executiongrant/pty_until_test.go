package executiongrant

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestPTYExpiryCapPreservesWireAndResigns(t *testing.T) {
	key, e := GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	s, e := NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Date(2026, 11, 13, 12, 0, 0, 123456000, time.FixedZone("offset", 7200))
	hash, gen, op, session := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 32), strings.Repeat("d", 32)
	for _, discovery := range []bool{false, true} {
		t.Run(map[bool]string{false: "pty", true: "discovery"}[discovery], func(t *testing.T) {
			sign := func(until time.Time) (Grant, error) {
				if discovery {
					return s.SignPTYDiscoveryUntil(hash, "node", gen, op, now, until)
				}
				return s.SignPTYUntil(hash, "node", gen, op, session, now, until)
			}
			var original Grant
			if discovery {
				original, e = s.SignPTYDiscovery(hash, "node", gen, op, now)
			} else {
				original, e = s.SignPTY(hash, "node", gen, op, session, now)
			}
			if e != nil {
				t.Fatal(e)
			}
			for _, until := range []time.Time{now.Add(MaxLifetime), now.Add(time.Hour)} {
				g, e := sign(until)
				if e != nil {
					t.Fatal(e)
				}
				a, _ := json.Marshal(original)
				b, _ := json.Marshal(g)
				if string(a) != string(b) {
					t.Fatal("normal serialized grant changed")
				}
			}
			until := now.Add(2 * time.Second)
			g, e := sign(until)
			if e != nil || !g.Payload.ExpiresAt.Equal(until) || g.Payload.ExpiresAt.Location() != time.UTC {
				t.Fatal("cap not canonical", e)
			}
			if g.Signature == original.Signature {
				t.Fatal("expiry cap was not resigned")
			}
			if e = Verify(s.PublicKey(), g, now.Add(time.Second)); e != nil {
				t.Fatal("capped signature invalid", e)
			}
			if e = Verify(s.PublicKey(), g, until); e == nil {
				t.Fatal("grant accepted at cap")
			}
			changed := g
			changed.Payload.ExpiresAt = original.Payload.ExpiresAt
			if Verify(s.PublicKey(), changed, now) == nil {
				t.Fatal("unsigned extension accepted")
			}
			for _, invalid := range []time.Time{time.Time{}, now, now.Add(-time.Nanosecond)} {
				g, e := sign(invalid)
				if e == nil || g.Signature != "" {
					t.Fatal("nonfuture cap signed")
				}
			}
		})
	}
	var nilSigner *Signer
	if _, e = nilSigner.SignPTYUntil(hash, "node", gen, op, session, now, now.Add(time.Second)); e == nil {
		t.Fatal("nil signer accepted")
	}
	if _, e = s.SignPTYDiscoveryUntil("invalid", "node", gen, op, now, now.Add(time.Second)); e == nil {
		t.Fatal("invalid identity accepted")
	}
}
