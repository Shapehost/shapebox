package nodeclient

import (
	"testing"
	"time"
)

func TestQualificationRenewalLeadAfterRestart(t *testing.T) {
	for _, tc := range []struct {
		name               string
		elapsed, remaining time.Duration
		current, renew     bool
	}{
		{"fast", time.Second, 90 * time.Second, true, false},
		{"preparation", 54 * time.Second, 105 * time.Second, true, true},
		{"slow", 75 * time.Second, 90 * time.Second, true, true},
		{"slow outside window", 75 * time.Second, 150 * time.Second, true, false},
		{"no longer current", time.Second, 10 * time.Minute, false, true},
		{"expired", time.Second, -time.Second, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newHistoryFixture(t)
			p := f.c.state.Qualification
			until := time.Now().UTC().Add(tc.remaining)
			p.Accepted.ValidUntil = until
			p.Accepted.AcceptedAt = until.Add(-15 * time.Minute)
			p.Receipt.CompletedAt = p.Accepted.AcceptedAt.Add(-time.Second)
			p.Receipt.StartedAt = p.Receipt.CompletedAt.Add(-tc.elapsed)
			p.Challenge.IssuedAt = p.Receipt.StartedAt.Add(-time.Second)
			if tc.name == "preparation" {
				p.Challenge.IssuedAt = p.Accepted.AcceptedAt.Add(-65 * time.Second)
			}
			p.Challenge.ExpiresAt = p.Challenge.IssuedAt.Add(5 * time.Minute)
			p.Accepted.ReceiptSHA256 = receiptDigest(*p.Receipt)
			if err := f.c.save(); err != nil {
				t.Fatal(err)
			}
			f.restart()
			f.c.mu.Lock()
			defer f.c.mu.Unlock()
			old := f.c.state.Qualification
			next, bindOnly, err := f.c.prepareQualificationLocked(p.Generation, tc.current)
			if err != nil {
				t.Fatal(err)
			}
			if bindOnly == tc.renew || (next.Key != old.Key) != tc.renew || (next.Accepted == nil) != tc.renew {
				t.Fatalf("want renewal %v, got bindOnly=%v sameKey=%v accepted=%v", tc.renew, bindOnly, next.Key == old.Key, next.Accepted != nil)
			}
			if !old.Accepted.ValidUntil.Equal(until) {
				t.Fatal("acceptance validity changed")
			}
		})
	}
}
