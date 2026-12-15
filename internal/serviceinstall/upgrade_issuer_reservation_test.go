package serviceinstall

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func reservationInputs(t *testing.T, f issuerPublicationFixture, a upgradeAuthorizationPayload) (upgradeReservedGrant, upgradeReservationWindow, string) {
	t.Helper()
	var row upgradeIssuerEntry
	if err := json.Unmarshal([]byte(f.Row), &row); err != nil {
		t.Fatal(err)
	}
	return upgradeReservedGrant{f.Next, strings.Repeat("c", 32), hash([]byte("original")), a},
		upgradeReservationWindow{a.GenerationSHA256, a.MaintenanceMode, a.UpgradeAllowed, a.StoppedMachines, a.IssuedAt, a.ExpiresAt}, string(row.Authorization)
}

func TestUpgradeIssuerReservation(t *testing.T) {
	g := newUpgradeFixture(t)
	f := publicationWithGrant(t, g)
	review, window, raw := reservationInputs(t, f, g.a)
	for _, name := range []string{
		"pending", "committed after expiry", "missing reservation", "unreadable checkpoint", "wrong prior",
		"wrong admin", "wrong request", "wrong policy", "other installation", "substitute", "resigned fork",
		"invalid signature", "noncanonical", "oversized", "history error", "missing history", "lost reservation",
		"history advanced", "divergent history", "withdrawn", "uncordoned", "generation", "machine count",
		"review expired", "observation in future", "expired at finish", "clock rollback", "canceled",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			p := f.publisher(t)
			r, w := review, window
			envelope := raw
			start, end := g.now, g.now
			want := upgradeReservationUnknown
			switch name {
			case "pending":
				want = upgradeReservationPending
			case "committed after expiry":
				want = upgradeReservationCommitted
				start, end = g.a.ExpiresAt, g.a.ExpiresAt
				w = upgradeReservationWindow{}
			case "wrong prior":
				p.prior.Head = hash(nil)
			case "wrong admin":
				r.AdminID = strings.Repeat("d", 32)
			case "wrong request":
				r.RequestKeySHA256 = hash([]byte("other"))
			case "wrong policy":
				r.Payload.PolicyID = strings.Repeat("d", 32)
			case "other installation":
				r.Next.Installation = hash(nil)
			case "substitute", "resigned fork":
				other := *g
				other.a.ID = strings.Repeat("d", 32)
				envelope = string(other.sign(t))
				if name == "resigned fork" {
					r.Payload = other.a
				}
			case "invalid signature":
				other := *g
				other.domain = "different"
				envelope = string(other.sign(t))
				// Match the altered row hash to exercise signature validation.
				r.Next.Head = hash([]byte(strings.Replace(f.Row, raw, envelope, 1)))
			case "noncanonical":
				envelope += " "
			case "oversized":
				envelope = strings.Repeat(" ", (16<<10)+1)
			case "withdrawn":
				w.UpgradeAllowed = false
			case "uncordoned":
				w.MaintenanceMode = "active"
			case "generation":
				w.GenerationSHA256 = hash(nil)
			case "machine count":
				w.StoppedMachines++
			case "review expired":
				w.ReviewUntil = start
			case "observation in future":
				w.ObservedAt = start.Add(time.Second)
			case "expired at finish":
				end = g.a.ExpiresAt
				w.ReviewUntil = end.Add(time.Second)
			case "clock rollback":
				end = start.Add(-time.Nanosecond)
			}
			checkpoints, histories := 0, 0
			p.checkpoint = func(context.Context) (upgradeIssuerStatement, error) {
				checkpoints++
				if name == "missing reservation" || name == "lost reservation" && checkpoints == 2 {
					return f.Prior, nil
				}
				if name == "unreadable checkpoint" {
					return r.Next, ErrRecoveryRequired
				}
				if name == "canceled" && checkpoints == 2 {
					cancel()
				}
				return r.Next, nil
			}
			p.history = func(context.Context) (upgradeIssuerStatement, []string, error) {
				histories++
				if name == "history error" {
					return f.Prior, []string{}, ErrRecoveryRequired
				}
				if name == "missing history" {
					return f.Prior, nil, nil
				}
				if name == "divergent history" {
					fork := strings.Replace(f.Row, hash([]byte("original")), hash([]byte("other")), 1)
					h := f.Next
					h.Head = hash([]byte(fork))
					return h, []string{fork}, nil
				}
				if name == "committed after expiry" || name == "history advanced" && histories == 2 {
					return f.Next, []string{f.Row}, nil
				}
				return f.Prior, []string{}, nil
			}
			// A diagnostic comparison must work with no signing or write capability.
			p.sign = nil
			clock := func() time.Time { now := start; start = end; return now }
			got, err := p.compareReservation(ctx, r, envelope, w, clock)
			if got != want || want == upgradeReservationUnknown && err != ErrRecoveryRequired ||
				want != upgradeReservationUnknown && (err != nil || checkpoints != 2 || histories != 2) {
				t.Fatal(got, err, checkpoints, histories)
			}
		})
	}
}

func TestUpgradeIssuerReservationPrefix(t *testing.T) {
	g := newUpgradeFixture(t)
	f := publicationWithGrant(t, g)
	p := f.publisher(t)
	p.prior = f.Next
	g.a.ID = strings.Repeat("d", 32)
	envelope := g.sign(t)
	r, w, _ := reservationInputs(t, f, g.a)
	r.Next.Count = 2
	r.RequestKeySHA256 = hash([]byte("second"))
	raw := upgradeJSON(t, upgradeIssuerEntry{2, p.prior.Head, r.AdminID, r.RequestKeySHA256, json.RawMessage(envelope)})
	r.Next.Head = hash(raw)
	p.checkpoint = func(context.Context) (upgradeIssuerStatement, error) { return r.Next, nil }
	rows := []string{f.Row, "preserve"}
	p.history = func(context.Context) (upgradeIssuerStatement, []string, error) { return f.Next, rows[:1], nil }
	check := func(want upgradeReservationState) {
		t.Helper()
		state, err := p.compareReservation(t.Context(), r, string(envelope), w, func() time.Time { return g.now })
		if state != want || (err == nil) != (want != upgradeReservationUnknown) || rows[1] != "preserve" {
			t.Fatal(state, err, rows[1])
		}
	}
	check(upgradeReservationPending)
	rows[0] += " "
	check(upgradeReservationUnknown)
	rows[0] = f.Row
	// A valid signature and matching reservation cannot reuse a request key.
	r.RequestKeySHA256 = hash([]byte("original"))
	r.Next.Head = hash(upgradeJSON(t, upgradeIssuerEntry{2, p.prior.Head, r.AdminID, r.RequestKeySHA256, envelope}))
	check(upgradeReservationUnknown)
}
