//go:build integration

package machines

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
)

func TestUpgradeHeartbeatPacket(t *testing.T) {
	for _, direction := range []string{"forward", "rollback"} {
		t.Run(direction, func(t *testing.T) {
			f := upgradeSettlementWithValidity(t, 20*time.Minute)
			svc := auth.NewService(f.db)
			const email = "issuer@example.test"
			password := rand.Text()
			if _, err := svc.RecoverLocalAdministrator(f.ctx, email, password); err != nil {
				t.Fatal(err)
			}
			login, err := svc.Login(f.ctx, email, password)
			if err != nil {
				t.Fatal(err)
			}
			p, err := svc.Authenticate(f.ctx, login.SessionToken)
			if err != nil {
				t.Fatal(err)
			}
			var event string
			if err := f.db.QueryRowContext(f.ctx, `SELECT event_id FROM audit_events WHERE action='auth.login' AND actor_id=$1 AND auth_session_id=$2`, p.User.ID, p.SessionID).Scan(&event); err != nil {
				t.Fatal(err)
			}
			evidence, proposal, invocation, body := heartbeatSourceFixture(t, f, direction)
			now := time.Now().UTC()
			observation := UpgradeObservation{Actor: p.User.ID, LoginEvent: event, ObserveUntil: now.Add(time.Minute), Evidence: evidence}
			raw, err := observation.MarshalPacket()
			if err != nil {
				t.Fatal(err)
			}
			for _, private := range []string{p.SessionID, login.SessionToken, login.CSRFToken, password} {
				if private != "" && bytes.Contains(raw, []byte(private)) {
					t.Fatal("packet included private login material")
				}
			}
			var ordinary UpgradeObservation
			if err := json.Unmarshal(raw, &ordinary); err != nil || !reflect.DeepEqual(ordinary, UpgradeObservation{}) {
				t.Fatal("ordinary JSON accepted independent evidence")
			}
			if public, err := json.Marshal(observation); err != nil || string(public) != "{}" {
				t.Fatal("ordinary JSON exposed independent evidence")
			}
			offset := observation
			offset.ObserveUntil = offset.ObserveUntil.In(time.FixedZone("operator", 3600))
			if canonical, err := offset.MarshalPacket(); err != nil || !bytes.Equal(raw, canonical) {
				t.Fatal("changed absolute observation deadline", err)
			}
			parsed, err := ParseUpgradeObservation(raw)
			if err != nil || !reflect.DeepEqual(parsed, observation) {
				t.Fatal("changed reviewed observation", err)
			}
			again, err := parsed.MarshalPacket()
			if err != nil || !bytes.Equal(raw, again) {
				t.Fatal("unstable packet encoding", err)
			}

			refuse := func(name string, bad []byte) {
				t.Helper()
				got, err := ParseUpgradeObservation(bad)
				if !errors.Is(err, ErrInvalid) || !reflect.DeepEqual(got, UpgradeObservation{}) {
					t.Fatal("accepted malformed packet", name, err)
				}
			}
			refuse("empty", nil)
			refuse("truncated", raw[:len(raw)-1])
			refuse("trailing", append(bytes.Clone(raw), '\n'))
			refuse("unknown", append([]byte(`{"Session":"unexpected",`), raw[1:]...))
			refuse("duplicate", append([]byte(`{"Version":1,`), raw[1:]...))
			refuse("wrong_case", bytes.Replace(raw, []byte(`"Actor":`), []byte(`"actor":`), 1))
			refuse("version", bytes.Replace(raw, []byte(`"Version":1`), []byte(`"Version":2`), 1))
			refuse("oversize", append(bytes.Clone(raw), bytes.Repeat([]byte(" "), UpgradeObservationLimit+1-len(raw))...))

			// A structurally valid encoding must still be rejected by both
			// the producer and consumer when the independent pins are invalid.
			mutate := func(name string, change func(*upgradeObservationPacket)) {
				t.Helper()
				var wire upgradeObservationPacket
				if err := json.Unmarshal(raw, &wire); err != nil {
					t.Fatal(err)
				}
				change(&wire)
				bad, err := json.Marshal(wire)
				if err != nil {
					t.Fatal(err)
				}
				refuse(name, bad)
				candidate := UpgradeObservation{Actor: wire.Actor, LoginEvent: wire.LoginEvent, ObserveUntil: wire.ObserveUntil,
					Evidence: UpgradeHeartbeatEvidence{Head: wire.Head, ReviewUntil: wire.ReviewUntil, Forward: wire.Forward, Rollback: wire.Rollback}}
				if out, err := candidate.MarshalPacket(); !errors.Is(err, ErrInvalid) || len(out) != 0 {
					t.Fatal("encoded invalid observation", name, err)
				}
			}
			mutate("actor", func(w *upgradeObservationPacket) { w.Actor = "Z" + w.Actor[1:] })
			mutate("login_event", func(w *upgradeObservationPacket) { w.LoginEvent = "" })
			mutate("expired_review", func(w *upgradeObservationPacket) { w.ReviewUntil = now.Add(-time.Second) })
			mutate("long_review", func(w *upgradeObservationPacket) { w.ReviewUntil = now.Add(50 * time.Second) })
			mutate("short_observation", func(w *upgradeObservationPacket) { w.ObserveUntil = w.ReviewUntil.Add(-time.Second) })
			mutate("expired_observation", func(w *upgradeObservationPacket) { w.ObserveUntil = now.Add(-time.Second) })
			mutate("long_observation", func(w *upgradeObservationPacket) { w.ObserveUntil = now.Add(4 * time.Minute) })
			mutate("issuer_key", func(w *upgradeObservationPacket) { w.Head.KeyID = strings.Repeat("e", 64) })
			mutate("no_direction", func(w *upgradeObservationPacket) { w.Forward = nil; w.Rollback = nil })
			if direction == "forward" {
				mutate("future_intent", func(w *upgradeObservationPacket) { w.Forward.Intent = now.Add(time.Minute) })
				mutate("invalid_plan", func(w *upgradeObservationPacket) { w.Forward.Pending.Plan = "" })
			} else {
				forward, _, _, _ := heartbeatSourceFixture(t, f, "forward")
				mutate("both_directions", func(w *upgradeObservationPacket) { w.Forward = forward.Forward })
				mutate("prior_unresolved", func(w *upgradeObservationPacket) { w.Rollback.Prior.PendingResolved = false })
				mutate("changed_intent", func(w *upgradeObservationPacket) { w.Rollback.IntentRecord += " " })
				mutate("changed_head", func(w *upgradeObservationPacket) { w.Rollback.Registration.IssuerHeadSHA256 = strings.Repeat("c", 64) })
			}

			// Consume the decoded packet against the real issuer history and
			// authenticated session. Keep the proposal independent of the wire.
			clear(raw)
			ctx, cancel := context.WithDeadline(f.ctx, parsed.ObserveUntil)
			defer cancel()
			store := NewStore(f.db)
			reviewer, err := store.ReviewUpgradeHeartbeatLogin(ctx, parsed.Actor, parsed.LoginEvent, time.Minute, parsed.Evidence)
			if err != nil {
				t.Fatal(err)
			}
			wait, err := reviewer.Register(f.ctx, p, time.Minute, proposal)
			if err != nil || wait == nil {
				t.Fatal("registration", err)
			}
			f.postHeartbeat(t, body)
			got, err := wait(f.ctx, invocation)
			if err != nil {
				t.Fatal(err)
			}
			if a := proposal.Forward; a != nil {
				if got.Rollback != nil || got.Forward == nil || !got.Forward.Matches(a.HeartbeatAttempt) || !got.Forward.AcceptedAt.Equal(f.review.HeartbeatAt) {
					t.Fatal("incorrect forward confirmation")
				}
			} else if got.Forward != nil || got.Rollback == nil || !got.Rollback.Matches(*proposal.Rollback, invocation) || !got.Rollback.AcceptedAt.Equal(f.review.HeartbeatAt) {
				t.Fatal("incorrect rollback confirmation")
			}
		})
	}
}
