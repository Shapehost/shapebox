package serviceinstall

import (
	"context"
	"crypto/tls"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestInstalledOperator(t *testing.T) {
	for _, name := range []string{"forward", "rollback", "no_peer", "no_listener", "no_observer", "no_reader", "mismatch", "no_operator_pin", "no_retention", "expired", "canceled"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			now := time.Now().UTC().Truncate(time.Second)
			r := upgradegrant.RollbackHeartbeatRegistration{
				Node: strings.Repeat("a", 32), Certificate: [32]byte{1}, Expires: now.Add(time.Hour), Sequence: 23,
				Generation: hash([]byte("restored")), SourceGeneration: hash([]byte("source")),
				Binding:          upgradegrant.ReplayBinding{FromReceiptSHA256: hash([]byte("previous")), PlanSHA256: hash([]byte("plan")), AuthorizationSHA256: hash([]byte("auth"))},
				IssuerHeadSHA256: hash([]byte("issuer")), RollbackIntentSHA256: hash([]byte("intent")),
				Intent: now.Add(-time.Hour), RollbackIntent: now.Add(-time.Minute),
			}
			observer := modernRestartObserver{registration: r,
				operator: func(context.Context) (upgradegrant.RollbackHeartbeatConfirmation, error) {
					t.Fatal("read before confirmation")
					return upgradegrant.RollbackHeartbeatConfirmation{}, nil
				},
				retain: func(context.Context, rollbackWitnessEvidence) error {
					t.Fatal("retained before confirmation")
					return nil
				},
			}
			accepts := 0
			o := &installedOperator{peer: [32]byte{1},
				accept:   func(context.Context) (*tls.Conn, error) { accepts++; return nil, ErrRecoveryRequired },
				observer: func(context.Context) (modernRestartObserver, error) { return observer, nil },
				load: func(context.Context) (rollbackWitnessEvidence, error) {
					t.Fatal("load before confirmation")
					return rollbackWitnessEvidence{}, nil
				},
			}
			switch name {
			case "no_peer":
				o.peer = [32]byte{}
			case "no_listener":
				o.accept = nil
			case "no_observer":
				o.observer = nil
			case "no_reader":
				o.load = nil
			case "mismatch":
				observer.registration.Sequence++
			case "no_operator_pin":
				observer.operator = nil
			case "no_retention":
				observer.retain = nil
			case "expired":
				r.Expires = now
				observer.registration = r
			case "canceled":
				cancel()
			}
			if name == "forward" {
				f := upgradegrant.HeartbeatRegistration{HeartbeatAttempt: upgradegrant.HeartbeatAttempt{Node: r.Node, Certificate: r.Certificate, Sequence: r.Sequence, Generation: r.Generation, Expires: r.Expires, Pending: upgradegrant.Pending{Plan: r.Binding.PlanSHA256, Authorization: r.Binding.AuthorizationSHA256}}, Intent: r.Intent, SourceGeneration: r.SourceGeneration, TargetManifest: hash([]byte("manifest")), TargetHelper: hash([]byte("helper"))}
				if wait, err := o.forward(ctx, f); err != ErrRecoveryRequired || wait != nil {
					t.Fatal("unverified forward")
				}
			} else if review, err := o.rollback(ctx, r); err != ErrRecoveryRequired || review.confirm != nil {
				t.Fatal("unverified rollback")
			}
			if name == "rollback" || name == "forward" {
				if _, err := o.rollback(ctx, r); err != ErrRecoveryRequired || accepts != 1 || o.available() {
					t.Fatal("retried connection")
				}
			} else if accepts != 0 {
				t.Fatal("unexpected connection")
			}
		})
	}
}
