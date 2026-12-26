//go:build linux || darwin

package userclient

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestUpgradeConfirmationExchange(t *testing.T) {
	for _, name := range []string{"success", "missing_pin", "wrong_registration", "reused_custody", "reused_peer", "canceled"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			start, stop := context.WithCancel(ctx)
			defer stop()
			ex := newOperatorExchange(t, ctx, "rollback")
			r := *ex.reviewed.Rollback
			dir, err := os.Open(privateDir(t))
			if err != nil {
				t.Fatal(err)
			}
			defer dir.Close()
			remote := privateDir(t)
			publisher, writer := listenExchange(t, ctx, "publisher.test", upgradegrant.CustodyALPN)
			reader, custodian := listenExchange(t, ctx, "reader.test", upgradegrant.CustodyALPN)
			witness, confirmation := listenExchange(t, ctx, "confirmation.test", upgradegrant.ConfirmationALPN)
			observations := 0
			cfg := UpgradeOperatorConfig{
				Archive: dir, Custodian: publisher, Confirmation: &confirmation, ConfirmationCustody: reader,
				Observe: func(context.Context) (string, error) {
					observations++
					return ex.poll.Invocation, nil
				},
			}
			if name == "reused_custody" || name == "reused_peer" {
				endpoint, connected := refusalEndpoint(t, "installer.test", upgradegrant.OperatorALPN)
				cfg.Installer = endpoint
				if name == "reused_custody" {
					cfg.ConfirmationCustody = publisher
				} else {
					confirmation.Peer = endpoint.Peer
				}
				err := ex.client.RunUpgradeOperator(start, ex.reviewed, cfg)
				if connected() || err == nil || ctx.Err() != nil || ex.sessions.Load() != 0 || ex.registrations.Load() != 0 || observations != 0 {
					t.Fatal("shared role reached the installer or control plane")
				}
				return
			}

			endpoint, installer := listenExchange(t, ctx, "installer.test", upgradegrant.OperatorALPN)
			cfg.Installer = endpoint
			review := r
			if name == "wrong_registration" {
				review.Sequence++
			}
			read, err := witness.ConfirmationReader(review, endpoint.Peer, installer.Peer, publisher.Peer, writer.Peer, reader.Peer, custodian.Peer)
			if err != nil {
				t.Fatal(err)
			}
			// Publication and immediate readback use one pair of credentials.
			// The witness request must reopen the same pin with read-only credentials.
			readCount := map[string]int{"success": 2, "missing_pin": 1}[name]
			custody := make(chan error, 5)
			go func() {
				for i := range 3 {
					custody <- exchangePin(ctx, writer, remote, r, i == 0, false)
				}
				for range readCount {
					custody <- exchangePin(ctx, custodian, remote, r, false, false)
				}
			}()
			type outcome struct {
				exchangeOutcome
				confirmation upgradegrant.RollbackHeartbeatConfirmation
				readErr      error
			}
			done := make(chan outcome, 1)
			go func() {
				stream, err := installer.AcceptInstaller(ctx)
				if err != nil {
					done <- outcome{exchangeOutcome: exchangeOutcome{err: err}}
					stop()
					return
				}
				got := outcome{exchangeOutcome: ex.install(ctx, stream)}
				if got.err != nil || got.result.Rollback == nil || name == "canceled" {
					stop()
					done <- got
					return
				}
				if name == "missing_pin" {
					if err := os.Remove(filepath.Join(remote, r.Binding.PlanSHA256+".pin")); err != nil {
						got.err = err
						stop()
						done <- got
						return
					}
				}
				got.confirmation, got.readErr = read(ctx)
				done <- got
			}()
			err = ex.client.RunUpgradeOperator(start, ex.reviewed, cfg)
			got := <-done
			if ctx.Err() != nil || got.err != nil || !got.armed || got.result.Rollback == nil ||
				!got.result.Rollback.Matches(r, ex.poll.Invocation) || got.result.Forward != nil ||
				ex.registrations.Load() != 1 || ex.polls.Load() != 1 || observations < 3 {
				t.Fatal("missing initial retained confirmation", err, got.err)
			}
			for i := range 3 + readCount {
				select {
				case e := <-custody:
					if (e != nil) != (name == "missing_pin" && i == 3) {
						t.Fatal("unexpected custody result", i, e)
					}
				case <-ctx.Done():
					t.Fatal("missing custody exchange", i)
				}
			}
			if name == "success" {
				if err != nil || got.readErr != nil || got.confirmation != *got.result.Rollback {
					t.Fatal("witness did not receive the retained confirmation", err, got.readErr)
				}
			} else if err == nil || got.confirmation != (upgradegrant.RollbackHeartbeatConfirmation{}) || name != "canceled" && got.readErr == nil {
				t.Fatal("unverified confirmation escaped")
			}
		})
	}
}
