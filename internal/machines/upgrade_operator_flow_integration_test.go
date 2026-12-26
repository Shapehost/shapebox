//go:build integration && (linux || darwin)

package machines_test

import (
	"context"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"github.com/shapehost/shapebox/internal/userclient"
)

// The installed journal and restart observation are fixture inputs. The
// operator connects separately to the installer, custodian and observer over TLS.
// The control plane checks the signed grant and consumes the actual first
// enrollment heartbeat in PostgreSQL.
func TestUpgradeOperatorFlow(t *testing.T) {
	for _, name := range []string{"forward", "rollback", "custody_refused", "changed_invocation", "late_invocation", "wrong_registration"} {
		t.Run(name, func(t *testing.T) {
			direction := "rollback"
			if name == "forward" {
				direction = "forward"
			}
			f := machines.NewUpgradeHTTPFixture(t, direction)
			ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
			var workers sync.WaitGroup
			defer func() { cancel(); workers.Wait() }()
			receive := func(ch <-chan error) error {
				t.Helper()
				select {
				case err := <-ch:
					return err
				case <-ctx.Done():
					t.Fatal("exchange timeout")
				}
				return nil
			}
			var remote *os.File
			client, principal := newUpgradeAdmin(t, ctx, f)
			endpoint, installer := newUpgradeLink(t, ctx, "installer.test")
			cfg := userclient.UpgradeOperatorConfig{Installer: endpoint}
			reviewed := upgradegrant.CoordinationRegistration{Forward: f.Evidence.Forward}
			private := func() *os.File {
				t.Helper()
				root := t.TempDir()
				if err := os.Chmod(root, 0700); err != nil {
					t.Fatal(err)
				}
				d, err := os.Open(root)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { d.Close() })
				return d
			}
			custody := make(chan error, 3)
			observations := make(chan error, 3)
			wantSamples := 0
			beforeConsumption := name == "changed_invocation" || name == "wrong_registration"
			if e := f.Evidence.Rollback; e != nil {
				r := e.Registration
				reviewed.Rollback = &r
				cfg.Archive = private()
				wantSamples = 3
				if beforeConsumption {
					wantSamples = 1
				} else if name == "custody_refused" {
					wantSamples = 2
				}
				var observer serviceinstall.UpgradeListener
				cfg.Observer, observer = newUpgradeLink(t, ctx, "observer.test")
				observed := r
				if name == "wrong_registration" {
					observed.Sequence++
				}
				workers.Go(func() {
					for i := 1; i <= wantSamples; i++ {
						err := observer.ServeObservation(ctx, observed, func(context.Context) (string, error) {
							if name == "changed_invocation" || (name == "late_invocation" && i == 3) {
								return "a" + f.Invocation[1:], nil
							}
							return f.Invocation, nil
						})
						observations <- err
						if err != nil {
							return
						}
					}
				})
				remote = private()
				var listener serviceinstall.UpgradeListener
				cfg.Custodian, listener = newUpgradeLink(t, ctx, "custodian.test")
				if !beforeConsumption {
					workers.Go(func() {
						for i := 0; i < 3; i++ {
							err := listener.ServePin(ctx, remote, r.Node, r.Binding.PlanSHA256, i == 0 && name != "custody_refused")
							custody <- err
							if err != nil {
								return
							}
						}
					})
				}
			}
			done := make(chan error, 1)
			workers.Go(func() { done <- client.RunUpgradeOperator(ctx, reviewed, cfg) })
			stream, err := installer.AcceptInstaller(ctx)
			if err != nil {
				t.Fatal("installer accept", err)
			}
			attempt, err := upgradegrant.ArmOperator(ctx, stream, f.Request)
			if err != nil {
				t.Fatal("register", err)
			}
			defer attempt.Close()
			accepted := f.Heartbeat()
			got, confirmErr := attempt.Confirm(ctx, f.Invocation)
			operatorErr := receive(done)
			if ctx.Err() != nil {
				t.Fatal("startup expired")
			}
			for i := 1; i <= wantSamples; i++ {
				if err := receive(observations); (err != nil) != (name == "wrong_registration") {
					t.Fatal("observation", i, err)
				}
			}
			if name == "rollback" || name == "late_invocation" {
				for i := 0; i < 3; i++ {
					if err := receive(custody); err != nil {
						t.Fatal("custody", err)
					}
				}
			}
			switch name {
			case "forward":
				if confirmErr != nil || operatorErr != nil || got.Forward == nil || got.Rollback != nil || !got.Forward.Matches(f.Request.Forward.HeartbeatAttempt) || !got.Forward.AcceptedAt.Equal(accepted) {
					t.Fatal("forward", confirmErr, operatorErr)
				}
			case "rollback":
				if confirmErr != nil || operatorErr != nil || got.Forward != nil || got.Rollback == nil || !got.Rollback.Matches(*f.Request.Rollback, f.Invocation) || !got.Rollback.AcceptedAt.Equal(accepted) {
					t.Fatal("rollback", confirmErr, operatorErr)
				}
			default:
				if confirmErr == nil || operatorErr == nil || got != (upgradegrant.CoordinationResult{}) {
					t.Fatal("unexpected release")
				}
				if name == "custody_refused" {
					if receive(custody) == nil {
						t.Fatal("custody accepted publication")
					}
					names, err := remote.Readdirnames(-1)
					if err != nil || len(names) != 0 {
						t.Fatal("pin published", err)
					}
				}
				if beforeConsumption {
					names, err := cfg.Archive.Readdirnames(-1)
					if err != nil || len(names) != 0 {
						t.Fatal("unexpected retention", err)
					}
				}
			}
			if _, err := attempt.Confirm(ctx, f.Invocation); err == nil {
				t.Fatal("reused attempt")
			}
			for _, action := range []string{"register", "confirm"} {
				var events int
				want := 1
				if beforeConsumption && action == "confirm" {
					want = 0
				}
				err := f.DB.QueryRowContext(ctx, `SELECT count(*) FROM audit_events WHERE action=$1 AND actor_id=$2 AND auth_session_id=$3 AND target_id=$4 AND details->>'direction'=$5`,
					"node.upgrade.heartbeat."+action, principal.User.ID, principal.SessionID, f.Request.Node(), direction).Scan(&events)
				if err != nil || events != want {
					t.Fatal(action, "audit count", events, err)
				}
			}
		})
	}
}
