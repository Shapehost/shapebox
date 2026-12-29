//go:build integration && (linux || darwin)

package machines_test

import (
	"context"
	"errors"
	"os"
	"strings"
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
	for _, name := range []string{"forward", "rollback", "custody_refused", "changed_invocation", "late_invocation", "wrong_registration", "wrong_readiness_registration", "readiness_refused", "observer_forward", "observer_rollback", "observer_lost"} {
		t.Run(name, func(t *testing.T) {
			direction := "rollback"
			if name == "forward" || name == "observer_forward" {
				direction = "forward"
			}
			fixture := machines.NewUpgradeHTTPFixture
			process := strings.HasPrefix(name, "observer_") && os.Getenv("SHAPEBOX_UPGRADE_CONTROL_PLANE") != ""
			if process {
				fixture = machines.NewUpgradeProcessFixture
			}
			f := fixture(t, direction)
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
			var pair *upgradeObserverPair
			if strings.HasPrefix(name, "observer_") {
				pair = newUpgradeObserverPair(t)
			}
			client, principal, profile, offerFresh := newUpgradeAdmin(t, ctx, f, pair)
			success := name == direction || name == "observer_"+direction
			endpoint, installer, ca := newUpgradeLink(t, ctx, "installer.test")
			roots := upgradeReviewRoots{installer: ca}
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
			var listener serviceinstall.UpgradeListener
			preflightFailure := name == "wrong_readiness_registration" || name == "readiness_refused"
			readiness := make(chan error, 1)
			readyCalls := 0
			var readConfirmation func(context.Context) (upgradegrant.RollbackHeartbeatConfirmation, error)
			custody := make(chan error, 5)
			observations := make(chan error, 3)
			wantSamples := 0
			beforeConsumption := name == "changed_invocation" || name == "wrong_registration" || name == "observer_lost"
			if e := f.Evidence.Rollback; e != nil {
				r := e.Registration
				reviewed.Rollback = &r
				if !success {
					cfg.Archive = private()
				}
				wantSamples = 3
				if beforeConsumption {
					wantSamples = 1
				} else if name == "custody_refused" {
					wantSamples = 2
				}
				var observer serviceinstall.UpgradeListener
				cfg.Observer, observer, roots.observer = newUpgradeLink(t, ctx, "observer.test")
				readyRegistration := r
				if name == "wrong_readiness_registration" {
					readyRegistration.Sequence++
				}
				observed := r
				if name == "wrong_registration" {
					observed.Sequence++
				}
				workers.Go(func() {
					err := observer.ServeObservationReady(ctx, readyRegistration, func(step context.Context) error {
						readyCalls++
						if name == "readiness_refused" {
							return serviceinstall.ErrRecoveryRequired
						}
						return step.Err()
					})
					readiness <- err
					if err != nil || preflightFailure {
						return
					}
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
				cfg.Custodian, listener, roots.custodian = newUpgradeLink(t, ctx, "custodian.test")
				var readOnly serviceinstall.UpgradeListener
				if name == "observer_rollback" {
					cfg.ConfirmationCustody, readOnly, roots.confirmationCustody = newUpgradeLink(t, ctx, "confirmation-custody.test")
					witness, server, ca := newUpgradeLink(t, ctx, "confirmation.test")
					cfg.Confirmation, roots.confirmation = &server, ca
					var err error
					readConfirmation, err = witness.ConfirmationReader(r, endpoint.Peer, installer.Peer, cfg.Observer.Peer, observer.Peer,
						cfg.Custodian.Peer, listener.Peer, cfg.ConfirmationCustody.Peer, readOnly.Peer)
					if err != nil {
						t.Fatal("independent confirmation reader", err)
					}
				}
				if !beforeConsumption && !preflightFailure {
					workers.Go(func() {
						for i := 0; i < 3; i++ {
							err := listener.ServePin(ctx, remote, r.Node, r.Binding.PlanSHA256, i == 0 && name != "custody_refused")
							custody <- err
							if err != nil {
								return
							}
						}
						// Only the read-only peer can serve the two checks of the
						// published pin for the independent confirmation.
						if readConfirmation != nil {
							for range 2 {
								err := readOnly.ServePin(ctx, remote, r.Node, r.Binding.PlanSHA256, false)
								custody <- err
								if err != nil {
									return
								}
							}
						}
					})
				}
			}
			if preflightFailure {
				// No installer or custodian is serving. A mistaken dial must
				// fail this test without waiting out the whole startup window.
				step, stop := context.WithTimeout(ctx, 5*time.Second)
				defer stop()
				if err := client.RunUpgradeOperator(step, reviewed, cfg); err == nil || step.Err() != nil {
					t.Fatal("expected prompt readiness refusal", err)
				}
				wantCalls := 1
				if name == "wrong_readiness_registration" {
					wantCalls = 0
				}
				select {
				case err := <-readiness:
					if err == nil || readyCalls != wantCalls {
						t.Fatal("unexpected readiness decision", err, readyCalls)
					}
				case <-step.Done():
					t.Fatal("missing readiness exchange")
				}
				// A completed TCP dial would still be queued even if the
				// operator had closed its side without finishing TLS.
				for _, endpoint := range []serviceinstall.UpgradeListener{installer, listener} {
					if err := endpoint.Listener.SetDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
						t.Fatal(err)
					}
					conn, err := endpoint.Listener.AcceptTCP()
					if conn != nil {
						conn.Close()
						t.Fatal("connected before readiness")
					}
					if !errors.Is(err, os.ErrDeadlineExceeded) {
						t.Fatal("checking listener", err)
					}
				}
				for _, dir := range []*os.File{cfg.Archive, remote} {
					names, err := dir.Readdirnames(-1)
					if err != nil || len(names) != 0 {
						t.Fatal("unexpected retention before readiness", err)
					}
				}
				var clean bool
				err := f.DB.QueryRowContext(ctx, `SELECT upgrade_heartbeat IS NULL AND NOT EXISTS (
 SELECT FROM audit_events WHERE target_id=$1 AND action IN ('node.upgrade.heartbeat.register','node.upgrade.heartbeat.confirm'))
 FROM nodes WHERE id=$1`, f.Request.Node()).Scan(&clean)
				if err != nil || !clean {
					t.Fatal("heartbeat activity before readiness", err)
				}
				return
			}
			done := make(chan error, 1)
			var directory string
			if success {
				var pin string
				directory, pin = writeUpgradeReview(t, profile.Origin, reviewed, cfg, roots)
				if cfg.Confirmation != nil {
					// Release the reserved loopback port. The reviewed operator
					// must bind this exact address in its own process.
					if err := cfg.Confirmation.Listener.Close(); err != nil {
						t.Fatal(err)
					}
				}
				if exe := os.Getenv("SHAPEBOX_UPGRADE_CLI"); exe != "" {
					client.Close()
					workers.Go(func() { done <- runUpgradeCLI(ctx, exe, profile, directory, pin) })
				} else {
					workers.Go(func() { done <- client.RunReviewedUpgrade(ctx, directory, pin) })
				}
			} else {
				workers.Go(func() { done <- client.RunUpgradeOperator(ctx, reviewed, cfg) })
			}
			if direction == "rollback" {
				if err := receive(readiness); err != nil || readyCalls != 1 {
					t.Fatal("observer readiness", err, readyCalls)
				}
			}
			stream, err := installer.AcceptInstaller(ctx)
			if err != nil {
				t.Fatal("installer accept", err)
			}
			attempt, err := upgradegrant.ArmOperator(ctx, stream, f.Request)
			if err != nil {
				t.Fatal("register", err)
			}
			defer attempt.Close()
			if name == "forward" || name == "rollback" {
				if err := offerFresh(); err == nil {
					t.Fatal("fresh review replaced a registered attempt")
				}
			}
			var accepted time.Time
			if process {
				accepted = upgradeProcessHeartbeat(t, ctx, f, profile)
			} else {
				accepted = f.Heartbeat()
			}
			if name == "observer_lost" {
				pair.disconnect(t)
			}
			got, confirmErr := attempt.Confirm(ctx, f.Invocation)
			if readConfirmation != nil {
				if confirmErr != nil || got.Rollback == nil {
					t.Fatal("missing installer confirmation", confirmErr)
				}
				// The coordinator stays live until the independent witness
				// reopens the archived result across a new authenticated link.
				fresh, err := readConfirmation(ctx)
				if err != nil || !fresh.Matches(*f.Request.Rollback, f.Invocation) || !fresh.AcceptedAt.Equal(accepted) || fresh != *got.Rollback {
					t.Fatal("independent confirmation differs from first heartbeat", err)
				}
			}
			operatorErr := receive(done)
			if ctx.Err() != nil {
				t.Fatal("startup expired")
			}
			for i := 1; i <= wantSamples; i++ {
				if err := receive(observations); (err != nil) != (name == "wrong_registration") {
					t.Fatal("observation", i, err)
				}
			}
			if name == "rollback" || name == "observer_rollback" || name == "late_invocation" {
				exchanges := 3
				if name == "observer_rollback" {
					exchanges += 2
				}
				for i := 0; i < exchanges; i++ {
					if err := receive(custody); err != nil {
						t.Fatal("custody", err)
					}
				}
			}
			var archived string
			switch name {
			case "forward", "observer_forward":
				if confirmErr != nil || operatorErr != nil || got.Forward == nil || got.Rollback != nil || !got.Forward.Matches(f.Request.Forward.HeartbeatAttempt) || !got.Forward.AcceptedAt.Equal(accepted) {
					t.Fatal("forward", confirmErr, operatorErr)
				}
			case "rollback", "observer_rollback":
				if confirmErr != nil || operatorErr != nil || got.Forward != nil || got.Rollback == nil || !got.Rollback.Matches(*f.Request.Rollback, f.Invocation) || !got.Rollback.AcceptedAt.Equal(accepted) {
					t.Fatal("rollback", confirmErr, operatorErr)
				}
				archived = checkUpgradeReviewArchive(t, directory, *got.Rollback)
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
				if name == "observer_lost" {
					var present bool
					err := f.DB.QueryRowContext(ctx, "SELECT upgrade_heartbeat IS NOT NULL FROM nodes WHERE id=$1", f.Request.Node()).Scan(&present)
					if err != nil || !present {
						t.Fatal("lost observation consumed heartbeat", err)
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
				var digest string
				err := f.DB.QueryRowContext(ctx, `SELECT count(*), coalesce(max(details->>'confirmation_sha256'),'') FROM audit_events
 WHERE action=$1 AND actor_id=$2 AND auth_session_id=$3 AND target_id=$4 AND details->>'direction'=$5`,
					"node.upgrade.heartbeat."+action, principal.User.ID, principal.SessionID, f.Request.Node(), direction).Scan(&events, &digest)
				if err != nil || events != want {
					t.Fatal(action, "audit count", events, err)
				}
				if action == "confirm" && direction == "rollback" && want == 1 {
					// Consumption precedes archive publication. A later refusal
					// leaves the commitment even when no pin can be published.
					if len(digest) != 64 || success && digest != archived {
						t.Fatal("confirmation digest missing or different from operator archive")
					}
				} else if digest != "" {
					t.Fatal("unexpected confirmation digest")
				}
			}
		})
	}
}
