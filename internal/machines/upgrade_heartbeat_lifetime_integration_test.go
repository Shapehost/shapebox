//go:build integration

package machines

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func heartbeatTestWindow(t *testing.T, parent context.Context) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(parent, 180*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestUpgradeHeartbeatLifetime(t *testing.T) {
	for _, phase := range []string{"registration_lock", "pending", "accepted", "consumption_lock"} {
		t.Run(phase, func(t *testing.T) {
			f := upgradeSettlementWithValidity(t, 20*time.Minute)
			// deliveryCert replaces the fingerprint but leaves the inventory's
			// synthetic certificate times. Use the actual peer validity here.
			if _, err := f.db.ExecContext(f.ctx, "UPDATE nodes SET cert_not_before=$2,cert_not_after=$3 WHERE id=$1", f.node, f.leaf.NotBefore, f.leaf.NotAfter); err != nil {
				t.Fatal(err)
			}
			var grant upgradegrant.Envelope
			if err := json.Unmarshal(f.review.Envelope, &grant); err != nil {
				t.Fatal(err)
			}
			p := grant.Payload
			request := upgradegrant.HeartbeatRegistration{
				HeartbeatAttempt: upgradegrant.HeartbeatAttempt{
					Node: f.node, Certificate: sha256.Sum256(f.leaf.Raw), Expires: f.leaf.NotAfter,
					Sequence: f.review.LastSequence + 1, Generation: f.review.Generation,
					Pending: upgradegrant.Pending{Authorization: f.review.Report.Authorization, Plan: f.review.Report.Plan},
				},
				Intent: p.IssuedAt, SourceGeneration: p.GenerationSHA256,
				TargetManifest: p.ManifestSHA256, TargetHelper: p.Artifacts.Helper,
			}
			review := upgradeRegistrationReview{Head: f.pin, Registration: request, ReviewUntil: f.review.ReviewUntil}
			operator := heartbeatTestOperator(t, f)

			proposal := upgradegrant.CoordinationRegistration{Forward: &request}
			if phase == "registration_lock" {
				expired, stop := context.WithTimeout(context.Background(), -time.Second)
				defer stop()
				excessive, finish := context.WithTimeout(context.Background(), 4*time.Minute)
				defer finish()
				canceled, cancel := context.WithCancel(heartbeatTestWindow(t, f.ctx))
				cancel()
				for _, invalid := range []context.Context{nil, context.Background(), expired, excessive, canceled} {
					reviewer := reviewedUpgradeHeartbeat(invalid, f.db, operator, &review, nil)
					if wait, err := reviewer.Register(f.ctx, operator, 0, proposal); err == nil || wait != nil {
						t.Fatal("accepted invalid observer window")
					}
				}
			}
			observer, lose := context.WithCancel(heartbeatTestWindow(t, f.ctx))
			defer lose()
			reviewer := reviewedUpgradeHeartbeat(observer, f.db, operator, &review, nil)
			copyOfReview := reviewer
			var zero upgradegrant.CoordinationResult
			var wait func(context.Context, string) (upgradegrant.CoordinationResult, error)
			if phase != "registration_lock" {
				post, closePost := context.WithCancel(f.ctx)
				var err error
				wait, err = reviewer.Register(post, operator, 0, proposal)
				closePost()
				if err != nil || wait == nil {
					t.Fatal("registration", err)
				}
				if retry, err := copyOfReview.Register(f.ctx, operator, 0, proposal); retry != nil || !errors.Is(err, ErrConflict) {
					t.Fatal("copied review allowed a second registration", err)
				}
				if got, err := wait(enrollment.WithHeartbeatPoll(f.ctx), ""); !errors.Is(err, enrollment.ErrHeartbeatPending) || got != zero {
					t.Fatal("POST cancellation ended observation or poll lost request values", err)
				}
				if phase != "pending" {
					pair, err := json.Marshal(request.Pending)
					if err != nil {
						t.Fatal(err)
					}
					f.postHeartbeat(t, []byte(`{"host_generation_sha256":"`+request.Generation+`","service_upgrade":`+string(pair)+`}`))
				}
			}
			check := func() error {
				if wait == nil {
					armed, err := reviewer.Register(f.ctx, operator, 0, proposal)
					if armed != nil {
						return errors.New("returned waiter after observation loss")
					}
					return err
				}
				got, err := wait(enrollment.WithHeartbeatPoll(f.ctx), "")
				if got != zero {
					return errors.New("returned evidence after observation loss")
				}
				return err
			}
			if phase == "registration_lock" || phase == "consumption_lock" {
				writer := upgradeMaintenanceTx(t, f.db, f.ctx)
				defer writer.Rollback()
				if _, err := writer.ExecContext(f.ctx, "SELECT id FROM nodes WHERE id=$1 FOR UPDATE", f.node); err != nil {
					t.Fatal(err)
				}
				done := make(chan error, 1)
				go func() { done <- check() }()
				limit, stop := context.WithTimeout(f.ctx, 10*time.Second)
				defer stop()
				for {
					var blocked bool
					if err := writer.QueryRowContext(limit, `SELECT EXISTS (SELECT FROM pg_catalog.pg_locks waiting WHERE NOT waiting.granted AND pg_backend_pid()=ANY(pg_blocking_pids(waiting.pid)))`).Scan(&blocked); err != nil {
						t.Fatal(err)
					}
					if blocked {
						break
					}
					select {
					case err := <-done:
						t.Fatal("did not block on node", err)
					case <-time.After(10 * time.Millisecond):
					}
				}
				lose()
				select {
				case err := <-done:
					if !errors.Is(err, context.Canceled) {
						t.Fatal("observation loss while blocked", err)
					}
				case <-limit.Done():
					t.Fatal("observer cancellation failed to interrupt lock wait")
				}
				if err := writer.Rollback(); err != nil {
					t.Fatal(err)
				}
			} else {
				lose()
			}
			if err := check(); !errors.Is(err, context.Canceled) {
				t.Fatal("lost observation", err)
			}
			if retry, err := copyOfReview.Register(f.ctx, operator, 0, proposal); !errors.Is(err, context.Canceled) || retry != nil {
				t.Fatal("copy revived lost observer", err)
			}
			var present bool
			if err := f.db.QueryRowContext(f.ctx, "SELECT upgrade_heartbeat IS NOT NULL FROM nodes WHERE id=$1", f.node).Scan(&present); err != nil || present != (phase != "registration_lock") {
				t.Fatal("cancellation changed slot", err)
			}
		})
	}
}
