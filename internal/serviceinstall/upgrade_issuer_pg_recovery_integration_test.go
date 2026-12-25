//go:build integration && (darwin || linux)

package serviceinstall

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/pgtestcluster"
	"github.com/shapehost/shapebox/migrations"
)

func TestUpgradeIssuerPublicationAcrossClusters(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	checkpoint, history := pgtestcluster.NewWithRoleLogins(t), pgtestcluster.NewWithRoleLogins(t)
	if checkpoint.Instance(t, ctx).System == history.Instance(t, ctx).System {
		t.Fatal("expected independent clusters")
	}
	grant := newUpgradeFixture(t)
	grant.a.IssuedAt = time.Now().UTC().Truncate(time.Microsecond).Add(-time.Second)
	grant.a.ExpiresAt = grant.a.IssuedAt.Add(30 * time.Minute)
	grant.a.CPSchemaVersion = len(migrations.Embedded())
	f := publicationWithGrant(t, grant)
	review, window, envelope := reservationInputs(t, f, grant.a)
	s := issuerPG{t: t, checkpoint: checkpoint, history: history, f: f}
	s.setup(ctx)
	p := f.publisher(t)
	p.checkpoint, p.history, p.reserve = s.retained, s.committed, s.reserve
	// Retain the original review across outages. The diagnostic has no
	// callbacks for signing, reserving or committing a successor.
	reader := upgradeIssuerPublication{prior: f.Prior, trust: f.Trust, checkpoint: s.retained, history: s.committed}
	compare := func(stage string, want upgradeReservationState) {
		t.Helper()
		t.Run("reservation_"+stage, func(t *testing.T) {
			got, err := reader.compareReservation(ctx, review, envelope, window, time.Now)
			var wantErr error
			if want == upgradeReservationUnknown {
				wantErr = ErrRecoveryRequired
			}
			if got != want || err != wantErr {
				t.Fatalf("reservation state %v, error %v, want %v and %v", got, err, want, wantErr)
			}
		})
	}
	var commitErr error
	attempts := 0
	p.commit = func(c context.Context, prior upgradeIssuerStatement, row string) error {
		attempts++
		commitErr = s.commit(c, prior, row)
		return commitErr
	}
	publish := func() error {
		commitErr = nil
		return p.publish(ctx, f.Next, []string{f.Row})
	}
	fork := strings.Replace(f.Row, hash([]byte("original")), hash([]byte("other")), 1)
	alternate := f.Next
	alternate.Head = hash([]byte(fork))
	if !p.verify(ctx, alternate, []string{fork}) {
		t.Fatal("invalid competing proposal")
	}
	rejectFork := func(writes int) {
		t.Helper()
		before := attempts
		if p.publish(ctx, alternate, []string{fork}) == nil || s.writes != writes || attempts != before {
			t.Fatal("competing successor advanced")
		}
	}
	witness := upgradeIssuerWitness{Key: p.key[:], Fetch: p.reply}
	check := func(want upgradeIssuerStatement) {
		t.Helper()
		got, err := witness.challenge(ctx, f.Prior.NodeID, f.Prior.Installation, f.Prior.Trust, upgradeIssuerCheckpointDomain)
		if want == (upgradeIssuerStatement{}) {
			if err != ErrRecoveryRequired || got != (upgradeIssuerHead{}) {
				t.Fatal("signed an unconfirmed checkpoint")
			}
		} else if err != nil || got != (upgradeIssuerHead{want.Count, want.Head}) {
			t.Fatal("wrong head", got, err)
		}
	}
	interrupt := func(stage string, offline, peer *pgtestcluster.Cluster, writes int) {
		t.Helper()
		before, online := offline.Instance(t, ctx), peer.Instance(t, ctx)
		s.stop = stage
		if publish() == nil || s.writes != writes {
			t.Fatal("unexpected success or write count", stage, s.writes, commitErr)
		}
		if c, err := offline.Open(ctx); err == nil {
			c.Close(ctx)
			t.Fatal("expected database outage", stage, commitErr)
		}
		check(upgradeIssuerStatement{})
		compare(stage+"_outage", upgradeReservationUnknown)
		if publish() == nil || s.writes != writes || peer.Instance(t, ctx) != online {
			t.Fatal("advanced or restarted peer during outage")
		}
		offline.Start(t)
		after := offline.Instance(t, ctx)
		if after.System != before.System || !after.Started.After(before.Started) || peer.Instance(t, ctx) != online {
			t.Fatal("unexpected restart identity")
		}
		s.stop = ""
		rejectFork(writes)
	}
	empty := upgradeIssuerStatement{}
	check(f.Prior)
	s.verifyRoles(ctx, 0)
	interrupt("reserved", checkpoint, history, 1)
	compare("reserved_restart", upgradeReservationPending)
	check(empty)
	if p.retained(ctx) != f.Next || p.committed(ctx) != f.Prior {
		t.Fatal("lost reservation after restart")
	}
	s.stop = "partial"
	var constraint *pgconn.PgError
	if publish() == nil || !errors.As(commitErr, &constraint) || constraint.ConstraintName != "node_upgrade_complete_append" || s.writes != 1 || p.committed(ctx) != f.Prior {
		t.Fatal("partial transaction did not roll back", commitErr)
	}
	check(empty)
	s.stop = "expired"
	if publish() == nil || !errors.Is(commitErr, audit.ErrCommitWindow) || s.writes != 1 || p.committed(ctx) != f.Prior {
		t.Fatal("expired audit window committed", commitErr)
	}
	s.verifyRoles(ctx, 0)
	interrupt("uncommitted", history, checkpoint, 1)
	compare("uncommitted_restart", upgradeReservationPending)
	s.verifyRoles(ctx, 0)
	if p.committed(ctx) != f.Prior || p.retained(ctx) != f.Next {
		t.Fatal("uncommitted history survived")
	}
	check(empty)
	interrupt("committed", history, checkpoint, 2)
	compare("committed_restart", upgradeReservationCommitted)
	check(f.Next)
	s.verifyRoles(ctx, 1)
	if publish() != nil || s.writes != 2 {
		t.Fatal("replayed committed transaction", commitErr)
	}

	// Select isolated copies made at genesis. Never downgrade live rows.
	history.Database = "earlier"
	checkpoint.Database = "earlier"
	check(empty)
	if publish() == nil || s.writes != 2 {
		t.Fatal("advanced without reconciling database privileges")
	}
	s.reconcileCopy(ctx)
	// A separately retained newer prefix also fences a simultaneous rollback.
	pinned := p
	pinned.prior = f.Next
	witness.Fetch = pinned.reply
	check(empty)
	witness.Fetch = p.reply
	compare("restored_genesis", upgradeReservationUnknown)
	checkpoint.Database = "publication"
	check(empty)
	compare("restored_history", upgradeReservationPending)
	rejectFork(2)
	if publish() != nil || s.writes != 3 {
		t.Fatal("exact history reconciliation failed", commitErr)
	}
	compare("reconciled_history", upgradeReservationCommitted)
	check(f.Next)
	s.verifyRoles(ctx, 1)
	checkpoint.Database = "earlier"
	check(empty)
	if publish() == nil || s.writes != 3 {
		t.Fatal("overwrote a stale checkpoint")
	}
	compare("stale_checkpoint", upgradeReservationUnknown)
	checkpoint.Exec(t, ctx, "UPDATE publisher.reserved SET head=$1", upgradeJSON(t, alternate))
	compare("divergent_checkpoint", upgradeReservationUnknown)
	check(empty)
	rejectFork(3)
	if publish() == nil || s.writes != 3 {
		t.Fatal("overwrote a divergent checkpoint")
	}
	checkpoint.Database = "publication"
	history.Database = "publication"
	check(f.Next)
	s.verifyRoles(ctx, 1)

	// Checkpoint reads may not vote while another writer holds the row.
	c, err := checkpoint.Open(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	tx, err := c.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, "SELECT head FROM publisher.reserved WHERE id FOR UPDATE"); err != nil {
		t.Fatal(err)
	}
	check(empty)
	if publish() == nil || s.writes != 3 {
		t.Fatal("busy checkpoint accepted")
	}
	compare("locked_checkpoint", upgradeReservationUnknown)
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	compare("unlocked_checkpoint", upgradeReservationCommitted)
	check(f.Next)
	s.verifyRoles(ctx, 1)
	s.checkAdapter(ctx, grant)
}
