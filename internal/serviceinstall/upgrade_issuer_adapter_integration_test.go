//go:build integration && (darwin || linux)

package serviceinstall

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"
)

// Both databases hold the first grant. Demonstrate extension, stale
// compare-and-append refusal and exact recovery of the ordered two-row chain.
func (s issuerPG) checkAdapter(ctx context.Context, grant *upgradeFixture) {
	t := s.t
	t.Helper()
	first := s.f
	grant.a.ID = strings.Repeat("d", 32)
	grant.a.IssuedAt = grant.a.IssuedAt.Add(time.Microsecond)
	grant.a.ExpiresAt = grant.a.ExpiresAt.Add(time.Microsecond)
	s.payload = grant.a
	s.row = upgradeIssuerEntry{2, first.Next.Head, s.row.AdminID, hash([]byte("second")), grant.sign(t)}
	row := string(upgradeJSON(t, s.row))
	next := first.Next
	next.Count, next.Head = 2, hash([]byte(row))
	s.f = issuerPublicationFixture{first.Next, next, first.Trust, row}
	rows := []string{first.Row, row}
	p := s.f.publisher(t)
	p.checkpoint, p.history, p.reserve, p.commit = s.retained, s.committed, s.reserve, s.commit
	writes := s.writes
	if err := p.publish(ctx, next, rows); err != nil || s.writes != writes+2 {
		t.Fatal("second publication failed", err, s.writes)
	}
	if err := p.publish(ctx, next, rows); err != nil || s.writes != writes+2 {
		t.Fatal("second replay changed history", err)
	}
	s.verifyRoles(ctx, 2)
	if h, got, err := s.committed(ctx); err != nil || h != next || !slices.Equal(got, rows) {
		t.Fatal("lost canonical history", err)
	}
	if p.agreed(ctx) != next {
		t.Fatal("second checkpoint did not settle")
	}

	history := s.adapter(s.writer, s.history)
	defer history.db.Close()
	checkpoint := s.adapter(s.reserver, s.checkpoint)
	defer checkpoint.db.Close()
	if checkpoint.reserve(ctx, first.Next, next) == nil {
		t.Fatal("overwrote a newer checkpoint")
	}
	badHistory := func(t *testing.T, store upgradeIssuerPostgres, trust string) {
		t.Helper()
		if h, got, err := store.history(ctx, trust); err != ErrRecoveryRequired || got != nil || h != (upgradeIssuerStatement{}) {
			t.Fatal("returned unconfirmed history")
		}
	}
	badCheckpoint := func(t *testing.T, store upgradeIssuerPostgres) {
		t.Helper()
		if h, err := store.retained(ctx); err != ErrRecoveryRequired || h != (upgradeIssuerStatement{}) {
			t.Fatal("returned unconfirmed checkpoint")
		}
	}
	for _, name := range []string{"role", "schema", "prefix", "ahead"} {
		t.Run(name, func(t *testing.T) {
			a, b := history, checkpoint
			switch name {
			case "role":
				a.role, b.role = "other", "other"
			case "schema":
				a.schema, b.schema = "other", "other"
			case "prefix":
				a.prior, b.prior = next, next
				a.prior.Head, b.prior.Head = hash(nil), hash(nil)
			case "ahead":
				a.prior.Count, b.prior.Count = 3, 3
			}
			badHistory(t, a, first.Trust)
			badCheckpoint(t, b)
		})
	}
	badHistory(t, history, first.Trust+" ")
	owner := s.adapter(s.owner, s.history)
	defer owner.db.Close()
	badHistory(t, owner, first.Trust)

	// Session authority is checked again after a restore changes database ACLs.
	s.checkpoint.Exec(t, ctx, "GRANT TEMPORARY ON DATABASE publication TO checkpoint_runtime")
	badCheckpoint(t, checkpoint)
	s.checkpoint.Exec(t, ctx, "REVOKE TEMPORARY ON DATABASE publication FROM checkpoint_runtime")
	if p.agreed(ctx) != next {
		t.Fatal("restored checkpoint role refused")
	}

	tx, err := history.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "SELECT sequence FROM node_upgrade_heads FOR UPDATE"); err != nil {
		t.Fatal(err)
	}
	badHistory(t, history, first.Trust)
	if err = tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if p.agreed(ctx) != next {
		t.Fatal("unlocked history refused")
	}

	// The earlier database already holds a reconciled first grant. A valid
	// second envelope with a different indexed request digest must not yield
	// even the first row. No changes are made to immutable committed rows.
	s.history.Database = "earlier"
	s.stop = "wrong request"
	if err := s.commit(ctx, first.Next, row); err != nil {
		t.Fatal(err)
	}
	if h, got, err := s.committed(ctx); err != ErrRecoveryRequired || got != nil || h != (upgradeIssuerStatement{}) {
		t.Fatal("accepted inconsistent request projection")
	}
	if p.agreed(ctx) != (upgradeIssuerStatement{}) {
		t.Fatal("witness accepted inconsistent request projection")
	}
	s.history.Database = "publication"
	if p.agreed(ctx) != next {
		t.Fatal("intact database no longer readable")
	}
}
