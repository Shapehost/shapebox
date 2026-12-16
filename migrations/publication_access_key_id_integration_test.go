//go:build integration

package migrations

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestPublicationAccessKeyIDMigration(t *testing.T) {
	db, ctx := testDatabase(t)
	plan := migrationPlan()[:103]
	if plan[101].checksum != Version102SHA256 || plan[102].name != "publication_access_key_id" {
		t.Fatal("unexpected publication migration identity")
	}
	if err := apply(ctx, db, plan[:102]); err != nil {
		t.Fatal(err)
	}
	// Include a legacy report, a named role and an absent destination.
	if _, err := db.ExecContext(ctx, `
 INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after)
 SELECT id,'lab',id,decode(repeat(id,64),'hex'),clock_timestamp(),clock_timestamp()+interval '1 hour' FROM (VALUES ('a'), ('b'), ('c')) n(id);
 INSERT INTO snapshot_publication_collector_reports(node_id,backend_id,backend_config_sha256,backend_scope,credential_role,reported_at)
 VALUES ('a','backend',repeat('a',64),'local',NULL,clock_timestamp()),
        ('b','backend',repeat('b',64),'local','collector',clock_timestamp()),
        ('c',NULL,NULL,NULL,NULL,clock_timestamp())`); err != nil {
		t.Fatal(err)
	}
	reports := func() string {
		t.Helper()
		var rows string
		if err := db.QueryRowContext(ctx, `SELECT jsonb_agg(to_jsonb(r)-'access_key_id_sha256' ORDER BY node_id)::text
 FROM snapshot_publication_collector_reports r`).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		return rows
	}
	before := reports()
	// The recovery tool can assess a complete older ledger, but cannot
	// verify it for backup. Pin the upgrade check to the 103 release.
	checkUpgrade := func(version int64) {
		t.Helper()
		r, err := upgradeCheck(ctx, db, plan, SlowMigrations())
		if err != nil {
			t.Fatal(err)
		}
		if r.AppliedVersion != version || len(r.Pending) != int(103-version) ||
			(version == 102 && r.Pending[0] != Embedded()[102]) ||
			len(r.SlowMigrations) != 0 || r.PrebuildRecommended {
			t.Fatalf("unexpected upgrade check at schema %d: %+v", version, r)
		}
	}
	checkUpgrade(102)
	if err := Verify(ctx, db); !errors.Is(err, ErrMissingVersion) {
		t.Fatal("expected incomplete ledger before publication migration", err)
	}
	stop := errors.New("stop before fingerprint migration commit")
	err := applyWith(ctx, db, plan, func(ctx context.Context, tx *sql.Tx) error {
		var ready bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM schema_migrations WHERE version=103)
 AND (SELECT count(*)=3 AND count(access_key_id_sha256)=0 FROM snapshot_publication_collector_reports)`).Scan(&ready); err != nil {
			return err
		}
		if !ready {
			return errors.New("unexpected ledger or backfill")
		}
		return stop
	})
	if !errors.Is(err, stop) {
		t.Fatal("unexpected interruption result", err)
	}
	var column bool
	if err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM pg_attribute
 WHERE attrelid='snapshot_publication_collector_reports'::regclass AND attname='access_key_id_sha256')`).Scan(&column); err != nil || column || ledgerCount(t, ctx, db) != 102 || reports() != before {
		t.Fatal("interrupted migration changed the schema or reports", err)
	}
	if err := apply(ctx, db, plan); err != nil {
		t.Fatal(err)
	}
	checkUpgrade(103)
	var populated int
	if err := db.QueryRowContext(ctx, `SELECT count(access_key_id_sha256) FROM snapshot_publication_collector_reports`).Scan(&populated); err != nil || populated != 0 || reports() != before {
		t.Fatal("upgrade changed existing reports", err)
	}

	const set = `UPDATE snapshot_publication_collector_reports SET access_key_id_sha256=$1 WHERE node_id=$2`
	valid := strings.Repeat("0123456789abcdef", 4)
	refuse := func(query string, args ...any) {
		t.Helper()
		_, err := db.ExecContext(ctx, query, args...)
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != "23514" || pg.ConstraintName != "publication_collector_access_key_id_sha256" {
			t.Fatalf("expected fingerprint constraint refusal, got %v", err)
		}
	}
	for _, bad := range []string{"", valid[1:], valid + "0", strings.ToUpper(valid), valid[1:] + "g", valid + "\n"} {
		refuse(set, bad, "b")
	}
	refuse(set, valid, "a") // Missing role.
	refuse(`UPDATE snapshot_publication_collector_reports SET credential_role='collector',access_key_id_sha256=$1 WHERE node_id='c'`, valid)
	if _, err := db.ExecContext(ctx, set, valid, "b"); err != nil {
		t.Fatal(err)
	}
	refuse(`UPDATE snapshot_publication_collector_reports SET credential_role=NULL WHERE node_id='b'`)
	if _, err := db.ExecContext(ctx, `UPDATE snapshot_publication_collector_reports SET credential_role='publisher',access_key_id_sha256=$1 WHERE node_id='a'`, valid); err != nil {
		t.Fatal(err)
	}
	if err := apply(ctx, db, plan[:102]); !errors.Is(err, ErrUnknownVersion) {
		t.Fatal("older migration runner accepted the new ledger", err)
	}
	if err := apply(ctx, db, plan); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM snapshot_publication_collector_reports WHERE access_key_id_sha256=$1`, valid).Scan(&populated); err != nil || populated != 2 || ledgerCount(t, ctx, db) != 103 {
		t.Fatal("replay did not preserve both reported roles", err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE snapshot_publication_collector_reports SET access_key_id_sha256=NULL, credential_role=NULL`); err != nil {
		t.Fatal(err)
	}
}
