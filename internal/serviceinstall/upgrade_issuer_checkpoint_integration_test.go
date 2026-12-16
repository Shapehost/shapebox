//go:build integration && (darwin || linux)

package serviceinstall

import (
	"context"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/pgtestcluster"
)

// A cluster-level durability check on the bootstrap connection doesn't
// cover an application role setting. Exercise the real SCRAM login and
// restored table, including an apparently successful no-op update.
func TestUpgradeIssuerCheckpointRestoreDrift(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cluster := pgtestcluster.NewWithRoleLogins(t)
	_, login, _ := publisherRoles(t, ctx, cluster, "checkpoint_runtime")
	cluster.Database = "publication"
	f := publicationWithGrant(t, newUpgradeFixture(t))
	s := issuerPG{t: t, checkpoint: cluster, reserver: login, f: f}
	cluster.Exec(t, ctx, `CREATE TABLE publisher.reserved (id boolean PRIMARY KEY CHECK(id), head bytea NOT NULL);
 REVOKE TEMPORARY ON DATABASE publication FROM PUBLIC;
 GRANT USAGE ON SCHEMA publisher TO checkpoint_runtime;
 GRANT SELECT, UPDATE(head) ON publisher.reserved TO checkpoint_runtime`)
	cluster.Exec(t, ctx, "INSERT INTO publisher.reserved VALUES (true,$1)", upgradeJSON(t, f.Prior))
	check := func(want upgradeIssuerStatement) {
		t.Helper()
		if got, err := s.retained(ctx); err != nil || got != want {
			t.Fatal("unexpected checkpoint", got, err)
		}
	}
	check(f.Prior)
	for _, tc := range []struct{ name, change, restore string }{
		{"asynchronous role",
			"ALTER ROLE checkpoint_runtime SET synchronous_commit=off",
			"ALTER ROLE checkpoint_runtime RESET synchronous_commit"},
		{"filtered table",
			`ALTER TABLE publisher.reserved ENABLE ROW LEVEL SECURITY;
 CREATE POLICY visible ON publisher.reserved USING (id)`,
			`DROP POLICY visible ON publisher.reserved;
 ALTER TABLE publisher.reserved DISABLE ROW LEVEL SECURITY`},
		{"rewritten update",
			`CREATE FUNCTION publisher.stale() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN OLD; END $$;
 CREATE TRIGGER stale BEFORE UPDATE ON publisher.reserved FOR EACH ROW EXECUTE FUNCTION publisher.stale()`,
			"DROP TRIGGER stale ON publisher.reserved; DROP FUNCTION publisher.stale()"},
		{"update rule",
			"CREATE RULE suppress AS ON UPDATE TO publisher.reserved DO INSTEAD NOTHING",
			"DROP RULE suppress ON publisher.reserved"},
		{"inherited checkpoint",
			"CREATE TABLE publisher.extra () INHERITS (publisher.reserved)",
			"DROP TABLE publisher.extra"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cluster.Exec(t, ctx, tc.change)
			defer cluster.Exec(t, ctx, tc.restore)
			if got, err := s.retained(ctx); err != ErrRecoveryRequired || got != (upgradeIssuerStatement{}) {
				t.Error("read unconfirmed checkpoint")
			}
			store := s.adapter(login, cluster)
			defer store.db.Close()
			if err := store.reserve(ctx, f.Prior, f.Next); err != ErrRecoveryRequired {
				t.Error("accepted reservation on changed store")
			}
		})
		check(f.Prior)
	}
	if err := s.reserve(ctx, f.Prior, f.Next); err != nil {
		t.Fatal(err)
	}
	check(f.Next)
}
