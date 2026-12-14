//go:build integration

package machines

import (
	"database/sql"
	"errors"
	"testing"
)

func TestUpgradeIntegrityTriggers(t *testing.T) {
	db, ctx := machinesDatabase(t)
	t.Run("runtime role", func(t *testing.T) {
		rt, ctx := runtimeMachinesDatabase(t)
		tx, err := rt.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if err := checkUpgradeIntegrity(ctx, tx); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("quoted schema", func(t *testing.T) {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		// Reproduce the migration's FROM CURRENT in a schema whose name
		// cannot be parsed as an unquoted regnamespace identifier.
		for _, q := range []string{
			`DO $$DECLARE s text := current_schema() || '-Quoted'; BEGIN
			 EXECUTE format('ALTER SCHEMA %I RENAME TO %I', current_schema(), s);
			 PERFORM set_config('search_path', quote_ident(s) || ', pg_temp', true);
			 END $$`,
			`ALTER FUNCTION check_node_upgrade_head() SET search_path FROM CURRENT`,
			`ALTER FUNCTION check_node_upgrade_append() SET search_path FROM CURRENT`,
			`ALTER FUNCTION check_node_upgrade_outcome() SET search_path FROM CURRENT`,
		} {
			if _, err := tx.ExecContext(ctx, q); err != nil {
				t.Fatal(err)
			}
		}
		if err := checkUpgradeIntegrity(ctx, tx); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("intact read-only snapshot", func(t *testing.T) {
		tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if err := checkUpgradeIntegrity(ctx, tx); err != nil {
			t.Fatal(err)
		}
	})
	for _, tc := range []struct {
		name    string
		changes []string
	}{
		{"missing head schema pin", []string{`ALTER FUNCTION check_node_upgrade_head() RESET search_path`}},
		{"redirected append schema", []string{`ALTER FUNCTION check_node_upgrade_append() SET search_path TO public, pg_temp`}},
		{"unqualified outcome lookup", []string{`ALTER FUNCTION check_node_upgrade_outcome() SET search_path FROM CURRENT`}},
		{"disabled constraint", []string{`ALTER TABLE node_service_upgrades DISABLE TRIGGER node_upgrade_complete_append`}},
		{"replica only", []string{`ALTER TABLE node_upgrade_heads ENABLE REPLICA TRIGGER node_upgrade_head_advance`}},
		{"removed retention", []string{`DROP TRIGGER node_upgrade_heads_retained ON node_upgrade_heads`}},
		{"disabled transition", []string{`ALTER TABLE node_upgrade_outcomes DISABLE TRIGGER node_upgrade_outcome_transition`}},
		{"same name wrong relation", []string{
			`DROP TRIGGER node_upgrade_outcomes_retained ON node_upgrade_outcomes`,
			`CREATE TRIGGER node_upgrade_outcomes_retained BEFORE DELETE OR TRUNCATE ON node_upgrade_heads
			 FOR EACH STATEMENT EXECUTE FUNCTION refuse_node_upgrade_history_change()`,
		}},
		{"missing truncate event", []string{
			`DROP TRIGGER node_service_upgrades_immutable ON node_service_upgrades`,
			`CREATE TRIGGER node_service_upgrades_immutable BEFORE UPDATE OR DELETE ON node_service_upgrades
			 FOR EACH STATEMENT EXECUTE FUNCTION refuse_node_upgrade_history_change()`,
		}},
		{"immediate append", []string{
			`DROP TRIGGER node_upgrade_complete_append ON node_service_upgrades`,
			`CREATE CONSTRAINT TRIGGER node_upgrade_complete_append AFTER INSERT ON node_service_upgrades
			 DEFERRABLE INITIALLY IMMEDIATE FOR EACH ROW EXECUTE FUNCTION check_node_upgrade_append()`,
		}},
		{"wrong function", []string{
			`DROP TRIGGER node_upgrade_head_advance ON node_upgrade_heads`,
			`CREATE TRIGGER node_upgrade_head_advance BEFORE INSERT OR UPDATE ON node_upgrade_heads
			 FOR EACH ROW EXECUTE FUNCTION check_node_upgrade_outcome()`,
		}},
		{"conditional guard", []string{
			`DROP TRIGGER node_upgrade_outcome_transition ON node_upgrade_outcomes`,
			`CREATE TRIGGER node_upgrade_outcome_transition BEFORE INSERT OR UPDATE ON node_upgrade_outcomes
			 FOR EACH ROW WHEN (NEW.sequence=1) EXECUTE FUNCTION check_node_upgrade_outcome()`,
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			for _, q := range tc.changes {
				if _, err := tx.ExecContext(ctx, q); err != nil {
					t.Fatal(err)
				}
			}
			if err := checkUpgradeIntegrity(ctx, tx); !errors.Is(err, ErrConflict) {
				t.Fatalf("expected integrity refusal, got %v", err)
			}
		})
	}
}
