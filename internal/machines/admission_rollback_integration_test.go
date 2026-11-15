//go:build integration

package machines

import (
	"errors"
	"github.com/jackc/pgx/v5/pgconn"
	"testing"
)

func TestRetirementProofRequiresExactDiagnosticAndRollback(t *testing.T) {
	_, db, ctx, _, _, _ := execStoreFixture(t)
	for _, mode := range []string{"exact", "already_rolled_back", "generic", "wrong_table", "wrong_constraint"} {
		t.Run(mode, func(t *testing.T) {
			tx, e := db.BeginTx(ctx, nil)
			if e != nil {
				t.Fatal(e)
			}
			pg := &pgconn.PgError{Code: "23514", TableName: "machines", ConstraintName: "machines_exec_retirement_pending"}
			switch mode {
			case "already_rolled_back":
				if e = tx.Rollback(); e != nil {
					t.Fatal(e)
				}
			case "generic":
				pg.ConstraintName = ""
			case "wrong_table":
				pg.TableName = "other"
			case "wrong_constraint":
				pg.ConstraintName = "other"
			}
			got := rollbackAdmission(tx, pg)
			if errors.Is(got, ErrExecRetirementPending) != (mode == "exact") {
				t.Fatal("unsafe rollback proof", mode, got)
			}
		})
	}
}
