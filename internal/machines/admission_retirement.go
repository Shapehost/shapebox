package machines

import (
	"database/sql"
	"errors"
	"github.com/jackc/pgx/v5/pgconn"
)

var ErrExecRetirementPending = errors.New("execution retirement acknowledgement pending; admission rolled back")

// A typed refusal proves rollback of this transaction. Unknown transport,
// commit, generic constraint errors and failed rollback never provide proof.
func rollbackAdmission(tx *sql.Tx, admissionErr error) error {
	rollbackErr := tx.Rollback()
	var pg *pgconn.PgError
	if admissionErr != nil && rollbackErr == nil && errors.As(admissionErr, &pg) && pg.Code == "23514" && pg.ConstraintName == "machines_exec_retirement_pending" && pg.TableName == "machines" {
		return ErrExecRetirementPending
	}
	return admissionErr
}
