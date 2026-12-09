package httpapi

import (
	"errors"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/shapehost/shapebox/internal/machines"
	"net/http/httptest"
	"testing"
)

func TestRetirementAdmissionProofOnlyTypedRollback(t *testing.T) {
	for _, test := range []struct {
		err    error
		status int
		proof  bool
	}{{machines.ErrExecRetirementPending, 409, true}, {machines.ErrConflict, 409, false}, {&pgconn.PgError{Code: "23514", Message: "exec retirement acknowledgement pending"}, 503, false}, {errors.New("transport lost"), 503, false}} {
		w := httptest.NewRecorder()
		machineError(w, test.err)
		if w.Code != test.status {
			t.Fatal(w.Code)
		}
		want := `{"admission_status":"not_admitted","error":"exec_retirement_pending","retryable":true}` + "\n"
		if (w.Body.String() == want) != test.proof {
			t.Fatal("incorrect admission proof", w.Body.String())
		}
	}
}
