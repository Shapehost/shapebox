package machines

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"testing"
)

// TestNodeRecordMapsOnlyAMissingRow pins nodeRecord (SEC-61): only a lookup
// that found no row becomes the unknown-identifier refusal. Every other
// database error keeps its own identity, so the API still answers it 503
// instead of hiding a real failure behind 403.
func TestNodeRecordMapsOnlyAMissingRow(t *testing.T) {
	if e := nodeRecord(nil); e != nil {
		t.Fatalf("nodeRecord(nil) = %v", e)
	}
	for _, miss := range []error{sql.ErrNoRows, fmt.Errorf("scan: %w", sql.ErrNoRows)} {
		if e := nodeRecord(miss); !errors.Is(e, ErrUnauthorized) {
			t.Fatalf("nodeRecord(%v) = %v, want ErrUnauthorized", miss, e)
		}
	}
	for _, other := range []error{sql.ErrConnDone, sql.ErrTxDone, context.Canceled, context.DeadlineExceeded, ErrConflict, errors.New("pq: serialization failure")} {
		e := nodeRecord(other)
		if e != other || errors.Is(e, ErrUnauthorized) {
			t.Fatalf("nodeRecord(%v) = %v, want the error unchanged", other, e)
		}
	}
}
