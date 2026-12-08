//go:build integration

package enrollment

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/qualificationtest"
)

// Migration 0072 refuses an UPDATE of a node_qualifications row other than
// the product's acceptance or retirement. These fixtures build rows the
// product's way instead (internal/qualificationtest).

// requalify gives node a new current qualification built from its current
// row with r applied, as its next accepted challenge would, and returns the
// new row's ID. Expressions name the current row as q.
func requalify(t *testing.T, ctx context.Context, db *sql.DB, node string, r qualificationtest.Requalification) string {
	t.Helper()
	id, e := qualificationtest.Requalify(ctx, db, node, r)
	if e != nil {
		t.Fatal("requalify", node, e)
	}
	return id
}

// ageQualifications moves the matching rows back by d, every timestamp by
// the same amount: a retention test's way to let time pass.
func ageQualifications(t *testing.T, ctx context.Context, x qualificationtest.Execer, d time.Duration, where string, args ...any) int64 {
	t.Helper()
	n, e := qualificationtest.Age(ctx, x, d, where, args...)
	if e != nil {
		t.Fatal("age qualifications", e)
	}
	return n
}
