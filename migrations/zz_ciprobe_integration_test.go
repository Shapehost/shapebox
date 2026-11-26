//go:build integration

package migrations

import "testing"

// Scratch probe for the PR #697 review: CI must fail on a failing PG test.
func TestCIProbePostgreSQLFailure(t *testing.T) {
	db, ctx := testDatabase(t)
	if _, err := db.ExecContext(ctx, `SELECT 1/0`); err != nil {
		t.Fatalf("ci probe: server answered: %v", err)
	}
}
