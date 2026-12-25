//go:build integration && unix

package httpapi

import (
	"context"
	"database/sql"
	"strings"
	"testing"
)

// previewReplicaPool models a second control plane sharing httpDatabase's
// schema. Keep the primary session checked out while comparing backend IDs.
func previewReplicaPool(t *testing.T, ctx context.Context, primary *sql.DB) *sql.DB {
	t.Helper()
	replica := samePool(t, primary)
	conn, err := primary.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	const identity = `SELECT current_database(), current_schema(), current_setting('application_name'), pg_backend_pid()`
	var database, schema, tag string
	var pid int
	if err := conn.QueryRowContext(ctx, identity).Scan(&database, &schema, &tag, &pid); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(schema, "http_test_") || tag != schema {
		t.Fatal("primary is not a tagged HTTP fixture")
	}
	var otherDatabase, otherSchema, otherTag string
	var otherPID int
	if err := replica.QueryRowContext(ctx, identity).Scan(&otherDatabase, &otherSchema, &otherTag, &otherPID); err != nil {
		t.Fatal(err)
	}
	if otherDatabase != database || otherSchema != schema || otherTag != tag || otherPID == pid {
		t.Fatal("preview replica needs a separate backend in the same tagged fixture schema")
	}
	return replica
}
