package cprecovery

import (
	"context"
	"database/sql"
	"errors"
	"testing"
)

func TestReceiptPrefixInvalidInputs(t *testing.T) {
	var r Receipt
	// Reject invalid bounds before accessing a database, including receipts
	// constructed in memory instead of loaded by the protected file reader.
	for _, n := range []int64{-1, 0} {
		r.Migrations.Version = n
		if !errors.Is(r.CheckDatabase(t.Context(), new(sql.DB)), errStartup) || !errors.Is(r.CheckDatabaseTx(t.Context(), new(sql.Tx)), errStartup) {
			t.Fatal(n)
		}
	}
	r.Migrations.Version = 1
	if !errors.Is(r.CheckDatabase(context.Background(), nil), errStartup) || !errors.Is(r.CheckDatabaseTx(t.Context(), nil), errStartup) {
		t.Fatal("missing database")
	}
}
