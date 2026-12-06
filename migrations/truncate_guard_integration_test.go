//go:build integration

package migrations

import (
	"database/sql"
	"errors"
	"sort"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// truncateGuardExemptTables lists tables with a row-level UPDATE or
// DELETE trigger that may still be truncated, each with the reason. A row
// trigger never fires for TRUNCATE, so any table whose design forbids losing
// rows needs a statement-level BEFORE TRUNCATE refusal as well.
var truncateGuardExemptTables = map[string]string{
	"machines":                     "UPDATE guards fence columns of a live machine; rows are current state and the delete proof removes them",
	"machine_reservations":         "UPDATE guard pins a recorded reboot storage release only; rows are current state",
	"machine_incarnations":         "UPDATE guard pins a canceled transition only; rows are current state",
	"node_qualifications":          "UPDATE guard pins evidence columns only; retention deletes rows (0069), tombstones refuse TRUNCATE",
	"node_certificates":            "UPDATE guard pins issuer_sha256 only (0076); DELETE is allowed",
	"node_certificate_recoveries":  "UPDATE guard pins cancelled_at only (0073); DELETE is allowed",
	"snapshot_publications":        "UPDATE fence applies to retired records only; rows are current state, and a CASCADE reaches the dispatch receipts, which refuse TRUNCATE",
	"machine_checkpoints":          "UPDATE guards pin a recorded suspend failure (0087, CKP-105 S1) and a recorded suspend observation (0091, S2) only; rows are checkpoint state, truncatable as before 0087",
	"terminal_sessions":            "UPDATE guard refuses a tombstoned request key only; retention deletes rows (0088), tombstones refuse TRUNCATE",
	"desktop_sessions":             "UPDATE guard refuses a tombstoned request key only; retention deletes rows (0088), tombstones refuse TRUNCATE",
	"file_transfers":               "UPDATE guard refuses a tombstoned request key only; retention deletes rows (0088), tombstones refuse TRUNCATE",
	"preview_routes":               "UPDATE guard refuses a tombstoned request key only; retention deletes rows (0088), tombstones refuse TRUNCATE",
	"publication_restore_failures": "UPDATE guard pins a recorded terminal restore failure only (0089, SNP-56 (a)); the release is owned by publication_restore_aborts, so rows are diagnostic counts, truncatable like machine_checkpoints",
}

// TestRowRefusalTablesRefuseTruncate lists every table carrying a row-level
// UPDATE or DELETE trigger (BEFORE, AFTER or constraint trigger: each can
// refuse the write). Each one that refuses DELETE must also
// refuse TRUNCATE, unless it is exempt above with a reason. Every exemption
// must still match a table, and every TRUNCATE trigger must really refuse.
func TestRowRefusalTablesRefuseTruncate(t *testing.T) {
	db, ctx := testDatabase(t)
	if e := Apply(ctx, db); e != nil {
		t.Fatal(e)
	}
	// tgtype bits: 1 ROW, 2 BEFORE, 8 DELETE, 16 UPDATE, 32 TRUNCATE. A TRUNCATE
	// refusal must be BEFORE: it then fires before any table is emptied.
	// Reboot fences (reboot_fence_*, 0047/0062/0084) refuse a write only while
	// the machine is reboot fenced, and the node-scoped reboot fences
	// (reboot_node_fence_*, 0085) only while a live registration binds the
	// row, so they are not permanence and are skipped.
	rows, err := db.QueryContext(ctx, `SELECT c.relname,
 bool_or(t.tgtype&1=1 AND t.tgtype&8=8 AND t.tgname NOT LIKE 'reboot\_fence\_%' AND t.tgname NOT LIKE 'reboot\_node\_fence\_%'),
 bool_or(t.tgtype&3=2 AND t.tgtype&32=32 AND t.tgenabled IN ('O','A')),
 string_agg(t.tgname, ',' ORDER BY t.tgname) FILTER (WHERE t.tgtype&1=1 AND t.tgtype&(8|16)<>0 AND t.tgname NOT LIKE 'reboot\_fence\_%' AND t.tgname NOT LIKE 'reboot\_node\_fence\_%')
FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid
WHERE NOT t.tgisinternal AND c.relnamespace=current_schema()::regnamespace
GROUP BY c.relname
HAVING bool_or(t.tgtype&1=1 AND t.tgtype&(8|16)<>0 AND t.tgname NOT LIKE 'reboot\_fence\_%' AND t.tgname NOT LIKE 'reboot\_node\_fence\_%')
ORDER BY c.relname`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	seen := map[string]bool{}
	var guarded, missing []string
	for rows.Next() {
		var table string
		var refusesDelete, refusesTruncate bool
		var triggers string
		if err = rows.Scan(&table, &refusesDelete, &refusesTruncate, &triggers); err != nil {
			t.Fatal(err)
		}
		seen[table] = true
		if refusesTruncate {
			if _, ok := truncateGuardExemptTables[table]; ok {
				t.Errorf("stale exemption %s: it refuses TRUNCATE", table)
			}
			guarded = append(guarded, table)
			continue
		}
		if _, ok := truncateGuardExemptTables[table]; ok {
			continue
		}
		if refusesDelete {
			missing = append(missing, table+" refuses DELETE ("+triggers+")")
		} else {
			missing = append(missing, table+" guards UPDATE only ("+triggers+"): exempt it with a reason or refuse TRUNCATE")
		}
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(missing) > 0 {
		t.Fatalf("tables with a row-level UPDATE/DELETE refusal but no BEFORE TRUNCATE refusal:\n  %s", strings.Join(missing, "\n  "))
	}
	for table, reason := range truncateGuardExemptTables {
		if strings.TrimSpace(reason) == "" {
			t.Errorf("exemption %s has no reason", table)
		}
		if !seen[table] {
			t.Errorf("stale exemption %s: no row-level UPDATE/DELETE trigger", table)
		}
	}
	sort.Strings(guarded)
	for _, table := range guarded {
		requireTruncateRefused(t, db, table)
	}
}

// requireTruncateRefused proves table's own TRUNCATE trigger raises: in a
// rolled-back transaction every other table's TRUNCATE triggers are disabled,
// so the CASCADE (needed past foreign keys) can only be refused by this one.
func requireTruncateRefused(t *testing.T, db *sql.DB, table string) {
	t.Helper()
	ctx := t.Context()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	others, err := tx.QueryContext(ctx, `SELECT quote_ident(c.relname),quote_ident(t.tgname) FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid
WHERE NOT t.tgisinternal AND c.relnamespace=current_schema()::regnamespace AND t.tgtype&32=32 AND c.relname<>$1`, table)
	if err != nil {
		t.Fatal(err)
	}
	var disable []string
	for others.Next() {
		var rel, trg string
		if err = others.Scan(&rel, &trg); err != nil {
			t.Fatal(err)
		}
		disable = append(disable, "ALTER TABLE "+rel+" DISABLE TRIGGER "+trg)
	}
	if err = others.Err(); err != nil {
		t.Fatal(err)
	}
	others.Close()
	for _, stmt := range disable {
		if _, err = tx.ExecContext(ctx, stmt); err != nil {
			t.Fatal(stmt, err)
		}
	}
	_, err = tx.ExecContext(ctx, "TRUNCATE "+pgIdent(table)+" CASCADE")
	var pg *pgconn.PgError
	if !errors.As(err, &pg) || !strings.Contains(pg.Where, "PL/pgSQL function") {
		t.Errorf("TRUNCATE %s was not refused by its trigger: %v", table, err)
	}
}

func pgIdent(s string) string { return `"` + strings.ReplaceAll(s, `"`, `""`) + `"` }
