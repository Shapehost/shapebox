//go:build integration

package httpapi

import (
	"testing"

	"github.com/shapehost/shapebox/internal/ratelimit"
)

// The persistent-state digest of the authorization matrix and oversized-body
// tests skips exactly one table, request_limit_cells (shared request-rate
// accounting, charged before route authorization like the in-process
// buckets). Revert-sensitive in both directions: a skip widened to any other
// table (the limiter secret, a prefix, or all state) fails here, and so does a
// skip that is removed while refused requests still charge their user's
// budget.
func TestAuthzDigestIgnoresOnlyLimiterCells(t *testing.T) {
	f := newAuthzFixture(t)
	rows, err := f.db.QueryContext(f.ctx, `SELECT table_name FROM information_schema.tables WHERE table_schema=current_schema() AND table_type='BASE TABLE'`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var name string
		if err = rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, name)
	}
	rows.Close()
	before := f.digest(t)
	if len(before) != len(tables)-1 {
		t.Fatalf("digest covers %d of %d tables, want all but request_limit_cells", len(before), len(tables))
	}
	for _, name := range tables {
		if _, ok := before[name]; ok == (name == "request_limit_cells") {
			t.Fatalf("digest coverage of %s: %v", name, ok)
		}
	}

	// A request refused by authorization (foreign user, project A) charges
	// its user's shared budget and must not change the digest. A slow rate
	// keeps the charged cell out of the background sweep.
	f.h.sharedClasses.mutation.Rate = ratelimit.Rate{Burst: 1000, PerSecond: 0.001}
	if _, err = f.db.ExecContext(f.ctx, `DELETE FROM request_limit_cells`); err != nil {
		t.Fatal(err)
	}
	cells, after := 0, 0
	route := authzRoute{Method: "POST", Path: authzMachine("start"), Class: authzProject, Body: authzKey}
	if res := f.do(t, f.request(route, f.real(route, ""), f.foreign.token)); res.status != 403 {
		t.Fatal("foreign start", res)
	}
	if err = f.db.QueryRowContext(f.ctx, `SELECT count(*) FROM request_limit_cells`).Scan(&after); err != nil || after != cells+1 {
		t.Fatal("refused mutation did not charge its user's shared budget", cells, after, err)
	}
	sameDigest(t, before, f.digest(t), "")

	// Any other change, including to the limiter's own secret, is visible.
	if _, err = f.db.ExecContext(f.ctx, `INSERT INTO request_limit_cells(class,slot,tat) VALUES(32000,1,now())`); err != nil {
		t.Fatal(err)
	}
	sameDigest(t, before, f.digest(t), "")
	if _, err = f.db.ExecContext(f.ctx, `UPDATE request_limit_secret SET salt = sha256(salt)`); err != nil {
		t.Fatal(err)
	}
	sameDigest(t, before, f.digest(t), "request_limit_secret")
	if _, err = f.db.ExecContext(f.ctx, `UPDATE auth_users SET disabled_at = now() WHERE id = $1`, f.foreign.id); err != nil {
		t.Fatal(err)
	}
	if f.digest(t)["auth_users"] == before["auth_users"] {
		t.Fatal("auth_users change not in the digest")
	}
}

// sameDigest fails unless before and after differ exactly in table changed ("" for
// none).
func sameDigest(t *testing.T, before, after map[string]string, changed string) {
	t.Helper()
	if len(before) != len(after) {
		t.Fatal("digest table set changed", len(before), len(after))
	}
	for name, sum := range before {
		if (after[name] != sum) != (name == changed) {
			t.Fatalf("digest of %s: changed %v, want %v", name, after[name] != sum, name == changed)
		}
	}
}
