//go:build integration

package sharedlimit

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/ratelimit"
	"github.com/shapehost/shapebox/migrations"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// sharedDatabase migrates a fresh schema and returns a function that opens an
// independent pool on it: each pool stands for one control-plane process.
func sharedDatabase(t *testing.T) (func() *sql.DB, context.Context) {
	t.Helper()
	dsn := os.Getenv("AGENTS_CLOUD_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("isolated PostgreSQL required")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid test database configuration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	admin := stdlib.OpenDB(*cfg)
	var id [8]byte
	rand.Read(id[:])
	schema := "shared_limit_" + hex.EncodeToString(id[:])
	if _, err = admin.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	var pools []*sql.DB
	t.Cleanup(func() {
		for _, p := range pools {
			p.Close()
		}
		admin.ExecContext(context.Background(), "DROP SCHEMA "+schema+" CASCADE")
		admin.Close()
	})
	open := func() *sql.DB {
		c := cfg.Copy()
		c.RuntimeParams["search_path"] = schema
		db := stdlib.OpenDB(*c)
		db.SetMaxOpenConns(8)
		pools = append(pools, db)
		return db
	}
	if err = migrations.Apply(ctx, open()); err != nil {
		t.Fatal(err)
	}
	requireAdminUntagged(t, ctx, admin, schema)
	return open, ctx
}

// slow refills one token per 1000 s: a test never sees a refill.
func slow(id int16, burst float64, slots uint64) Class {
	return Class{ID: id, Name: fmt.Sprint("test", id), Rate: ratelimit.Rate{Burst: burst, PerSecond: 0.001}, Slots: slots}
}

func admitted(t *testing.T, ctx context.Context, l *Limiter, charges ...Charge) Result {
	t.Helper()
	r, err := l.Admit(ctx, charges...)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// Two limiters on two independent pools (two control-plane processes) spend
// one budget, sequentially and under concurrency, and a third limiter (a
// restarted process) does not refill it. Revert-sensitive: an Admit that does
// not charge PostgreSQL admits 2×burst here.
func TestSharedBudgetAcrossProcessesAndRestart(t *testing.T) {
	open, ctx := sharedDatabase(t)
	a, b := New(open()), New(open())
	class := slow(101, 5, 0)
	got := 0
	for i := 0; i < 10; i++ {
		l := a
		if i%2 == 1 {
			l = b
		}
		if admitted(t, ctx, l, Charge{class, "user:alice"}).Admitted {
			got++
		}
	}
	if got != 5 {
		t.Fatalf("two processes admitted %d of a burst of 5", got)
	}
	restarted := New(open())
	r := admitted(t, ctx, restarted, Charge{class, "user:alice"})
	if r.Admitted || r.Refused != 0 || r.RetryAfter < 900*time.Second || r.RetryAfter > 1001*time.Second {
		t.Fatalf("restart refilled or wrong Retry-After: %+v", r)
	}
	if !admitted(t, ctx, restarted, Charge{class, "user:bob"}).Admitted {
		t.Fatal("other key refused")
	}

	// 64 concurrent requests across both processes admit exactly the burst.
	var ok atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(l *Limiter) {
			defer wg.Done()
			r, err := l.Admit(ctx, Charge{class, "user:carol"})
			if err != nil {
				t.Error(err)
			} else if r.Admitted {
				ok.Add(1)
			}
		}(map[bool]*Limiter{true: a, false: b}[i%2 == 0])
	}
	wg.Wait()
	if ok.Load() != 5 {
		t.Fatalf("concurrent processes admitted %d of a burst of 5", ok.Load())
	}
}

// The bucket refills at its rate on the database clock.
func TestSharedBudgetRefillsAtRate(t *testing.T) {
	open, ctx := sharedDatabase(t)
	l := New(open())
	class := Class{ID: 102, Name: "refill", Rate: ratelimit.Rate{Burst: 1, PerSecond: 4}}
	if !admitted(t, ctx, l, Charge{class, "k"}).Admitted {
		t.Fatal("first refused")
	}
	r := admitted(t, ctx, l, Charge{class, "k"})
	if r.Admitted || r.RetryAfter <= 0 || r.RetryAfter > 250*time.Millisecond {
		t.Fatalf("second: %+v", r)
	}
	time.Sleep(r.RetryAfter + 30*time.Millisecond)
	if !admitted(t, ctx, l, Charge{class, "k"}).Admitted {
		t.Fatal("did not refill")
	}
}

// Charges are applied in order: a later cell is charged only when every
// earlier one admitted, and a refused cell is not advanced.
func TestOrderedChargesSpendOnlyAdmittedCells(t *testing.T) {
	open, ctx := sharedDatabase(t)
	db := open()
	l := New(db)
	address, account := slow(103, 2, 1<<16), slow(104, 1, 1<<16)
	charges := []Charge{{address, "192.0.2.1"}, {account, "email:x"}}
	if r := admitted(t, ctx, l, charges...); !r.Admitted {
		t.Fatal("first refused", r)
	}
	if r := admitted(t, ctx, l, charges...); r.Admitted || r.Refused != 1 {
		t.Fatal("account must refuse second", r)
	}
	var before time.Time
	if err := db.QueryRowContext(ctx, `SELECT tat FROM request_limit_cells WHERE class=104`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if r := admitted(t, ctx, l, charges...); r.Admitted || r.Refused != 0 {
		t.Fatal("address must refuse third", r)
	}
	var after time.Time
	if err := db.QueryRowContext(ctx, `SELECT tat FROM request_limit_cells WHERE class=104`).Scan(&after); err != nil || !after.Equal(before) {
		t.Fatal("account cell advanced behind a refusing address", before, after, err)
	}
	// A new address is admitted by its own cell; the drained account still refuses.
	if r := admitted(t, ctx, l, Charge{address, "192.0.2.2"}, Charge{account, "email:x"}); r.Admitted || r.Refused != 1 {
		t.Fatal("drained account admitted from a new address", r)
	}
}

// An address flood creates at most Slots rows per class, and rows hold no key.
func TestAddressFloodRowsBoundedBySlots(t *testing.T) {
	open, ctx := sharedDatabase(t)
	db := open()
	l := New(db)
	class := slow(105, 3, 64)
	for i := 0; i < 2000; i++ {
		if _, err := l.Admit(ctx, Charge{class, fmt.Sprintf("2001:db8:%x::/64", i)}); err != nil {
			t.Fatal(err)
		}
	}
	var rows int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM request_limit_cells WHERE class=105`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows > 64 || rows < 48 {
		t.Fatalf("flood of 2000 addresses created %d rows (want <= 64 slots, nearly all used)", rows)
	}
	var columns int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='request_limit_cells'`).Scan(&columns); err != nil || columns != 3 {
		t.Fatal("cells must hold only class, slot and tat", columns, err)
	}
}

// The sweep deletes full buckets only.
func TestSweepDeletesOnlyFullBuckets(t *testing.T) {
	open, ctx := sharedDatabase(t)
	db := open()
	l := New(db)
	if _, err := db.ExecContext(ctx, `INSERT INTO request_limit_cells(class,slot,tat) SELECT 106, g, now() - interval '1 second' FROM generate_series(1,1500) g UNION ALL SELECT 107, 1, now() + interval '1 hour'`); err != nil {
		t.Fatal(err)
	}
	n, err := l.Sweep(ctx)
	if err != nil || n != sweepBatch {
		t.Fatal("first sweep batch", n, err)
	}
	if n, err = l.Sweep(ctx); err != nil || n != 500 {
		t.Fatal("second sweep batch", n, err)
	}
	var live int
	if err = db.QueryRowContext(ctx, `SELECT count(*) FROM request_limit_cells`).Scan(&live); err != nil || live != 1 {
		t.Fatal("live cell swept", live, err)
	}
}

// The sweep never waits for a row lock: a full-bucket cell that a charge
// holds is skipped and the rest are deleted at once. Revert-sensitive:
// without SKIP LOCKED the sweep blocks on the held row until its deadline,
// and in production it can deadlock with a two-cell (address, account)
// charge that holds one swept row and waits for another, so PostgreSQL
// aborts one of them and a login is refused 503.
func TestSweepSkipsCellsHeldByCharges(t *testing.T) {
	open, ctx := sharedDatabase(t)
	db := open()
	l := New(db)
	if _, err := db.ExecContext(ctx, `INSERT INTO request_limit_cells(class,slot,tat) SELECT 109, g, now() - interval '1 second' FROM generate_series(1,3) g`); err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `UPDATE request_limit_cells SET tat = tat WHERE class=109 AND slot=2`); err != nil {
		t.Fatal(err)
	}
	sweepCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	start := time.Now()
	n, err := l.Sweep(sweepCtx)
	if err != nil || n != 2 {
		t.Fatal("sweep waited for or deleted a held cell", n, err, time.Since(start))
	}
	if took := time.Since(start); took > time.Second {
		t.Fatal("sweep waited for a row lock", took)
	}
	if err = tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	var left []int64
	rows, err := db.QueryContext(ctx, `SELECT slot FROM request_limit_cells WHERE class=109`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var s int64
		rows.Scan(&s)
		left = append(left, s)
	}
	rows.Close()
	if len(left) != 1 || left[0] != 2 {
		t.Fatal("held cell", left)
	}
	if n, err = l.Sweep(ctx); err != nil || n != 1 {
		t.Fatal("released cell not swept", n, err)
	}
}

// The slowest valid shared rates (a full refill takes MaxRefill) stay inside
// PostgreSQL's interval and timestamp ranges on both the insert and the
// conflict path: one request a MaxRefill is admitted once and then refused
// with Retry-After of about MaxRefill; the largest burst admits again.
func TestSlowestValidRateFitsTheDatabase(t *testing.T) {
	open, ctx := sharedDatabase(t)
	l := New(open())
	single := Class{ID: 110, Name: "slowest", Rate: ratelimit.Rate{Burst: 1, PerSecond: 1 / MaxRefill.Seconds()}}
	wide := Class{ID: 111, Name: "slowest_wide", Rate: ratelimit.Rate{Burst: ratelimit.MaxBurst, PerSecond: ratelimit.MaxBurst / MaxRefill.Seconds()}}
	for _, c := range []Class{single, wide} {
		if ValidRate(c.Rate) != nil {
			t.Fatal("bound rejects its own edge", c.Rate)
		}
		if !admitted(t, ctx, l, Charge{c, "k"}).Admitted {
			t.Fatal("first refused", c.Rate)
		}
	}
	if !admitted(t, ctx, l, Charge{wide, "k"}).Admitted {
		t.Fatal("wide burst refused its second request")
	}
	res := admitted(t, ctx, l, Charge{single, "k"})
	if res.Admitted || res.RetryAfter < MaxRefill-time.Hour || res.RetryAfter > MaxRefill+time.Second {
		t.Fatalf("second: %+v", res)
	}
}

// Database failures surface as ErrUnavailable within a bounded time: a
// missing table, a closed pool and a cell locked by a stuck transaction.
func TestOutageReturnsUnavailableWithinTimeout(t *testing.T) {
	open, ctx := sharedDatabase(t)
	db := open()
	l := New(db)
	class := slow(108, 5, 0)
	if !admitted(t, ctx, l, Charge{class, "user:a"}).Admitted {
		t.Fatal("first refused")
	}

	// A transaction holding the cell's row lock: Admit gives up at Timeout.
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.ExecContext(ctx, `SELECT 1 FROM request_limit_cells WHERE class=108 FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err = l.Admit(ctx, Charge{class, "user:a"}); !errors.Is(err, ErrUnavailable) {
		t.Fatal("locked cell", err)
	}
	if took := time.Since(start); took > Timeout+500*time.Millisecond {
		t.Fatal("Admit exceeded its timeout", took)
	}
	tx.Rollback()

	if _, err = db.ExecContext(ctx, `ALTER TABLE request_limit_cells RENAME TO request_limit_cells_gone`); err != nil {
		t.Fatal(err)
	}
	if _, err = l.Admit(ctx, Charge{class, "user:a"}); !errors.Is(err, ErrUnavailable) {
		t.Fatal("missing table", err)
	}
	if _, err = db.ExecContext(ctx, `ALTER TABLE request_limit_cells_gone RENAME TO request_limit_cells`); err != nil {
		t.Fatal(err)
	}
	if !admitted(t, ctx, l, Charge{class, "user:a"}).Admitted {
		t.Fatal("did not recover")
	}

	closed := open()
	closed.Close()
	fresh := New(closed)
	if _, err = fresh.Admit(ctx, Charge{class, "user:a"}); !errors.Is(err, ErrUnavailable) {
		t.Fatal("closed pool", err)
	}
	if l.Failures() != 2 || fresh.Failures() != 1 || fresh.Calls() != 1 {
		t.Fatal("failure accounting", l.Failures(), fresh.Failures(), fresh.Calls())
	}
}

// With a populated, analyzed table the charge statement reads and writes
// cells only through the primary key (no sequential scan), and its latency is
// one statement. The timings are logged for the report; only the timeout is
// asserted.
func TestAdmitPlanUsesPrimaryKeyAtScale(t *testing.T) {
	open, ctx := sharedDatabase(t)
	db := open()
	if _, err := db.ExecContext(ctx, `INSERT INTO request_limit_cells(class,slot,tat) SELECT c, g, now() + interval '1 hour' FROM generate_series(1,5) c, generate_series(0,19999) g; ANALYZE request_limit_cells`); err != nil {
		t.Fatal(err)
	}
	l := New(db)
	address, account := slow(1, 10, 1<<16), slow(2, 6, 1<<16)
	if _, err := l.Admit(ctx, Charge{address, "warm"}); err != nil {
		t.Fatal(err)
	}
	salt, _ := l.key(ctx)
	args := []any{int16(1), Slot(salt, address, "192.0.2.9"), interval(address.Rate), interval(address.Rate) * 10, int16(2), Slot(salt, account, "email:x"), interval(account.Rate), interval(account.Rate) * 6}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, "EXPLAIN (ANALYZE, COSTS OFF) "+statements[2], args...)
	if err != nil {
		t.Fatal(err)
	}
	var plan []string
	for rows.Next() {
		var line string
		rows.Scan(&line)
		plan = append(plan, line)
	}
	rows.Close()
	text := strings.Join(plan, "\n")
	if strings.Contains(text, "Seq Scan") || !strings.Contains(text, "request_limit_cells_pkey") {
		t.Fatalf("charge statement is not a primary-key access:\n%s", text)
	}
	tx.Rollback()

	var took []time.Duration
	for i := 0; i < 400; i++ {
		start := time.Now()
		if _, err := l.Admit(ctx, Charge{address, fmt.Sprint("198.51.100.", i%250)}, Charge{account, fmt.Sprint("email:", i)}); err != nil {
			t.Fatal(err)
		}
		took = append(took, time.Since(start))
	}
	sort.Slice(took, func(i, j int) bool { return took[i] < took[j] })
	t.Logf("Admit with two charges over %d calls: p50 %v, p99 %v, max %v", len(took), took[len(took)/2], took[len(took)*99/100], took[len(took)-1])
	if took[len(took)-1] > Timeout {
		t.Fatal("Admit exceeded its timeout")
	}
}

// requireAdminUntagged fails when a connection the admin pool dials now
// carries the fixture pool's search_path or application_name. stdlib.OpenDB
// keeps the ConnConfig's RuntimeParams map and dials lazily, so a fixture
// configuration that is not its own Copy leaks into later admin connections.
// The admin pool has dialed at most one connection so far, so the second
// checkout is dialed here, after the fixture's parameters were set.
func requireAdminUntagged(t *testing.T, ctx context.Context, admin *sql.DB, schema string) {
	t.Helper()
	held, err := admin.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	fresh, err := admin.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	var application, searchPath string
	if err = fresh.QueryRowContext(ctx, `SELECT current_setting('application_name'), current_setting('search_path')`).Scan(&application, &searchPath); err != nil {
		t.Fatal(err)
	}
	if application == schema || searchPath == schema {
		t.Fatalf("admin pool carries the fixture pool's parameters: application_name=%q search_path=%q", application, searchPath)
	}
}
