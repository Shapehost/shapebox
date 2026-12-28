//go:build integration

package machines

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/faultnet"
)

// proxiedDB opens a second pool on the fixture's schema whose every byte
// crosses a faultnet proxy. The fixture pool (db) stays direct so the test can
// inspect authoritative state while the CP-side pool is cut off.
func proxiedDB(t *testing.T, ctx context.Context, db *sql.DB) (*sql.DB, *faultnet.Proxy) {
	t.Helper()
	cfg, e := pgx.ParseConfig(os.Getenv("SHAPEBOX_TEST_DATABASE_URL"))
	if e != nil {
		t.Fatal("invalid database configuration")
	}
	var schema string
	if e = db.QueryRowContext(ctx, `SELECT current_schema()`).Scan(&schema); e != nil {
		t.Fatal(e)
	}
	p, e := faultnet.Listen(net.JoinHostPort(cfg.Host, strconv.Itoa(int(cfg.Port))))
	if e != nil {
		t.Fatal(e)
	}
	host, port, _ := net.SplitHostPort(p.Addr())
	n, _ := strconv.Atoi(port)
	cfg.Host, cfg.Port, cfg.Fallbacks = host, uint16(n), nil
	cfg.ConnectTimeout = 2 * time.Second
	cfg.RuntimeParams["search_path"] = schema
	proxied := stdlib.OpenDB(*cfg)
	proxied.SetMaxOpenConns(8)
	t.Cleanup(func() { proxied.Close(); p.Close() })
	return proxied, p
}

func operationCount(t *testing.T, ctx context.Context, db *sql.DB, key string) int {
	t.Helper()
	var n int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM operations WHERE project_id='project' AND action='machine.create' AND idempotency_key=$1`, key).Scan(&n); e != nil {
		t.Fatal(e)
	}
	return n
}

// typedDomainError reports whether e would be mapped to a client error by the
// HTTP layer. Infrastructure failures must stay untyped so they surface as
// 503 temporarily_unavailable (fail closed) rather than as a refusal or
// success.
func typedDomainError(e error) bool {
	for _, typed := range []error{ErrInvalid, ErrUnauthorized, ErrConflict, ErrQuotaExceeded, ErrNoCapacity} {
		if errors.Is(e, typed) {
			return true
		}
	}
	return false
}

// M7-02 database outage drill, CP half: while PostgreSQL is unreachable the
// control plane refuses mutations and node calls with untyped errors, commits
// nothing, and after recovery a client retry with the same idempotency key
// yields exactly one durable operation even when the outage interrupted
// requests at arbitrary points (including possibly after COMMIT was sent).
func TestDatabaseOutageFailsClosedAndRetriesExactlyOnce(t *testing.T) {
	_, db, ctx, policy := admissionFixture(t)
	direct := NewStore(db)
	if e := direct.ConfigureCapacity(ctx, "admin", "node-a", Capacity{VCPUs: 16, MemoryMiB: 32000, DiskMiB: 32000}); e != nil {
		t.Fatal(e)
	}
	template := admissionTemplate(t, direct, ctx, policy)
	cert := deliveryCert(t, db, ctx, "node-a")
	proxied, proxy := proxiedDB(t, ctx, db)
	s := NewStore(proxied)
	nodes := enrollment.NewStore(proxied, nil)
	// Keep the fixture generation so heartbeats do not invalidate qualification.
	caps := []byte(`{"host_generation_sha256":"` + strings.Repeat("d", 64) + `"}`)
	if _, _, e := s.Create(ctx, "operator", "project", "before-outage", template.ID); e != nil {
		t.Fatal("proxied store before outage", e)
	}
	if _, e := nodes.Heartbeat(ctx, cert, 2, caps); e != nil {
		t.Fatal("heartbeat before outage", e)
	}

	for _, mode := range []faultnet.Mode{faultnet.Refuse, faultnet.Blackhole} {
		proxy.Set(mode)
		key := fmt.Sprintf("during-outage-%d", mode)
		// Give each path a fresh deadline. A blackholed connection can
		// otherwise exhaust the budget before the next request starts.
		call, cancel := context.WithTimeout(ctx, 3*time.Second)
		_, _, err := s.Create(call, "operator", "project", key, template.ID)
		cancel()
		if err == nil || typedDomainError(err) {
			t.Fatal("mutation during outage", mode, err)
		}
		call, cancel = context.WithTimeout(ctx, 3*time.Second)
		_, err = s.NextCommand(call, cert)
		cancel()
		if err == nil || typedDomainError(err) {
			t.Fatal("node command delivery during outage", mode, err)
		}
		call, cancel = context.WithTimeout(ctx, 3*time.Second)
		_, err = nodes.Heartbeat(call, cert, 3, caps)
		cancel()
		if err == nil || errors.Is(err, enrollment.ErrStaleSequence) || errors.Is(err, enrollment.ErrUnauthorized) {
			t.Fatal("heartbeat during outage", mode, err)
		}
		if n := operationCount(t, ctx, db, key); n != 0 {
			t.Fatal("operation committed during outage", mode, n)
		}
		proxy.Set(faultnet.Forward)
		m, replay, e := s.Create(ctx, "operator", "project", key, template.ID)
		if e != nil || replay {
			t.Fatal("retry after outage", mode, replay, e)
		}
		again, replay, e := s.Create(ctx, "operator", "project", key, template.ID)
		if e != nil || !replay || again.OperationID != m.OperationID {
			t.Fatal("idempotent replay after outage", mode, e)
		}
	}
	// The failed heartbeat did not consume its sequence number.
	if _, e := nodes.Heartbeat(ctx, cert, 3, caps); e != nil {
		t.Fatal("heartbeat sequence consumed by an outage", e)
	}

	// Cut the database while concurrent creates are in flight, then retry
	// every key. Each key must resolve to exactly one durable operation.
	keys := []string{"race-0", "race-1", "race-2", "race-3", "race-4", "race-5"}
	var wg sync.WaitGroup
	var interrupted sync.Map
	start := make(chan struct{})
	for _, key := range keys {
		wg.Add(1)
		go func(key string) {
			defer wg.Done()
			<-start
			call, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			if _, _, e := s.Create(call, "operator", "project", key, template.ID); e != nil {
				interrupted.Store(key, true)
			}
		}(key)
	}
	close(start)
	time.Sleep(2 * time.Millisecond)
	proxy.Set(faultnet.Refuse)
	wg.Wait()
	proxy.Set(faultnet.Forward)
	cut := 0
	interrupted.Range(func(any, any) bool { cut++; return true })
	t.Logf("outage interrupted %d of %d concurrent creates", cut, len(keys))
	seen := map[string]bool{}
	for _, key := range keys {
		m, _, e := s.Create(ctx, "operator", "project", key, template.ID)
		if e != nil {
			t.Fatal("retry after interrupted create", key, e)
		}
		if seen[m.OperationID] {
			t.Fatal("two keys share one operation")
		}
		seen[m.OperationID] = true
		if n := operationCount(t, ctx, db, key); n != 1 {
			t.Fatal("operations per key after interrupted create", key, n)
		}
	}
	var machines, reservations int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM machines WHERE project_id='project'`).Scan(&machines); e != nil {
		t.Fatal(e)
	}
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM machine_reservations WHERE project_id='project' AND released_at IS NULL`).Scan(&reservations); e != nil {
		t.Fatal(e)
	}
	if want := 1 + 2 + len(keys); machines != want || reservations != want {
		t.Fatal("machines/reservations after outage", machines, reservations, want)
	}
	if proxy.Accepted() < 2 {
		t.Fatal("proxy was not exercised")
	}
}

// A node keeps the command and its first running report across separate
// database failures. Exercise both retries through the original CP pool.
// The direct connection sees committed state even while the proxy is down.
func TestDatabaseOutagePendingAckAndReportReplay(t *testing.T) {
	for name, mode := range map[string]faultnet.Mode{"refuse": faultnet.Refuse, "blackhole": faultnet.Blackhole} {
		t.Run(name, func(t *testing.T) {
			direct, db, ctx, policy := admissionFixture(t)
			if err := direct.ConfigureCapacity(ctx, "admin", "node-a", Capacity{VCPUs: 4, MemoryMiB: 4096, DiskMiB: 4096}); err != nil {
				t.Fatal(err)
			}
			template := admissionTemplate(t, direct, ctx, policy, TemplateSpec{
				Name: "persistent", Pool: "lab", ArtifactPolicyID: policy, VCPUs: 1,
				MemoryMiB: 256, OverheadMiB: 512, DiskMiB: 256, SnapshotMiB: 512,
			})
			cert := deliveryCert(t, db, ctx, "node-a")
			m, _, err := direct.Create(ctx, "operator", "project", "outage-report", template.ID)
			if err != nil {
				t.Fatal(err)
			}
			pool, proxy := proxiedDB(t, ctx, db)
			// Each failed call must reach the fault, not a stale idle socket.
			pool.SetMaxIdleConns(0)
			s := NewStore(pool)
			c, err := s.NextCommand(ctx, cert)
			if err != nil || c == nil || !c.Valid() || c.OperationID != m.OperationID {
				t.Fatal("command before outage", err)
			}
			hash := c.SHA256()
			check := func(wantACKs, wantReports int, wantMachine, wantOperation string) {
				t.Helper()
				var acks, reports, held, revision int
				var machine, operation string
				err := db.QueryRowContext(ctx, `SELECT
					(SELECT count(*) FROM machine_command_receipts WHERE operation_id=o.id),
					(SELECT count(*) FROM machine_runtime_observations WHERE operation_id=o.id),
					(SELECT count(*) FROM machine_reservations WHERE machine_id=m.id
					 AND released_at IS NULL AND compute_released_at IS NULL AND disk_released_at IS NULL),
					m.observed_revision,m.observed_state,o.status
					FROM machines m JOIN operations o ON o.id=m.current_operation_id
					WHERE m.id=$1 AND o.id=$2`, m.ID, c.OperationID).Scan(&acks, &reports, &held, &revision, &machine, &operation)
				if err != nil {
					t.Fatal(err)
				}
				if acks != wantACKs || reports != wantReports || held != 1 || revision != wantReports || machine != wantMachine || operation != wantOperation {
					t.Fatalf("acks=%d reports=%d held=%d revision=%d machine=%s operation=%s", acks, reports, held, revision, machine, operation)
				}
			}

			proxy.Set(mode)
			before := proxy.Accepted()
			call, cancel := context.WithTimeout(ctx, 3*time.Second)
			ack, err := s.AckCommand(call, cert, c.OperationID, hash)
			cancel()
			if err == nil || typedDomainError(err) || ack != (CommandReceipt{}) || proxy.Accepted() == before {
				t.Fatal("ACK during outage", ack, err)
			}
			check(0, 0, "pending", "pending")
			proxy.Set(faultnet.Forward)
			next, err := s.NextCommand(ctx, cert)
			if err != nil || next == nil || next.SHA256() != hash {
				t.Fatal("command changed before ACK retry", err)
			}
			ack, err = s.AckCommand(ctx, cert, c.OperationID, hash)
			if err != nil || ack.OperationID != c.OperationID || ack.AssignmentID != c.AssignmentID || ack.CommandSHA256 != hash || ack.Scope != "assignment_received" || ack.Executed {
				t.Fatal("ACK retry", ack, err)
			}
			if again, err := s.AckCommand(ctx, cert, c.OperationID, hash); err != nil || again != ack {
				t.Fatal("ACK replay changed", again, err)
			}
			check(1, 0, "pending", "pending")

			report := runtimeReport(*c, "running", true)
			proxy.Set(mode)
			before = proxy.Accepted()
			call, cancel = context.WithTimeout(ctx, 3*time.Second)
			receipt, replay, err := s.ObserveRuntime(call, cert, report)
			cancel()
			if err == nil || typedDomainError(err) || replay || receipt != (ObservationReceipt{}) || proxy.Accepted() == before {
				t.Fatal("report during outage", receipt, replay, err)
			}
			check(1, 0, "pending", "pending")
			proxy.Set(faultnet.Forward)
			if next, err := s.NextCommand(ctx, cert); err != nil || next != nil {
				t.Fatal("acknowledged command redelivered before report retry", err)
			}
			receipt, replay, err = s.ObserveRuntime(ctx, cert, report)
			if err != nil || replay || !receipt.Applied || !receipt.ReservationsHeld || receipt.ObservedState != "running" || receipt.ReportKey != report.ReportKey || receipt.CommandSHA != hash {
				t.Fatal("report retry", receipt, replay, err)
			}
			check(1, 1, "running", "succeeded")
			if again, replay, err := s.ObserveRuntime(ctx, cert, report); err != nil || !replay || again != receipt {
				t.Fatal("report replay changed", again, replay, err)
			}
			check(1, 1, "running", "succeeded")
		})
	}
}
