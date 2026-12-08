package httpapi

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	_ "github.com/jackc/pgx/v5/stdlib"
)

func closedPort(t *testing.T) string {
	t.Helper()
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	addr := l.Addr().String()
	l.Close()
	return addr
}

func TestReadyzFailsClosedWhileDatabaseUnreachable(t *testing.T) {
	db, e := sql.Open("pgx", "postgres://ready:unused@"+closedPort(t)+"/ready?sslmode=disable&connect_timeout=1")
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	cfg := config.Config{Listen: "127.0.0.1:8080", ExternalOrigin: "http://127.0.0.1:8080", DatabaseURLFile: "/unused", DevLoopback: true}
	h, e := New(auth.NewService(db), cfg)
	if e != nil {
		t.Fatal(e)
	}
	for path, want := range map[string]int{"/healthz": 200, "/readyz": 503} {
		r := httptest.NewRequest("GET", path, nil)
		r.Host = "127.0.0.1:8080"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatal(path, w.Code, w.Body.String())
		}
		if path == "/readyz" && !strings.Contains(w.Body.String(), "database_unavailable") {
			t.Fatal("readiness body", w.Body.String())
		}
	}
}

func TestReadinessCacheIsBoundedAndSingleFlight(t *testing.T) {
	var calls atomic.Int32
	var failing atomic.Bool
	probe := func(ctx context.Context) error {
		calls.Add(1)
		time.Sleep(20 * time.Millisecond)
		if failing.Load() {
			return errors.New("down")
		}
		return nil
	}
	s := &readinessState{}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); s.check(context.Background(), probe) }()
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatal("concurrent probes reached the database", calls.Load())
	}
	failing.Store(true)
	if !s.check(context.Background(), probe) {
		t.Fatal("cached readiness within TTL")
	}
	s.checked = time.Now().Add(-readinessCacheTTL)
	if s.check(context.Background(), probe) {
		t.Fatal("stale readiness served after TTL")
	}
	// A clock step backwards must not pin a cached answer.
	s.checked = time.Now().Add(time.Hour)
	failing.Store(false)
	if !s.check(context.Background(), probe) || calls.Load() != 3 {
		t.Fatal("future-dated cache entry trusted", calls.Load())
	}
}

func TestReadinessIgnoresTriggeringClientCancellation(t *testing.T) {
	probe := func(ctx context.Context) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if _, ok := ctx.Deadline(); !ok {
			return errors.New("probe without timeout")
		}
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := &readinessState{}
	if !s.check(ctx, probe) {
		t.Fatal("a disconnected caller cached a false not-ready result")
	}
}
