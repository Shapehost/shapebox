//go:build integration

package httpapi

import (
	"database/sql"
	"net"
	"net/http/httptest"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/faultnet"
)

// M7-02 database outage drill: /readyz tracks the real database through an
// outage and recovery while /healthz keeps reporting process liveness.
func TestReadyzTracksDatabaseOutageAndRecovery(t *testing.T) {
	dsn := os.Getenv("AGENTS_CLOUD_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("disposable PostgreSQL required")
	}
	cfg, e := pgx.ParseConfig(dsn)
	if e != nil {
		t.Fatal("invalid database configuration")
	}
	proxy, e := faultnet.Listen(net.JoinHostPort(cfg.Host, strconv.Itoa(int(cfg.Port))))
	if e != nil {
		t.Fatal(e)
	}
	defer proxy.Close()
	host, port, _ := net.SplitHostPort(proxy.Addr())
	n, _ := strconv.Atoi(port)
	cfg.Host, cfg.Port, cfg.Fallbacks, cfg.ConnectTimeout = host, uint16(n), nil, time.Second
	var db *sql.DB = stdlib.OpenDB(*cfg)
	defer db.Close()
	h, e := New(auth.NewService(db), config.Config{Listen: "127.0.0.1:8080", ExternalOrigin: "http://127.0.0.1:8080", DatabaseURLFile: "/unused", DevLoopback: true})
	if e != nil {
		t.Fatal(e)
	}
	status := func(path string) int {
		r := httptest.NewRequest("GET", path, nil)
		r.Host = "127.0.0.1:8080"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if status("/readyz") != 200 {
		t.Fatal("ready before outage")
	}
	for _, mode := range []faultnet.Mode{faultnet.Refuse, faultnet.Blackhole} {
		proxy.Set(mode)
		time.Sleep(readinessCacheTTL + 50*time.Millisecond)
		start := time.Now()
		if got := status("/readyz"); got != 503 {
			t.Fatal("ready during outage", mode, got)
		}
		if time.Since(start) > readinessTimeout+time.Second {
			t.Fatal("readiness probe exceeded its bound", mode, time.Since(start))
		}
		if status("/healthz") != 200 {
			t.Fatal("liveness tied to database", mode)
		}
		proxy.Set(faultnet.Forward)
		time.Sleep(readinessCacheTTL + 50*time.Millisecond)
		if got := status("/readyz"); got != 200 {
			t.Fatal("ready after recovery", mode, got)
		}
	}
}
