//go:build integration

package httpapi

import (
	"database/sql"
	"encoding/json"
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
	dsn := os.Getenv("SHAPEBOX_TEST_DATABASE_URL")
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

// An anonymous session response cannot establish database writability for
// the Compose driver waiting before bootstrap and again after recreation.
func TestComposeReadinessBeforeLogin(t *testing.T) {
	dsn := os.Getenv("SHAPEBOX_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	base, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid database configuration")
	}
	for _, tc := range []struct {
		readOnly   string
		code       int
		key, value string
	}{
		{"on", 503, "error", "database_unavailable"},
		{"off", 200, "status", "ready"},
	} {
		t.Run("read_only_"+tc.readOnly, func(t *testing.T) {
			cfg := base.Copy()
			cfg.RuntimeParams["default_transaction_read_only"] = tc.readOnly
			db := stdlib.OpenDB(*cfg)
			defer db.Close()
			if err := db.PingContext(t.Context()); err != nil {
				t.Fatal(err)
			}
			h, err := New(auth.NewService(db), config.Config{Listen: "127.0.0.1:8080", ExternalOrigin: "http://127.0.0.1:8080", DatabaseURLFile: "/unused", DevLoopback: true})
			if err != nil {
				t.Fatal(err)
			}
			get := func(path string) *httptest.ResponseRecorder {
				req := httptest.NewRequest("GET", "http://127.0.0.1:8080"+path, nil)
				w := httptest.NewRecorder()
				h.ServeHTTP(w, req)
				return w
			}
			if code := get("/v1/session").Code; code != 401 {
				t.Fatalf("anonymous session returned %d", code)
			}
			w := get("/readyz")
			var body map[string]string
			if w.Code != tc.code || json.Unmarshal(w.Body.Bytes(), &body) != nil || len(body) != 1 || body[tc.key] != tc.value {
				t.Fatalf("readiness returned %d %q", w.Code, w.Body)
			}
		})
	}
}
