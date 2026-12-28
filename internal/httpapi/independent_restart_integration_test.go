//go:build integration

package httpapi

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"regexp"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
)

const independentChild = "SHAPEBOX_TEST_INDEPENDENT_HTTP_CHILD"

type independentFixture struct {
	DSN, Schema string
	DropCreate  bool
}

func independentSchema(t *testing.T, ctx context.Context, db *sql.DB) string {
	t.Helper()
	var schema string
	const query = `SELECT current_schema() WHERE current_database()='shapebox_test'
		AND current_schema()=current_setting('search_path')
		AND current_schema()=current_setting('application_name')`
	if db.QueryRowContext(ctx, query).Scan(&schema) != nil || !regexp.MustCompile(`^http_test_[0-9a-f]{24}$`).MatchString(schema) {
		t.Fatal("expected isolated HTTP fixture schema")
	}
	return schema
}

// Each callback gets a new process. Wait for its pool and HTTP listener
// to close before a replacement starts or the fixture drops its schema.
func withIndependentServer(t *testing.T, f *eventFixture, run func(address string)) {
	t.Helper()
	withIndependentTransport(t, f, false, run)
}

func withIndependentTransport(t *testing.T, f *eventFixture, dropCreate bool, run func(address string)) {
	t.Helper()
	input := independentFixture{os.Getenv("SHAPEBOX_TEST_DATABASE_URL"), independentSchema(t, f.ctx, f.db), dropCreate}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal("cannot locate HTTP test binary")
	}
	cmd := exec.CommandContext(f.ctx, binary, "-test.run=^TestIndependentHTTPChild$")
	cmd.Env = []string{independentChild + "=1", "GORACE=atexit_sleep_ms=0"}
	if os.Getenv("GITHUB_ACTIONS") == "true" {
		cmd.Env = append(cmd.Env, "GITHUB_ACTIONS=true")
	}
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal("cannot create child input")
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		in.Close()
		t.Fatal("cannot create readiness pipe")
	}
	if cmd.Start() != nil {
		t.Fatal("cannot start independent HTTP process")
	}
	defer func() {
		in.Close()
		if cmd.Wait() != nil {
			t.Error("independent HTTP process failed")
		}
	}()
	if json.NewEncoder(in).Encode(input) != nil {
		t.Fatal("cannot configure independent HTTP process")
	}
	addr, err := bufio.NewReader(io.LimitReader(out, 64)).ReadString('\n')
	if err != nil || !regexp.MustCompile(`^127\.0\.0\.1:[0-9]{1,5}\n$`).MatchString(addr) {
		t.Fatal("independent HTTP process did not become ready")
	}
	run("http://" + addr[:len(addr)-1])
}

func TestIndependentHTTPChild(t *testing.T) {
	if os.Getenv(independentChild) != "1" {
		t.Skip("only run by withIndependentServer")
	}
	decoder := json.NewDecoder(os.Stdin)
	var input independentFixture
	if decoder.Decode(&input) != nil || input.DSN == "" || !regexp.MustCompile(`^http_test_[0-9a-f]{24}$`).MatchString(input.Schema) {
		t.Fatal("invalid HTTP fixture")
	}
	cfg, err := pgx.ParseConfig(input.DSN)
	if err != nil || cfg.Database != "shapebox_test" {
		t.Fatal("invalid test database")
	}
	allowed := func(host string, port uint16) bool {
		return host == "127.0.0.1" || host == "::1" ||
			(host == "postgres" && port == 5432 && cfg.User == "postgres" && os.Getenv("GITHUB_ACTIONS") == "true")
	}
	if !allowed(cfg.Host, cfg.Port) {
		t.Fatal("unexpected test database host")
	}
	for _, fallback := range cfg.Fallbacks {
		if !allowed(fallback.Host, fallback.Port) {
			t.Fatal("unexpected test database fallback")
		}
	}
	cfg.RuntimeParams["search_path"] = input.Schema
	cfg.RuntimeParams["application_name"] = input.Schema
	db := stdlib.OpenDB(*cfg)
	defer db.Close()
	if independentSchema(t, t.Context(), db) != input.Schema {
		t.Fatal("child connected to a different schema")
	}
	server := httptest.NewUnstartedServer(nil)
	addr := server.Listener.Addr().String()
	if !server.Listener.Addr().(*net.TCPAddr).IP.IsLoopback() {
		server.Listener.Close()
		t.Fatal("expected loopback listener")
	}
	handler, err := New(auth.NewService(db), config.Config{
		Listen: addr, ExternalOrigin: "http://" + addr, DatabaseURLFile: "/test/database", DevLoopback: true,
	})
	if err != nil {
		server.Listener.Close()
		t.Fatal("cannot initialize HTTP handler")
	}
	server.Config.Handler = handler
	if input.DropCreate {
		var drops atomic.Int32
		// Registered before server.Close so all handlers have returned.
		defer func() {
			if drops.Load() != 1 {
				t.Error("expected exactly one deliberate disconnect")
			}
		}()
		// Hold the entire response until the real handler has returned.
		// Abort only the successful create before net/http writes headers.
		server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.URL.Path != "/v1/admin/projects" {
				handler.ServeHTTP(w, r)
				return
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, r)
			if rec.Code != http.StatusOK || rec.Body.Len() == 0 {
				t.Error("expected successful project creation before disconnect")
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			drops.Add(1)
			panic(http.ErrAbortHandler)
		})
	}
	server.Start()
	defer server.Close()
	if _, err := fmt.Fprintln(os.Stdout, addr); err != nil || decoder.Decode(&input) != io.EOF {
		t.Fatal("invalid parent handshake")
	}
}
