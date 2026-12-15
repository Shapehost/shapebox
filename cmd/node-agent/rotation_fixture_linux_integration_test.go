//go:build integration && linux

package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/httpapi"
	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/migrations"
)

// Re-exec the compiled agent in a separate process. Enter the production
// command before the test runner parses flags or installs any test hooks.
const rotationAgentChild = "--test-rotation-agent"

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == rotationAgentChild {
		os.Args = append(os.Args[:1], os.Args[2:]...)
		main()
		return
	}
	os.Exit(m.Run())
}

type rotationAgentFixture struct {
	ctx        context.Context
	db         *sql.DB
	nodes      *enrollment.Store
	adminID    string
	cfg        nodeclient.Config
	configPath string
}

// The caller starts and waits for each child, including after SIGKILL.
// Only paths cross the process boundary. Never inherit a DSN or proxy.
func (f *rotationAgentFixture) command(t *testing.T, verb string, args ...string) *exec.Cmd {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	argv := []string{rotationAgentChild, verb, "--config", f.configPath}
	cmd := exec.CommandContext(f.ctx, executable, append(argv, args...)...)
	cmd.Env = []string{}
	cmd.Dir = filepath.Dir(f.configPath)
	return cmd
}

func rotationDatabase(t *testing.T, ctx context.Context) *sql.DB {
	t.Helper()
	dsn := os.Getenv("SHAPEBOX_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("isolated PostgreSQL required")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid test database configuration")
	}
	admin := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { admin.Close() })
	var id [12]byte
	rand.Read(id[:])
	schema := "rotation_test_" + hex.EncodeToString(id[:])
	if _, err := admin.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	cfg = cfg.Copy()
	cfg.RuntimeParams["search_path"] = schema
	db := stdlib.OpenDB(*cfg)
	t.Cleanup(func() {
		db.Close()
		clean, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := admin.ExecContext(clean, "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Error(err)
		}
	})
	if err := migrations.Apply(ctx, db); err != nil {
		t.Fatal(err)
	}
	return db
}

func newRotationAgent(t *testing.T, wrap func(http.Handler) http.Handler) *rotationAgentFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	t.Cleanup(cancel)
	db := rotationDatabase(t, ctx)
	service := auth.NewService(db)
	token, err := auth.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := service.IssueBootstrap(ctx, token, time.Minute); err != nil {
		t.Fatal(err)
	}
	admin, err := service.RedeemBootstrap(ctx, token, "rotation@example.test", "local rotation fixture password", "Rotation test")
	if err != nil {
		t.Fatal(err)
	}
	ca, key, err := nodepki.GenerateCA()
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := nodepki.LoadIssuer(ca, key)
	if err != nil {
		t.Fatal(err)
	}
	nodes := enrollment.NewStore(db, issuer)
	ticket, err := nodes.Issue(ctx, admin.User.ID, "lab", "rotation", 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(nil)
	t.Cleanup(server.Close)
	addr := server.Listener.Addr().String()
	api, err := httpapi.New(service, config.Config{
		Listen: addr, ExternalOrigin: "https://" + addr,
		DatabaseURLFile: "/unused", TLSCertFile: "/unused", TLSKeyFile: "/unused",
	}, nodes)
	if err != nil {
		t.Fatal(err)
	}
	if wrap != nil {
		api = wrap(api)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		t.Fatal("missing node CA")
	}
	server.Config.Handler = api
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientCAs: roots, ClientAuth: tls.VerifyClientCertIfGiven}
	server.StartTLS()

	dir := t.TempDir()
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	cfg := nodeclient.Config{
		ServerURL:      server.URL,
		ServerCAFile:   write("server.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})),
		NodeCAFile:     write("node.pem", ca),
		TicketFile:     write("ticket", []byte(ticket.Token)),
		StateDirectory: filepath.Join(dir, "state"),
		ExpectedNodeID: ticket.ReservedNodeID,
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return &rotationAgentFixture{ctx: ctx, db: db, nodes: nodes, adminID: admin.User.ID, cfg: cfg, configPath: write("node.json", raw)}
}
