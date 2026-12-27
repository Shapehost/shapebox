//go:build integration

package httpapi

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
)

// Test only the browser transport. The dashboard's inventory polling and
// terminal read pump could otherwise trigger a close before the idle recheck.
func TestA2GatewayBrowser(t *testing.T) {
	if os.Getenv("SHAPEBOX_A2_BROWSER") != "1" {
		t.Skip("requires the hosted Chromium fixture")
	}
	db, err := pgx.ParseConfig(os.Getenv("SHAPEBOX_TEST_DATABASE_URL"))
	if err != nil || !oidcBrowserDatabaseAllowed(db) {
		t.Fatal("isolated loopback database required")
	}
	t.Run("terminal", func(t *testing.T) {
		f, machine, ctx, exchanges, _ := terminalGatewayFixture(t)
		var before int64
		idleBrowserRemoval(t, ctx, f, machine, "terminal", "operator", func() { before = exchanges.Load() })
		if before < 2 || exchanges.Load() != before {
			t.Fatal("unexpected terminal dispatch during removal")
		}
	})
	t.Run("desktop", func(t *testing.T) {
		f, machine, _ := terminalRunningFixture(t)
		ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
		defer cancel()
		desktopGatewayFixture(t, f, ctx)
		idleBrowserRemoval(t, ctx, f, machine, "desktop", "viewer", func() {})
	})
}

func idleBrowserRemoval(t *testing.T, ctx context.Context, f *eventFixture, machine, surface, role string, ready func()) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	token, _ := gatewayMember(t, f, f.project, role)
	member, err := f.service.Authenticate(ctx, token)
	must(err)
	admin, err := f.service.Authenticate(ctx, f.token)
	must(err)
	if member.User.PlatformAdmin || member.User.ID == admin.User.ID {
		t.Fatal("expected separate ordinary user")
	}
	server := httptest.NewUnstartedServer(nil)
	defer server.Close()
	addr := server.Listener.Addr().String()
	origin := "https://" + addr
	cfg := config.Config{Listen: addr, ExternalOrigin: origin, DatabaseURLFile: "/unused", TLSCertFile: "/unused", TLSKeyFile: "/unused"}
	api, err := NewWithTerminalRelay(f.service, cfg, nil, f.handler.machines, f.handler.terminalBroker, ctx)
	must(err)
	if surface == "desktop" {
		must(EnableDesktopRelay(api, f.handler.desktopBroker, ctx))
	}
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html")
			w.Write([]byte("<!doctype html><title>A2 idle transport</title><div id=screen></div>"))
			return
		}
		api.ServeHTTP(w, r)
	})
	server.StartTLS()
	pin := sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo)

	// A line protocol keeps the administrator session in Go. No control
	// endpoint, browser profile or process argument receives that session.
	run, stop := context.WithCancel(ctx)
	cmd := exec.CommandContext(run, "node", "../../scripts/ci/a2-gateway-browser.mjs")
	for _, key := range []string{"PATH", "HOME", "TMPDIR", "PLAYWRIGHT_BROWSERS_PATH", "SHAPEBOX_PLAYWRIGHT_MODULE"} {
		if value, ok := os.LookupEnv(key); ok {
			cmd.Env = append(cmd.Env, key+"="+value)
		}
	}
	defer stop()
	stdin, err := cmd.StdinPipe()
	must(err)
	stdout, err := cmd.StdoutPipe()
	must(err)
	must(cmd.Start())
	defer func() {
		stop()
		if cmd.ProcessState == nil {
			cmd.Wait()
		}
	}()
	send := json.NewEncoder(stdin)
	lines := bufio.NewScanner(stdout)
	expect := func(stage string) int64 {
		t.Helper()
		var result struct {
			Stage    string
			ClosedMS int64
		}
		if !lines.Scan() || json.Unmarshal(lines.Bytes(), &result) != nil || result.Stage != stage {
			t.Fatal("missing Chromium observation", stage, "last stage", result.Stage)
		}
		return result.ClosedMS
	}
	must(send.Encode(map[string]any{
		"origin": origin, "pin": base64.StdEncoding.EncodeToString(pin[:]), "token": token,
		"user": member.User.ID, "project": f.project, "machine": machine, "surface": surface, "role": role,
	}))
	expect("ready")
	ready()

	checkRole := func(check context.Context, expected string) {
		t.Helper()
		inventory, err := f.service.AdminInventory(check, f.token, "members", f.project)
		must(err)
		found := "absent"
		for _, entry := range inventory.Entries {
			if entry.ID == member.User.ID {
				if entry.Disabled || entry.PlatformAdmin || found != "absent" {
					t.Fatal("invalid ordinary member")
				}
				found = entry.Role
			}
		}
		if inventory.Truncated || found != expected {
			t.Fatal("unexpected project membership")
		}
	}
	checkRole(ctx, role)
	// Do not retry a write under a new key after an uncertain commit.
	// Resolve only an existing matching operation in this disposable DB.
	change := func(check context.Context, action, desired, previous, key string) auth.ProvisionReceipt {
		t.Helper()
		spec := auth.ProvisionSpec{ProjectID: f.project, UserID: member.User.ID, Role: desired, ExpectedRole: auth.ExpectedRole(previous)}
		receipt, err := f.service.Provision(check, f.token, key, action, spec, "")
		if err != nil {
			reconcile, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			body, e := json.Marshal(spec)
			must(e)
			hash := sha256.Sum256(body)
			var stored []byte
			must(f.db.QueryRowContext(reconcile, "SELECT observed_state FROM operations WHERE project_id=$1 AND action=$2 AND idempotency_key=$3 AND request_sha256=$4 AND status='succeeded'",
				"admin:"+admin.User.ID, "admin."+action, key, hash[:]).Scan(&stored))
			must(json.Unmarshal(stored, &receipt))
		}
		return receipt
	}
	removeKey, restoreKey := authzHex(t), authzHex(t)
	attempted, restoring := false, false
	restore := func() {
		if !attempted || restoring {
			return
		}
		restoring = true
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		// Even if the first receipt lookup failed, only restore a
		// removal committed under this coordinator's exact request.
		body, err := json.Marshal(auth.ProvisionSpec{ProjectID: f.project, UserID: member.User.ID, ExpectedRole: auth.ExpectedRole(role)})
		must(err)
		digest := sha256.Sum256(body)
		var committed bool
		must(f.db.QueryRowContext(cleanup, "SELECT EXISTS(SELECT 1 FROM operations WHERE project_id=$1 AND action='admin.member.remove' AND idempotency_key=$2 AND request_sha256=$3 AND status='succeeded')", "admin:"+admin.User.ID, removeKey, digest[:]).Scan(&committed))
		if !committed {
			checkRole(cleanup, role)
			t.Fatal("no matching membership removal")
		}
		checkRole(cleanup, "absent")
		receipt := change(cleanup, "member.set", role, "absent", restoreKey)
		if receipt.Action != "member.set" || receipt.Role != role || receipt.ProjectID != f.project || receipt.UserID != member.User.ID {
			t.Fatal("invalid restoration receipt")
		}
		checkRole(cleanup, role)
		projects, err := f.service.Projects(cleanup, token)
		must(err)
		if len(projects) != 1 || projects[0].ID != f.project || projects[0].Role != role {
			t.Fatal("restoration not visible to original user")
		}
	}
	defer restore()

	var dbTime time.Time
	start := time.Now()
	must(f.db.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&dbTime))
	bound := max(dbTime.Sub(start), time.Since(start)-dbTime.Sub(start)).Milliseconds() + 2
	if bound > 1000 {
		t.Fatal("unbounded database clock difference")
	}
	invoked := time.Now().UnixMilli()
	attempted = true
	receipt := change(ctx, "member.remove", "", role, removeKey)
	issued := receipt.CreatedAt.UnixMilli()
	if receipt.Action != "member.remove" || receipt.UserID != member.User.ID || receipt.ProjectID != f.project ||
		issued < invoked-bound || issued > time.Now().UnixMilli()+bound {
		t.Fatal("invalid removal receipt")
	}
	checkRole(ctx, "absent")
	must(send.Encode("removed"))
	closed := expect("denied")
	if closed-invoked > 10000 || closed < invoked || closed < issued-bound || closed > time.Now().UnixMilli() {
		t.Fatal("close not correlated with membership removal")
	}
	restore()
	must(send.Encode("restored"))
	must(stdin.Close())
	expect("verified")
	must(cmd.Wait())
	t.Logf("idle 4401 unauthorized, ticket 403, role restored; invocation to close %d ms, receipt to close %+d ms, clock bound %d ms", closed-invoked, closed-issued, bound)
}
