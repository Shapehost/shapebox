//go:build integration

package httpapi

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
)

// Both tests create fresh local HTTP fixtures. The operator cannot select a
// target, a profile or an existing installation.
func requireA2Database(t *testing.T) {
	t.Helper()
	db, err := pgx.ParseConfig(os.Getenv("SHAPEBOX_TEST_DATABASE_URL"))
	if err != nil || !oidcBrowserDatabaseAllowed(db) {
		t.Fatal("isolated loopback database required")
	}
}

type a2BrowserMode int

const (
	a2Idle a2BrowserMode = iota
	a2Dashboard
	a2Interrupted
)

// A real dashboard issues terminal reads and polls inventory. Keep its
// results separate from the idle gateway timing checks.
func TestA2DashboardBrowser(t *testing.T) {
	if os.Getenv("SHAPEBOX_A2_DASHBOARD_BROWSER") != "1" {
		t.Skip("requires disposable loopback PostgreSQL, Chromium and the adjacent test CLI")
	}
	requireA2Database(t)
	for _, tc := range []struct {
		name string
		mode a2BrowserMode
	}{{"terminal", a2Dashboard}, {"interrupted", a2Interrupted}} {
		t.Run(tc.name, func(t *testing.T) {
			f, machine, ctx, _, _ := terminalGatewayFixture(t)
			a2BrowserRemoval(t, ctx, f, machine, "terminal", "operator", tc.mode, nil)
		})
	}
	t.Run("desktop", func(t *testing.T) {
		f, machine, _ := terminalRunningFixture(t)
		ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
		defer cancel()
		desktopGatewayFixture(t, f, ctx)
		a2BrowserRemoval(t, ctx, f, machine, "desktop", "viewer", a2Dashboard, nil)
	})
}

// Test only the browser transport. The dashboard's inventory polling and
// terminal read pump could otherwise trigger a close before the idle recheck.
func TestA2GatewayBrowser(t *testing.T) {
	if os.Getenv("SHAPEBOX_A2_BROWSER") != "1" {
		t.Skip("requires the hosted Chromium fixture")
	}
	requireA2Database(t)
	t.Run("terminal", func(t *testing.T) {
		f, machine, ctx, exchanges, _ := terminalGatewayFixture(t)
		var before int64
		a2BrowserRemoval(t, ctx, f, machine, "terminal", "operator", a2Idle, func() { before = exchanges.Load() })
		if before < 2 || exchanges.Load() != before {
			t.Fatal("unexpected terminal dispatch during removal")
		}
	})
	t.Run("desktop", func(t *testing.T) {
		f, machine, _ := terminalRunningFixture(t)
		ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
		defer cancel()
		desktopGatewayFixture(t, f, ctx)
		a2BrowserRemoval(t, ctx, f, machine, "desktop", "viewer", a2Idle, func() {})
	})
}

func a2BrowserRemoval(t *testing.T, ctx context.Context, f *eventFixture, machine, surface, role string, mode a2BrowserMode, ready func()) {
	t.Helper()
	if (mode != a2Idle && mode != a2Dashboard && mode != a2Interrupted) ||
		!(surface == "terminal" && role == "operator" || surface == "desktop" && role == "viewer") {
		t.Fatal("unexpected A2 fixture")
	}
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
	if !admin.User.PlatformAdmin || member.User.PlatformAdmin || member.User.ID == admin.User.ID {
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
		if mode == a2Idle && r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html")
			w.Write([]byte("<!doctype html><title>A2 idle transport</title><div id=screen></div>"))
			return
		}
		api.ServeHTTP(w, r)
	})
	server.StartTLS()
	pin := sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo)

	// Separate CLI profile for the disposable bootstrap administrator.
	// Never pass this profile, its login or the database URL to Node.
	exe, err := os.Executable()
	must(err)
	private, err := filepath.EvalSymlinks(t.TempDir())
	must(err)
	ca := filepath.Join(private, "server.pem")
	state := filepath.Join(private, "admin")
	must(os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600))
	cli := func(parent context.Context, action string, input []byte, args ...string) ([]byte, error) {
		step, cancel := context.WithTimeout(parent, 8*time.Second)
		defer cancel()
		flags := []string{"user", action, "--origin", origin, "--state-dir", state, "--ca-file", ca}
		command := exec.CommandContext(step, filepath.Join(filepath.Dir(exe), "shapebox"), append(flags, args...)...)
		command.Env = []string{"HOME=" + private}
		command.Stdin = bytes.NewReader(input)
		return command.Output()
	}
	_, err = cli(ctx, "login", []byte("long HTTP events password"), "--email", "events-http@example.test", "--password-stdin")
	must(err)

	// A line protocol keeps administrator operations outside the browser. No control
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
	clockBound := func() int64 {
		var dbTime time.Time
		start := time.Now()
		must(f.db.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&dbTime))
		bound := max(dbTime.Sub(start), time.Since(start)-dbTime.Sub(start)).Milliseconds() + 2
		if bound > 1000 {
			t.Fatal("unbounded database clock difference")
		}
		return bound
	}
	input := map[string]any{
		"origin": origin, "pin": base64.StdEncoding.EncodeToString(pin[:]), "token": token,
		"user": member.User.ID, "project": f.project, "machine": machine, "surface": surface, "role": role,
	}
	if mode != a2Idle {
		rows, err := f.handler.machines.List(ctx, member.User.ID, f.project)
		must(err)
		if len(rows) != 1 || rows[0].ID != machine || rows[0].ProjectID != f.project || rows[0].Generation <= 0 ||
			!rows[0].RuntimeCurrent || rows[0].DesiredState != "running" || rows[0].ObservedState != "running" {
			t.Fatal("expected a single current dashboard machine")
		}
		input["dashboard"] = map[string]any{"generation": rows[0].Generation, "receipt_id": authzHex(t), "clock_error_ms": clockBound()}
	}
	must(send.Encode(input))
	expect("ready")
	if mode == a2Idle {
		ready()
	}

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
	// Resolve an uncertain response by the exact key the CLI persisted
	// before submission. Never infer a successful removal from absence alone.
	committed := func(check context.Context, action, name string, spec auth.ProvisionSpec) auth.ProvisionReceipt {
		t.Helper()
		var request struct {
			Key    string
			Origin string
			UserID string `json:"user_id"`
			Action string
			Target string
			Spec   json.RawMessage
		}
		record, err := os.ReadFile(filepath.Join(state, "request-operator-"+name+".json"))
		must(err)
		must(json.Unmarshal(record, &request))
		target := "/v1/admin/projects/" + f.project + "/members/" + member.User.ID
		if action == "member.remove" {
			target += "/remove"
		}
		input, err := json.Marshal(spec)
		must(err)
		if request.Origin != origin || request.UserID != admin.User.ID || request.Target != target || request.Action != "provision."+action || !bytes.Equal(request.Spec, input) || len(request.Key) != 32 {
			t.Fatal("wrong retained CLI request")
		}
		spec.ProjectID, spec.UserID = f.project, member.User.ID
		body, err := json.Marshal(spec)
		must(err)
		digest := sha256.Sum256(body)
		var stored []byte
		must(f.db.QueryRowContext(check, "SELECT observed_state FROM operations WHERE project_id=$1 AND action=$2 AND idempotency_key=$3 AND request_sha256=$4 AND status='succeeded'", "admin:"+admin.User.ID, "admin."+action, request.Key, digest[:]).Scan(&stored))
		var result auth.ProvisionReceipt
		must(json.Unmarshal(stored, &result))
		if result.Action != action || result.ProjectID != f.project || result.UserID != member.User.ID || result.Role != spec.Role || len(result.ID) != 32 {
			t.Fatal("unexpected committed membership receipt")
		}
		return result
	}
	change := func(check context.Context, action, name string, spec auth.ProvisionSpec) auth.ProvisionReceipt {
		t.Helper()
		input, err := json.Marshal(spec)
		must(err)
		out, err := cli(check, strings.Replace(action, ".", "-", 1), input, "--request", name, "--project", f.project, "--user", member.User.ID, "--spec-stdin")
		readback, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		result := committed(readback, action, name, spec)
		var receipt auth.ProvisionReceipt
		if err != nil || json.Unmarshal(out, &receipt) != nil || receipt != result {
			t.Error("membership CLI response missing or inconsistent with commit")
		}
		return result
	}
	removeName, restoreName := authzHex(t), authzHex(t)
	removal := auth.ProvisionSpec{ExpectedRole: auth.ExpectedRole(role)}
	attempted, restoring := false, false
	restore := func() {
		if !attempted || restoring {
			return
		}
		restoring = true
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		committed(cleanup, "member.remove", removeName, removal)
		checkRole(cleanup, "absent")
		receipt := change(cleanup, "member.set", restoreName, auth.ProvisionSpec{Role: role, ExpectedRole: "absent"})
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
	if mode == a2Interrupted {
		// Independently check the failure path, including a forgotten defer.
		// Register this before restore so it runs after restoration.
		defer func() {
			check, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if !attempted || !restoring {
				t.Fatal("interrupted observation did not restore membership")
			}
			checkRole(check, role)
			if !t.Failed() {
				t.Log("Withheld removal receipt rejected, original role restored")
			}
		}()
	}
	defer restore()

	bound := clockBound()
	invoked := time.Now().UnixMilli()
	attempted = true
	receipt := change(ctx, "member.remove", removeName, removal)
	issued := receipt.CreatedAt.UnixMilli()
	if receipt.Action != "member.remove" || receipt.UserID != member.User.ID || receipt.ProjectID != f.project ||
		issued < invoked-bound || issued > time.Now().UnixMilli()+bound {
		t.Fatal("invalid removal receipt")
	}
	checkRole(ctx, "absent")
	switch mode {
	case a2Idle:
		must(send.Encode("removed"))
	case a2Dashboard:
		// The observer receives only the ordinary target's removal receipt.
		must(send.Encode(receipt))
	case a2Interrupted:
		// Withhold the receipt after a real commit. The observer must refuse
		// the result. Deferred cleanup must reconcile it and restore the role.
		must(send.Encode("interrupted"))
		must(stdin.Close())
		expect("interrupted")
		must(cmd.Wait())
		return
	default:
		t.Fatal("unexpected browser mode")
	}
	closed := expect("denied")
	if closed-invoked > 10000 || closed < invoked || closed < issued-bound || closed > time.Now().UnixMilli() {
		t.Fatal("close not correlated with membership removal")
	}
	restore()
	must(send.Encode("restored"))
	must(stdin.Close())
	expect("verified")
	must(cmd.Wait())
	if mode == a2Dashboard {
		t.Logf("Dashboard removal and restoration receipts verified, 4401 unauthorized, ticket 403, CLI invocation to close %d ms, receipt to close %+d ms, clock bound %d ms", closed-invoked, closed-issued, bound)
		return
	}
	t.Logf("CLI removal and restoration receipts verified, idle 4401 unauthorized, ticket 403; invocation to close %d ms, receipt to close %+d ms, clock bound %d ms", closed-invoked, closed-issued, bound)
}
