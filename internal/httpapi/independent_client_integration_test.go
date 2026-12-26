//go:build integration

package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os/exec"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/operations"
	"github.com/shapehost/shapebox/internal/previeworigin"
	"github.com/shapehost/shapebox/internal/previewrelay"
	"github.com/shapehost/shapebox/internal/streamlimit"
)

// TestIndependentClientPreviewMatrix checks the public v1 wire format with a
// separate Python process. The direct broker injection is a loopback fixture
// only. It does not exercise production TLS setup or delegated credentials.
func TestIndependentClientPreviewMatrix(t *testing.T) {
	for _, terminal := range []bool{false, true} {
		for _, preview := range []bool{false, true} {
			t.Run(fmt.Sprintf("terminal_%t/preview_%t", terminal, preview), func(t *testing.T) {
				fixture := eventFixtureWithHandler(t, func(f *eventFixture, _ config.Config) http.Handler {
					return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if r.Method == http.MethodPost && r.URL.Path == "/v1/logout" {
							if n, _, _ := f.handler.eventPool.InUse(); n != 1 {
								t.Errorf("active operation streams at logout = %d, want 1", n)
							}
						}
						f.handler.ServeHTTP(w, r)
					})
				})
				f, machine, _ := terminalRunningOn(t, fixture)
				// Give the independent consumer a complete, replayable history.
				store := operations.Store{DB: f.db}
				pending, _, err := store.Admit(f.ctx, operations.Request{
					ProjectID: f.project, Action: "machine.create", IdempotencyKey: "live-feed",
					DesiredState: json.RawMessage(`{}`),
				})
				if err != nil {
					t.Fatal(err)
				}
				for i, state := range []string{"running", "succeeded"} {
					if _, _, err := store.Transition(f.ctx, operations.TransitionRequest{
						ProjectID: f.project, OperationID: f.operation, Key: state,
						ExpectedRevision: int64(i), Status: state,
					}); err != nil {
						t.Fatal(err)
					}
				}
				if !terminal {
					f.handler.terminalBroker, f.handler.terminalContext, f.handler.terminalSlots = nil, nil, nil
				}
				policy, err := previeworigin.New("https://console.control.test", "https://apps.preview.test")
				if err != nil {
					t.Fatal(err)
				}
				if preview {
					f.handler.previewBroker = previewrelay.New(f.ctx)
					f.handler.previewContext = f.ctx
					f.handler.previewPolicy = &policy
					f.handler.previewManagementSlots = streamlimit.New(previewManagementCapacity, streamlimit.DefaultShares())
				}
				// Seed a real pending route in every fixture. A disabled broker
				// must hide even an existing route from its owning session.
				principal, err := f.service.Authenticate(f.ctx, f.token)
				if err != nil {
					t.Fatal(err)
				}
				const other = "fedcba9876543210fedcba9876543210"
				if _, err = f.db.ExecContext(f.ctx, `INSERT INTO projects(id,name) VALUES($1,'Other owned project')`, other); err != nil {
					t.Fatal(err)
				}
				if _, err = f.db.ExecContext(f.ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,$2,'owner')`, other, principal.User.ID); err != nil {
					t.Fatal(err)
				}
				const key = "independent-preview"
				host, err := policy.RouteHost(f.project, machine, key)
				if err != nil {
					t.Fatal(err)
				}
				route, _, err := f.handler.machines.CreatePreview(f.ctx, principal, f.project, machine, key, 8080, host)
				if err != nil {
					t.Fatal(err)
				}
				history := []string{"hist-2", "hist-4", "hist-6"}
				if err := insertInventoryHistory(t, f, machine, history...).Commit(); err != nil {
					t.Fatal(err)
				}
				input, err := json.Marshal(map[string]any{
					"history": history, "pending": pending.ID,
					"address": f.server.URL, "cookie": f.handler.cookie + "=" + f.token,
					"project": f.project, "other": other, "operation": f.operation, "machine": machine,
					"route": route.ID, "host": host, "terminal": terminal, "preview": preview,
				})
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(f.ctx, 20*time.Second)
				defer cancel()
				cmd := exec.CommandContext(ctx, "python3", "-IB", "testdata/independent_client.py")
				cmd.Stdin = bytes.NewReader(input)
				cmd.Env = []string{"LC_ALL=C"}
				if out, err := cmd.CombinedOutput(); err != nil || string(out) != "ok\n" {
					t.Fatalf("independent v1 probe: %v: %s", err, out)
				}
				waitStreamSlots(t, f.handler, 0)
			})
		}
	}
}

func independentProbe(t *testing.T, f *eventFixture, address, token string, fields map[string]string) []byte {
	t.Helper()
	fields["address"], fields["cookie"] = address, f.handler.cookie+"="+token
	input, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(f.ctx, 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "python3", "-IB", "testdata/independent_client.py")
	cmd.Stdin = bytes.NewReader(input)
	cmd.Env = []string{"LC_ALL=C"}
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("independent HTTP client failed: %v", err)
	}
	return out
}

// Preserve only the database and the cursor across API and client
// process exits. The original loopback handler must not answer a replay.
func TestIndependentOperationRestart(t *testing.T) {
	f := newEventFixture(t)
	f.server.Close()
	var cursor string
	run := func(phase, token string) {
		t.Helper()
		withIndependentServer(t, f, func(address string) {
			out := independentProbe(t, f, address, token, map[string]string{
				"project": f.project, "operation": f.operation, "restart_phase": phase, "cursor": cursor,
			})
			if phase == "initial" {
				var saved struct {
					Cursor string `json:"cursor"`
				}
				if json.Unmarshal(out, &saved) != nil || saved.Cursor != eventCursor(f.project, f.operation, 0) {
					t.Fatal("missing initial cursor")
				}
				cursor = saved.Cursor
			} else if string(out) != "ok\n" {
				t.Fatalf("missing %s confirmation", phase)
			}
		})
	}
	run("initial", f.token)
	if t.Failed() {
		return
	}
	// Both processes have exited. The replacement must replay changes
	// committed while the consumer and the API were disconnected.
	store := operations.Store{DB: f.db}
	for i, state := range []string{"running", "succeeded"} {
		if _, _, err := store.Transition(f.ctx, operations.TransitionRequest{ProjectID: f.project, OperationID: f.operation, Key: state, ExpectedRevision: int64(i), Status: state}); err != nil {
			t.Fatal(err)
		}
	}
	// A second session for the same user must survive the first session's
	// HTTP logout and replay the same cursor after another process exit.
	second, err := f.service.Login(f.ctx, "events-http@example.test", "long HTTP events password")
	if err != nil || second.SessionToken == "" || second.SessionToken == f.token {
		t.Fatal("expected a separate session")
	}
	run("resume_logout", f.token)
	run("revoked", f.token)
	run("resume", second.SessionToken)
	// A restart cannot repair missing durable history. Keep the operation
	// itself intact so the client can reconcile against its snapshot.
	r, err := f.db.ExecContext(f.ctx, `DELETE FROM outbox_events WHERE operation_id=$1 AND event_type='operation.transitioned' AND operation_revision=1`, f.operation)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := r.RowsAffected(); err != nil || n != 1 {
		t.Fatal("expected a single history gap", n, err)
	}
	run("gap", second.SessionToken)
	run("revoked", f.token)
}

func TestIndependentProjectCreateRestart(t *testing.T) {
	for _, loss := range []string{"discard", "disconnect"} {
		t.Run(loss, func(t *testing.T) { checkIndependentProjectCreate(t, loss) })
	}
}

func checkIndependentProjectCreate(t *testing.T, loss string) {
	f := newEventFixture(t)
	f.server.Close()
	admin, err := f.service.Authenticate(f.ctx, f.token)
	if err != nil {
		t.Fatal("missing fixture administrator")
	}
	const key = "1234567890abcdef1234567890abcdef"
	const name = "Independent creation"
	run := func(phase, receipt string) {
		t.Helper()
		withIndependentTransport(t, f, phase == "disconnect", func(address string) {
			out := independentProbe(t, f, address, f.token, map[string]string{
				"create_phase": phase, "key": key, "name": name, "receipt": receipt,
			})
			if string(out) != "ok\n" {
				t.Fatal("missing project creation confirmation")
			}
		})
	}
	// The first client receives no receipt. Independently establish the commit
	// before allowing retries, then check the same receipt and effects again.
	committed := func() string {
		t.Helper()
		const query = `SELECT o.observed_state::text FROM operations o
 JOIN projects p ON p.id=o.observed_state->>'project_id'
 JOIN project_memberships m ON m.project_id=p.id
 JOIN audit_events a ON a.operation_id=o.id AND a.project_id=p.id
 WHERE o.action='admin.project.create' AND o.project_id='admin:'||$1 AND o.idempotency_key=$2
 AND o.status='succeeded' AND o.observed_state->>'id'=o.id AND p.name=$3
 AND m.role='owner' AND m.user_id=$1 AND a.actor_id=$1 AND a.auth_session_id=$4
 AND a.action='project.create' AND a.outcome='succeeded' AND a.target_id=p.id
 AND (SELECT count(*) FROM operations WHERE action='admin.project.create')=1
 AND (SELECT count(*) FROM audit_events WHERE action='project.create')=1
 AND (SELECT count(*) FROM projects WHERE id<>$5)=1
 AND (SELECT count(*) FROM project_memberships WHERE project_id=p.id)=1`
		var receipt string
		if f.db.QueryRowContext(f.ctx, query, admin.User.ID, key, name, admin.SessionID, f.project).Scan(&receipt) != nil {
			t.Fatal("expected one committed project, owner, receipt and audit event")
		}
		return receipt
	}
	run(loss, "")
	receipt := committed()
	run("retry", receipt)
	if committed() != receipt {
		t.Fatal("project receipt changed after retry")
	}
}

func TestIndependentInventoryContinuation(t *testing.T) {
	f, machine, _ := terminalRunningFixture(t)
	viewer, remove := gatewayMember(t, f, f.project, "viewer")
	if err := insertInventoryHistory(t, f, machine, "hist-2", "hist-4", "hist-6").Commit(); err != nil {
		t.Fatal("cannot seed inventory")
	}
	var cursor string
	run := func(phase, token string) {
		t.Helper()
		out := independentProbe(t, f, f.server.URL, token, map[string]string{
			"inventory_phase": phase, "project": f.project, "machine": machine, "cursor": cursor,
		})
		if phase == "first" {
			var page struct {
				Next string `json:"next_after"`
			}
			if json.Unmarshal(out, &page) != nil || page.Next != "hist-2" {
				t.Fatal("missing first history cursor")
			}
			cursor = page.Next
		} else if string(out) != "ok\n" {
			t.Fatalf("missing %s inventory confirmation", phase)
		}
	}
	// The first read overlaps an open transaction. Its new rows fall on
	// opposite sides of the cursor once the writer commits.
	writer := insertInventoryHistory(t, f, machine, "hist-1", "hist-5")
	run("first", viewer)
	if err := writer.Commit(); err != nil {
		t.Fatal("cannot commit inventory changes")
	}
	run("continued", viewer)
	remove()
	run("removed", viewer)
	run("owner", f.token)
}
