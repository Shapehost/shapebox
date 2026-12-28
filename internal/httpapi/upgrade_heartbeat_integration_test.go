//go:build integration

package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"github.com/shapehost/shapebox/internal/userclient"
)

// Only the issuer and installed node are simulated. The operator uses the
// normal login, CSRF, administrator session and step-up paths.
type transportReviewer struct{ registrations, polls atomic.Int32 }

func (f *transportReviewer) Register(ctx context.Context, p auth.Principal, age time.Duration, r upgradegrant.CoordinationRegistration) (func(context.Context, string) (upgradegrant.CoordinationResult, error), error) {
	if !p.User.PlatformAdmin || p.SessionID == "" || age != 600*time.Second || ctx.Err() != nil {
		return nil, auth.ErrUnauthorized
	}
	f.registrations.Add(1)
	first := true
	return func(ctx context.Context, id string) (upgradegrant.CoordinationResult, error) {
		f.polls.Add(1)
		if first {
			first = false
			return upgradegrant.CoordinationResult{}, enrollment.ErrHeartbeatPending
		}
		if r.Forward != nil {
			return upgradegrant.CoordinationResult{Forward: &upgradegrant.HeartbeatConfirmation{Attempt: r.Forward.HeartbeatAttempt, AcceptedAt: time.Now().UTC()}}, nil
		}
		return upgradegrant.CoordinationResult{Rollback: &upgradegrant.RollbackHeartbeatConfirmation{Registration: *r.Rollback, Invocation: id, AcceptedAt: time.Now().UTC()}}, nil
	}, nil
}

func TestOperatorHeartbeatHTTP(t *testing.T) {
	f := newPolicyFixture(t, &config.AuthenticationPolicyConfig{MaxAuthAgeSeconds: 600})
	server := httptest.NewUnstartedServer(nil)
	defer server.Close()
	addr := server.Listener.Addr().String()
	handler, err := New(f.svc, config.Config{DevLoopback: true, Listen: addr, ExternalOrigin: "http://" + addr, DatabaseURLFile: "/unused"})
	if err != nil {
		t.Fatal(err)
	}
	h := handler.(*Handler)
	h.policy = f.h.policy
	reviewer := &transportReviewer{}
	h.upgradeHeartbeats = &heartbeatRegistry{reviewer: reviewer}
	server.Config.Handler = h
	server.Start()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	c, err := userclient.Open(userclient.Config{DevLoopback: true, Origin: server.URL, StateDirectory: filepath.Join(root, "client")})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	if err = c.Login(ctx, "admin@example.test", policyPassword); err != nil {
		t.Fatal(err)
	}
	parsed, ok := upgradegrant.ParseCoordinationRegistration([]byte(authzHeartbeatRegistration))
	if !ok {
		t.Fatal("fixture")
	}
	a := *parsed.Forward
	a.Intent = time.Now().UTC().Add(-time.Minute)
	wait, err := c.CoordinateUpgrade(ctx, a, a)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := wait(ctx); err != nil || !got.Matches(a.HeartbeatAttempt) {
		t.Fatal("forward", err)
	}
	r := upgradegrant.RollbackHeartbeatRegistration{Node: a.Node, Certificate: a.Certificate, Expires: a.Expires, Sequence: 2, Generation: a.Generation, SourceGeneration: a.SourceGeneration, Binding: upgradegrant.ReplayBinding{FromReceiptSHA256: hex64a, PlanSHA256: a.Pending.Plan, AuthorizationSHA256: a.Pending.Authorization}, IssuerHeadSHA256: hex64a, RollbackIntentSHA256: hex64a, Intent: a.Intent, RollbackIntent: time.Now().UTC().Add(-time.Second)}
	id := strings.Repeat("3", 32)
	check, err := c.CoordinateRollback(ctx, r, r, func(context.Context) (string, error) { return id, nil })
	if err != nil {
		t.Fatal(err)
	}
	if got, err := check(ctx, id); err != nil || !got.Matches(r, id) {
		t.Fatal("rollback", err)
	}
	if reviewer.registrations.Load() != 2 || reviewer.polls.Load() != 4 {
		t.Fatal("unexpected attempts")
	}
}

func TestHeartbeatHandleIsolation(t *testing.T) {
	f := newPolicyFixture(t, &config.AuthenticationPolicyConfig{MaxAuthAgeSeconds: 600})
	first := &http.Cookie{Name: f.h.cookie, Value: f.admin.SessionToken}
	second := f.sessionFrom(f.passwordLogin("admin@example.test"))
	if second == nil || second.Value == first.Value {
		t.Fatal("missing second session")
	}
	reviewer := &transportReviewer{}
	f.h.upgradeHeartbeats = &heartbeatRegistry{reviewer: reviewer}
	base := "/v1/nodes/" + hex32a + "/upgrade-heartbeat/"
	req, ok := upgradegrant.ParseCoordinationRegistration([]byte(authzHeartbeatRegistration))
	if !ok {
		t.Fatal("fixture")
	}
	req.Forward.Intent = time.Now().UTC().Add(-time.Minute)
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	register := func() *httptest.ResponseRecorder {
		return f.do("POST", base+"register", string(body), first)
	}
	w := register()
	if w.Code != 200 {
		t.Fatal("register", w.Code)
	}
	result, ok := upgradegrant.ParseCoordinationResult(w.Body.Bytes())
	if !ok || register().Code != 409 {
		t.Fatal("overlap")
	}
	poll := upgradegrant.CoordinationPoll{ID: result.ID}
	do := func(session *http.Cookie, code int) {
		t.Helper()
		data, _ := json.Marshal(poll)
		if w := f.do("POST", base+"confirm", string(data), session); w.Code != code {
			t.Fatal("confirm", w.Code, code)
		}
	}
	do(second, 409)
	poll.Invocation = strings.Repeat("1", 32)
	do(first, 409)
	poll.Invocation = ""
	do(first, 200)
	do(second, 409)
	do(first, 200)
	do(first, 409)
	if reviewer.polls.Load() != 2 || reviewer.registrations.Load() != 1 {
		t.Fatal("unauthorized consume")
	}
}
