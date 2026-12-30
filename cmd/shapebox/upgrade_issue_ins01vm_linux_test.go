//go:build linux && integration && ins01vm

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/httpapi"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"github.com/shapehost/shapebox/migrations"
	"golang.org/x/sys/unix"
)

const ins01Origin = "https://127.0.0.1:17443"

// This test never serves an endpoint. Only the disposable VM's local
// session and execution key are used. No publisher key or grant leaves it.
func TestINS01VMFirstAuthorization(t *testing.T) {
	ctx, p, path, agent, generation := ins01VMServicePins(t)
	if os.Getenv("SHAPEBOX_INS01_VM_ISSUE") != "isolated-issuer-v1" || p.Snapshot.DataDir != "/var/lib/agents-cloud" {
		t.Fatal("requires a fresh isolated issuer fixture")
	}
	pair := os.Getenv("SHAPEBOX_INS01_PAIR_SHA256")
	complete := os.Getenv("SHAPEBOX_INS01_COMPLETION_SHA256")
	enrollment := ins01VMEnrollment(t, pair, generation)
	cfg, err := config.Load("/etc/shapebox-input/server.json")
	if err != nil || cfg.DevLoopback || cfg.ExternalOrigin != ins01Origin || cfg.Listen != "127.0.0.1:17443" ||
		cfg.DatabaseRuntimeRole != "root" || cfg.DatabaseURLFile != "/etc/shapebox-input/database.url" ||
		cfg.ExecutionSigningKeyFile != "/etc/shapebox-input/execution-key.pem" || cfg.MigrationDatabaseURLFile != "/opt/ins01-owner/db.url" {
		t.Fatal("issue failed at configuration")
	}
	if _, err := os.Lstat(cfg.MigrationDatabaseURLFile); !os.IsNotExist(err) {
		t.Fatal("issue failed at owner")
	}
	// Require an anonymous pipe. Never put credentials into argv, the
	// test environment, a file in the release tree, or diagnostics.
	info, err := os.Stdin.Stat()
	if err != nil || info.Mode()&os.ModeNamedPipe == 0 {
		t.Fatal("issue failed at pipe")
	}
	buf, err := io.ReadAll(io.LimitReader(os.Stdin, 4097))
	defer clear(buf)
	var control struct{ Session, CSRF, Actor, Policy, Manifest, RequestKey string }
	if err != nil || len(buf) > 4096 || json.Unmarshal(buf, &control) != nil || control.Session == "" ||
		control.CSRF != auth.CSRF(control.Session) || len(control.RequestKey) != 32 || len(control.Manifest) != 64 {
		t.Fatal("issue failed at session")
	}
	db, err := sql.Open("pgx", "postgresql:///sbins?host=%2Fvar%2Frun%2Fpostgresql&user=root&sslmode=disable&application_name=ins01vm_issue")
	if err != nil {
		t.Fatal("issue failed at database")
	}
	defer db.Close()
	if migrations.Version != 118 || migrations.CheckRuntimeRole(ctx, db, "root") != nil || migrations.Verify(ctx, db) != nil {
		t.Fatal("issue failed at role")
	}
	floor, err := migrations.ReadSecurityFloor(ctx, db)
	if err != nil || floor.Floor != 0 {
		t.Fatal("issue failed at floor")
	}
	schema, err := audit.SessionSchema(ctx, db)
	if err != nil {
		t.Fatal("issue failed at audit")
	}
	audit.Configure(audit.Recorder{Schema: schema, LockTimeout: 8 * time.Second})
	key, err := config.ReadSecret(cfg.ExecutionSigningKeyFile)
	if err != nil {
		t.Fatal("issue failed at signing-key")
	}
	signer, err := executiongrant.NewSigner(key)
	clear(key)
	if err != nil {
		t.Fatal("issue failed at execution")
	}
	store, err := machines.NewStoreWithExecutionKeys(db, signer, nil)
	if err != nil {
		t.Fatal("issue failed at store")
	}
	svc := auth.NewService(db)
	principal, err := svc.Authenticate(ctx, control.Session)
	if err != nil || !principal.User.PlatformAdmin || principal.User.ID != control.Actor || principal.User.Email != "ins01-operator@example.test" ||
		principal.SessionID == "" || !time.Now().Before(principal.ExpiresAt) {
		t.Fatal("issue failed at principal")
	}
	cfg.AuthenticationPolicy = &config.AuthenticationPolicyConfig{MaxAuthAgeSeconds: 600}
	h := &ins01VMIssuer{ctx: ctx, db: db, actor: control.Actor, session: control.Session, csrf: control.CSRF, data: p.Snapshot.DataDir}
	h.handler, err = httpapi.NewWithUpgradeAuthorization(svc, cfg, store, h.actor, h.source)
	if err != nil {
		t.Fatal("issue failed at handler")
	}
	q := machines.UpgradeAuthorizationInput{NodeID: enrollment.Node, InstallSHA256: complete, GenerationSHA256: generation, ManifestSHA256: control.Manifest, PolicyID: control.Policy, ValiditySeconds: 600}
	h.path = "/v1/nodes/" + q.NodeID + "/upgrade-authorize"
	h.body, err = json.Marshal(machines.UpgradeAuthorizationRequest{Key: control.RequestKey, Class: "ii", UpgradeAuthorizationInput: q})
	if err != nil || !h.empty() {
		t.Fatal("issue failed at prior")
	}
	test := serviceinstall.INS01VMGrant{Actor: h.actor, KeySHA256: ins01Digest([]byte(control.RequestKey)), Proposal: q, CancelAtAudit: true, Submit: h.submit}
	if why := serviceinstall.CheckINS01VMGrant(ctx, p, path, pair, complete, enrollment, test); why != "" {
		t.Fatalf("audit wait failed at %s %s", why, h.failure)
	}
	if !h.empty() || !h.blocked || h.calls != 1 || len(h.raw) != 0 {
		t.Fatal("issue failed at cancellation")
	}
	test.CancelAtAudit = false
	if why := serviceinstall.CheckINS01VMGrant(ctx, p, path, pair, complete, enrollment, test); why != "" {
		t.Fatalf("issue failed at %s %s", why, h.failure)
	}
	if h.calls != 2 || len(h.raw) == 0 || h.prior.PublicKey != signer.PublicKey() || h.prior.InstallSHA256 != complete ||
		!h.replay(q, test.KeySHA256, principal.SessionID) {
		t.Fatalf("issue failed at replay %s", h.failure)
	}
	if step, err := serviceinstall.CheckINS01VMHelper(ctx, p, agent, generation); err != nil || step != "" {
		t.Fatalf("issue failed at helper %s", step)
	}
}

func ins01Digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

type ins01VMIssuer struct {
	ctx                              context.Context
	db                               *sql.DB
	actor, session, csrf, path, data string
	handler                          http.Handler
	body, raw                        []byte
	prior                            machines.UpgradeIssuerHead
	review                           *machines.UpgradeAuthorizationReview
	calls                            int
	blocked                          bool
	failure                          string
}

func (h *ins01VMIssuer) empty() bool {
	var ok bool
	err := h.db.QueryRowContext(h.ctx, `SELECT NOT EXISTS(SELECT FROM node_upgrade_heads)
 AND NOT EXISTS(SELECT FROM node_service_upgrades) AND NOT EXISTS(SELECT FROM node_upgrade_outcomes)
 AND NOT EXISTS(SELECT FROM audit_events WHERE action='node.upgrade.authorize')`).Scan(&ok)
	return err == nil && ok
}

func (h *ins01VMIssuer) source(ctx context.Context) (machines.UpgradeAuthorizationReview, error) {
	if h.review == nil || ctx.Err() != nil {
		return machines.UpgradeAuthorizationReview{}, machines.ErrConflict
	}
	r := *h.review
	h.review = nil
	h.calls++
	return r, nil
}

func (h *ins01VMIssuer) post(ctx context.Context) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, ins01Origin+h.path, bytes.NewReader(h.body))
	req.RemoteAddr = "127.0.0.1:31001"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", ins01Origin)
	req.Header.Set("X-CSRF-Token", h.csrf)
	req.AddCookie(&http.Cookie{Name: "__Host-shapebox", Value: h.session})
	w := httptest.NewRecorder()
	h.handler.ServeHTTP(w, req)
	return w
}

// The first call holds the audit head through cancellation. The second
// uses a fresh verifier, and the final replay has no verifier at all.
type ins01VMLease struct {
	upgradegrant.GenesisLease
	closed  int
	atClose error
}

func (l *ins01VMLease) Close() {
	l.closed++
	l.atClose = l.Context().Err()
	l.GenesisLease.Close()
}

func (h *ins01VMIssuer) submit(r machines.UpgradeAuthorizationReview, lose context.CancelFunc) ([]byte, error) {
	fail := func(step string) ([]byte, error) {
		h.failure = step
		return nil, errors.New("disposable issuer refused")
	}
	step, cancel := context.WithTimeout(h.ctx, 15*time.Second)
	defer cancel()
	if h.calls > 1 || h.review != nil || r.VerifyGenesis == nil || r.Actor != h.actor {
		return fail("scope")
	}
	verify := r.VerifyGenesis
	var lease *ins01VMLease
	opened := 0
	r.VerifyGenesis = func(ctx context.Context) (upgradegrant.GenesisLease, error) {
		opened++
		value, err := verify(ctx)
		if err != nil || value == nil {
			return value, err
		}
		lease = &ins01VMLease{GenesisLease: value}
		return lease, nil
	}
	h.review = &r
	if h.calls == 0 {
		tx, err := h.db.BeginTx(step, nil)
		if err != nil {
			return fail("holder")
		}
		defer tx.Rollback()
		var blocker int
		if tx.QueryRowContext(step, "SELECT pg_backend_pid() FROM audit_chain_head FOR UPDATE").Scan(&blocker) != nil {
			return fail("audit-lock")
		}
		data, err := os.Open(h.data)
		if err != nil {
			return fail("lock-path")
		}
		defer data.Close()
		done := make(chan struct{})
		var w *httptest.ResponseRecorder
		go func() {
			defer close(done)
			w = h.post(step)
		}()
		defer func() { cancel(); <-done }()
		for {
			var waiting bool
			err = h.db.QueryRowContext(step, `SELECT EXISTS(SELECT FROM pg_stat_activity
 WHERE application_name=current_setting('application_name') AND wait_event_type='Lock'
 AND $1=ANY(pg_blocking_pids(pid)) AND query LIKE '%audit_chain_head%')`, blocker).Scan(&waiting)
			if err != nil {
				return fail("audit-query")
			}
			if waiting {
				break
			}
			select {
			case <-done:
				if opened == 0 {
					return fail("before-genesis")
				}
				if lease == nil {
					return fail("no-lease")
				}
				return fail("before-audit")
			case <-time.After(5 * time.Millisecond):
			}
		}
		if r.Observer.Err() != nil || unix.Flock(int(data.Fd()), unix.LOCK_EX|unix.LOCK_NB) != unix.EWOULDBLOCK {
			return fail("data-unlocked")
		}
		lose()
		select {
		case <-done:
		case <-step.Done():
			return fail("cancel-wait")
		}
		if step.Err() != nil || opened != 1 || lease == nil || lease.closed != 1 || !errors.Is(lease.atClose, context.Canceled) ||
			(w.Code != 409 && w.Code != 503) || strings.Contains(w.Body.String(), "signature") ||
			unix.Flock(int(data.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil || unix.Flock(int(data.Fd()), unix.LOCK_UN) != nil ||
			tx.Rollback() != nil {
			return fail("cancel-check")
		}
		h.blocked = true
		return nil, nil
	}
	w := h.post(step)
	if opened != 1 || lease == nil || lease.closed != 1 || lease.atClose != nil {
		return fail("release")
	}
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Cache-Control") != "no-store" {
		return fail("response")
	}
	h.prior = r.Head
	h.raw = bytes.Clone(w.Body.Bytes())
	return bytes.Clone(h.raw), nil
}

func (h *ins01VMIssuer) replay(q machines.UpgradeAuthorizationInput, key, sessionID string) bool {
	// Reconstruct the next head only from the independently pinned prior
	// and the node-verified canonical response. Never select it from SQL.
	entry, err := json.Marshal(struct {
		Sequence int             `json:"sequence"`
		Parent   string          `json:"parent_sha256"`
		Actor    string          `json:"admin_id"`
		Request  string          `json:"request_key_sha256"`
		Envelope json.RawMessage `json:"authorization"`
	}{1, h.prior.HeadSHA256, h.actor, key, json.RawMessage(h.raw)})
	if err != nil || h.review != nil || h.prior.Sequence != 0 {
		return false
	}
	head := h.prior
	head.Sequence, head.CanonicalBytes, head.HeadSHA256 = 1, len(entry), ins01Digest(entry)
	observer, stop := context.WithTimeout(h.ctx, 15*time.Second)
	defer stop()
	h.review = &machines.UpgradeAuthorizationReview{Actor: h.actor, KeySHA256: key, Proposal: q, Head: head, Observer: observer}
	w := h.post(observer)
	if h.calls != 3 || w.Code != 200 || !bytes.Equal(h.raw, w.Body.Bytes()) {
		h.failure = "response"
		return false
	}
	var ok bool
	err = h.db.QueryRowContext(observer, `SELECT (SELECT count(*) FROM node_upgrade_heads)=1
 AND EXISTS(SELECT FROM node_upgrade_heads WHERE node_id=$1 AND sequence=1
 AND install_receipt_sha256=decode($2,'hex') AND head_sha256=decode($3,'hex') AND canonical_bytes=$4)
 AND (SELECT count(*) FROM node_service_upgrades)=1
 AND EXISTS(SELECT FROM node_service_upgrades WHERE node_id=$1 AND canonical_entry=$5 AND envelope=$6)
 AND (SELECT count(*) FROM node_upgrade_outcomes)=1
 AND (SELECT count(*) FROM audit_events WHERE action='node.upgrade.authorize')=1
 AND EXISTS(SELECT FROM audit_events WHERE action='node.upgrade.authorize' AND outcome='succeeded'
 AND actor_id=$7 AND auth_session_id=$8 AND target_id=$1 AND details->>'authorization_sha256'=$9)`,
		q.NodeID, q.InstallSHA256, head.HeadSHA256, len(entry), entry, h.raw, h.actor, sessionID, ins01Digest(h.raw)).Scan(&ok)
	if err != nil || !ok {
		h.failure = "audit"
		return false
	}
	return true
}
