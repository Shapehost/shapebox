//go:build integration && linux

package httpapi

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/nodepki"
)

type nodeLivenessFixture struct {
	db      *sql.DB
	ctx     context.Context
	nodes   *enrollment.Store
	adminID string
	cfg     nodeclient.Config
}

func newNodeLiveness(t *testing.T, serve func(http.Handler, http.ResponseWriter, *http.Request)) nodeLivenessFixture {
	t.Helper()
	db, ctx := httpDatabase(t)
	svc := auth.NewService(db)
	bootstrap, err := auth.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	if err = svc.IssueBootstrap(ctx, bootstrap, time.Minute); err != nil {
		t.Fatal(err)
	}
	admin, err := svc.RedeemBootstrap(ctx, bootstrap, "rotation@example.test", "local rotation fixture password", "Rotation test")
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
	handler, err := New(svc, config.Config{Listen: addr, ExternalOrigin: "https://" + addr, DatabaseURLFile: "/unused", TLSCertFile: "/unused", TLSKeyFile: "/unused"}, nodes)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		t.Fatal("missing client trust")
	}
	server.TLS = &tls.Config{ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: roots, MinVersion: tls.VersionTLS13}
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { serve(handler, w, r) })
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
	cfg := nodeclient.Config{ServerURL: server.URL, ServerCAFile: write("server.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})), NodeCAFile: write("node.pem", ca), TicketFile: write("ticket", []byte(ticket.Token)), StateDirectory: filepath.Join(dir, "state"), ExpectedNodeID: ticket.ReservedNodeID}

	return nodeLivenessFixture{db: db, ctx: ctx, nodes: nodes, adminID: admin.User.ID, cfg: cfg}
}

// Join the real client journal and mTLS handler to the same database. Only
// the lost HTTP reply is simulated, after the handler has committed.
func TestNodeClientRotationRestartAndRevocation(t *testing.T) {
	for _, tc := range []struct {
		name, path string
		revoke     bool
	}{
		{"rotate_retry", "/v1/nodes/rotate", false},
		{"ack_retry", "/v1/nodes/rotate/ack", false},
		{"revoke_during_overlap", "/v1/nodes/rotate", true},
		{"revoke_after_ack", "/v1/nodes/rotate/ack", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dropped atomic.Bool
			var requests atomic.Int32
			f := newNodeLiveness(t, func(handler http.Handler, w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.URL.Path == tc.path && dropped.CompareAndSwap(false, true) {
					result := httptest.NewRecorder()
					handler.ServeHTTP(result, r)
					if result.Code != 200 {
						t.Errorf("rotation failed before reply loss: %d", result.Code)
					}
					// Model an intermediary replacing a committed answer.
					http.Error(w, "unavailable", http.StatusServiceUnavailable)
					return
				}
				handler.ServeHTTP(w, r)
			})
			cfg, db, ctx := f.cfg, f.db, f.ctx
			open := func() *nodeclient.Client {
				t.Helper()
				c, err := nodeclient.Open(cfg)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(c.Close)
				if err = c.EnsureEnrolled(ctx); err != nil {
					t.Fatal(err)
				}
				return c
			}
			c := open()
			var err error
			if err = c.Heartbeat(ctx); err != nil {
				t.Fatal(err)
			}
			if err = c.Rotate(ctx); !nodeclient.Retryable(err) || !dropped.Load() {
				t.Fatal("expected interrupted rotation", err)
			}
			c.Close()
			if tc.revoke {
				if err = f.nodes.Revoke(ctx, f.adminID, cfg.ExpectedNodeID); err != nil {
					t.Fatal(err)
				}
			}
			before := requests.Load()
			c = open()
			if due, err := c.RotationDue(); err != nil || !due || requests.Load() != before {
				t.Fatal("pending rotation lost or enrollment replayed", err)
			}
			err = c.Rotate(ctx)
			if tc.revoke {
				if !errors.Is(err, nodeclient.ErrNodeRevoked) || nodeclient.Retryable(err) || !c.Revoked() {
					t.Fatal("unrecognized revocation", err)
				}
				if !errors.Is(c.Heartbeat(ctx), nodeclient.ErrNodeRevoked) || !errors.Is(c.Rotate(ctx), nodeclient.ErrNodeRevoked) {
					t.Fatal("revocation not terminal")
				}
				c.Close()
				if again, err := nodeclient.Open(cfg); !errors.Is(err, nodeclient.ErrNodeRevoked) || again != nil {
					if again != nil {
						again.Close()
					}
					t.Fatal("revoked client reopened", err)
				}
				if requests.Load() != before+1 {
					t.Fatal("traffic continued after revocation")
				}
			} else {
				if err != nil {
					t.Fatal("retry failed", err)
				}
				if due, err := c.RotationDue(); err != nil || due {
					t.Fatal("rotation still pending", err)
				}
				if err = c.Heartbeat(ctx); err != nil {
					t.Fatal("rotated heartbeat", err)
				}
			}
			var valid bool
			if err = db.QueryRowContext(ctx, `SELECT last_sequence=CASE WHEN $2 THEN 1 ELSE 2 END
                AND (revoked_at IS NOT NULL)=$2
                AND (SELECT count(*) FROM node_certificates WHERE node_id=$1)=2
                AND (SELECT count(*) FROM node_rotation_receipts WHERE node_id=$1)=1
                AND (SELECT acknowledged_at IS NOT NULL FROM node_rotation_receipts WHERE node_id=$1)=$3
                AND (SELECT count(*) FROM audit_events WHERE action='certificate.rotate' AND target_id=$1)=1
                FROM nodes WHERE id=$1`, cfg.ExpectedNodeID, tc.revoke, !tc.revoke || tc.path == "/v1/nodes/rotate/ack").Scan(&valid); err != nil || !valid {
				t.Fatal("unexpected node history after restart", err)
			}
		})
	}
}

// Kill only the fixture client after a successful handler commit and before
// any response bytes reach its journal. The helper receives paths, not a DSN.
func TestNodeClientEnrollmentProcessDeath(t *testing.T) {
	const child = "SHAPEBOX_TEST_ENROLLMENT_CHILD"
	if os.Getenv(child) == "1" {
		var cfg nodeclient.Config
		if err := json.NewDecoder(os.Stdin).Decode(&cfg); err != nil {
			t.Fatal(err)
		}
		c, err := nodeclient.Open(cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if err = c.EnsureEnrolled(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err = c.Heartbeat(t.Context()); err != nil {
			t.Fatal(err)
		}
		t.Fatal("client received the interrupted reply")
	}

	const redeem = "/v1/node-enrollments/redeem"
	const heartbeat = "/v1/nodes/heartbeat"
	var redemptions, beats atomic.Int32
	committed := make(chan string)
	f := newNodeLiveness(t, func(handler http.Handler, w http.ResponseWriter, r *http.Request) {
		var interrupt bool
		switch r.URL.Path {
		case redeem:
			interrupt = redemptions.Add(1) == 1
		case heartbeat:
			interrupt = beats.Add(1) == 1
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			http.Error(w, "unexpected", 400)
			return
		}
		if !interrupt {
			handler.ServeHTTP(w, r)
			return
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, r)
		if rec.Code != http.StatusOK {
			t.Errorf("interrupted route %s returned %d", r.URL.Path, rec.Code)
			http.Error(w, "fixture failed", 500)
			return
		}
		select {
		case committed <- r.URL.Path:
		case <-r.Context().Done():
			return
		}
		<-r.Context().Done()
	})
	raw, err := json.Marshal(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	check := func(sequence int) {
		t.Helper()
		var ok bool
		if err := f.db.QueryRowContext(f.ctx, `SELECT last_sequence=$2
 AND (SELECT count(*) FROM nodes)=1
 AND (SELECT count(*) FROM node_certificates WHERE node_id=$1)=1
 AND (SELECT count(*) FROM enrollment_tickets WHERE node_id=$1 AND consumed_at IS NOT NULL)=1
 AND (SELECT count(*) FROM audit_events WHERE action='enrollment.redeem' AND target_id=$1)=1
 FROM nodes WHERE id=$1`, f.cfg.ExpectedNodeID, sequence).Scan(&ok); err != nil || !ok {
			t.Fatal("unexpected durable enrollment or heartbeat at sequence", sequence, err)
		}
	}
	for i, path := range []string{redeem, heartbeat} {
		cmd := exec.CommandContext(f.ctx, os.Args[0], "-test.run=^TestNodeClientEnrollmentProcessDeath$")
		cmd.Env = []string{child + "=1"}
		cmd.Stdin = bytes.NewReader(raw)
		if err = cmd.Start(); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case err := <-done:
			t.Fatal("client exited before commit", path, err)
		case got := <-committed:
			if err = cmd.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			var exit *exec.ExitError
			if !errors.As(<-done, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL || got != path {
				t.Fatal("wrong process interruption", got)
			}
		}
		check(i)
	}
	if err = os.Remove(f.cfg.TicketFile); err != nil {
		t.Fatal(err)
	}
	c, err := nodeclient.Open(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err = c.EnsureEnrolled(f.ctx); err != nil {
		t.Fatal("ticketless restart", err)
	}
	if err = c.Heartbeat(f.ctx); err != nil {
		t.Fatal("heartbeat after reply loss", err)
	}
	check(2)
	if redemptions.Load() != 2 || beats.Load() != 2 {
		t.Fatal("unexpected traffic", redemptions.Load(), beats.Load())
	}
}
