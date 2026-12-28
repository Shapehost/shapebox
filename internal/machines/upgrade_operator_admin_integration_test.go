//go:build integration && (linux || darwin)

package machines_test

import (
	"context"
	"crypto/rand"
	"encoding/pem"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/httpapi"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/userclient"
	"golang.org/x/sys/unix"
)

type upgradeObserverPair struct {
	server, peer *net.UnixConn
}

func newUpgradeObserverPair(t *testing.T) *upgradeObserverPair {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	var files [2]*os.File
	for i, fd := range fds {
		unix.CloseOnExec(fd)
		files[i] = os.NewFile(uintptr(fd), "upgrade-observer")
		defer files[i].Close()
	}
	open := func(file *os.File) *net.UnixConn {
		t.Helper()
		conn, err := net.FileConn(file)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn.(*net.UnixConn)
	}
	return &upgradeObserverPair{server: open(files[0]), peer: open(files[1])}
}

func (pair *upgradeObserverPair) disconnect(t *testing.T) {
	t.Helper()
	if err := pair.peer.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := pair.peer.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	// Wait for the control plane to observe the loss before polling.
	var buf [1]byte
	if n, err := pair.peer.Read(buf[:]); n != 0 || err != io.EOF {
		t.Fatal("observer connection remained live", n, err)
	}
	if err := pair.peer.Close(); err != nil {
		t.Fatal(err)
	}
}

func newUpgradeAdmin(t *testing.T, ctx context.Context, f machines.UpgradeHTTPFixture, pair *upgradeObserverPair) (*userclient.Client, auth.Principal, userclient.Config, func() error) {
	t.Helper()
	svc := auth.NewService(f.DB)
	const email = "issuer@example.test"
	// The issuer fixture starts with a placeholder hash. Give that existing
	// administrator a test-only password and use the normal HTTPS login.
	password := rand.Text()
	if _, err := svc.RecoverLocalAdministrator(ctx, email, password); err != nil {
		t.Fatal(err)
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	store := machines.NewStore(f.DB)
	var profile userclient.Config
	var offer func(machines.UpgradeHeartbeatReviewer) error
	if exe := os.Getenv("SHAPEBOX_UPGRADE_CONTROL_PLANE"); pair != nil && exe != "" {
		profile = upgradeProcess(t, f, pair, exe, dir)
	} else {
		server := httptest.NewUnstartedServer(nil)
		t.Cleanup(server.Close)
		cfg := config.Config{
			Listen: server.Listener.Addr().String(), ExternalOrigin: "https://" + server.Listener.Addr().String(),
			DatabaseURLFile: "/unused", TLSCertFile: "/cert", TLSKeyFile: "/key",
			AuthenticationPolicy: &config.AuthenticationPolicyConfig{MaxAuthAgeSeconds: 600},
		}
		handler, err := httpapi.NewWithMachines(svc, cfg, nil, store)
		if err != nil {
			t.Fatal(err)
		}
		if pair != nil {
			stop, err := httpapi.StartUpgradeObserver(ctx, handler, pair.server)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(stop)
		} else {
			offer, err = httpapi.EnableUpgradeHeartbeatReviews(handler)
			if err != nil {
				t.Fatal(err)
			}
		}
		server.Config.Handler = handler
		server.StartTLS()
		ca := filepath.Join(dir, "server.pem")
		if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
			t.Fatal(err)
		}
		profile = userclient.Config{Origin: server.URL, CAFile: ca, StateDirectory: filepath.Join(dir, "operator")}
	}
	client, err := userclient.Open(profile)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	if err := client.Login(ctx, email, password); err != nil {
		t.Fatal(err)
	}

	// Bind the independent review to the session created by this login.
	// Keep the bearer cookie and CSRF token entirely in the operator client.
	var p auth.Principal
	var eventID string
	// This isolated fixture has one login. Refuse ambiguous event selection.
	err = f.DB.QueryRowContext(ctx, `SELECT min(event_id),min(actor_id),min(auth_session_id)
 FROM audit_events WHERE action='auth.login' HAVING count(*)=1`).Scan(&eventID, &p.User.ID, &p.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	if pair != nil {
		until, ok := ctx.Deadline()
		if !ok {
			t.Fatal("missing observation deadline")
		}
		observation := machines.UpgradeObservation{Actor: p.User.ID, LoginEvent: eventID, ObserveUntil: until, Evidence: f.Evidence}
		if err := httpapi.SendUpgradeObservation(ctx, pair.peer, observation); err != nil {
			t.Fatal("sending independent observation", err)
		}
		return client, p, profile, nil
	}
	// Each offer holds its own live observation and one-shot claim. Keep
	// the original evidence deadline even when testing a second offer.
	offerFresh := func() error {
		t.Helper()
		observer, cancel := context.WithTimeout(ctx, time.Minute)
		t.Cleanup(cancel)
		reviewer, err := store.ReviewUpgradeHeartbeatLogin(observer, p.User.ID, eventID, 10*time.Minute, f.Evidence)
		if err != nil || !reviewer.ReadyFor(store, f.DB) {
			t.Fatal("fresh review unavailable", err)
		}
		return offer(reviewer)
	}
	if err := offerFresh(); err != nil {
		t.Fatal("initial review", err)
	}
	return client, p, profile, offerFresh
}
