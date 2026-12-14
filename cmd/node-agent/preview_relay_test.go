package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/previewrelay"
)

// Exercise the command's config, helper registration and worker lifecycle.
// The test peer never requests a guest connection.
func TestRunPreviewRelay(t *testing.T) {
	connected := make(chan struct{}, 1)
	disconnected := make(chan error, 1)
	cp := newAgentCPWithNodeHandler(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			t.Error("missing verified client certificate")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v1/nodes/preview-relay":
			conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{previewrelay.ControlProtocol}})
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.CloseNow()
			if conn.Subprotocol() != previewrelay.ControlProtocol {
				t.Error("missing preview control protocol")
				return
			}
			connected <- struct{}{}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_, _, err = conn.Read(ctx)
			disconnected <- err
		case "/v1/nodes/heartbeat":
			// Stop the service only after the actual relay connects.
			select {
			case <-connected:
			case <-time.After(5 * time.Second):
				t.Error("preview worker did not connect")
			}
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte(`{"error":"node_revoked","node_id":"` + agentTestNode + `"}`))
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))

	cfg, err := nodeclient.LoadConfig(cp.config)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PreviewRelay {
		t.Fatal("preview enabled by default")
	}
	save := func() {
		t.Helper()
		raw, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cp.config, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	cfg.PreviewRelay = true
	save()
	if err := run([]string{"run", "--ensure-enrolled", "--config", cp.config}); err == nil || err.Error() != "invalid node configuration" || cp.redeemed.Load() != 0 {
		t.Fatal("preview without a helper socket must fail before enrollment", err)
	}
	requireAgentJournal(t)

	// Use a short socket path even when the platform's test directory is long.
	dir, err := os.MkdirTemp("/tmp", "preview-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(dir)
	cfg.HelperSocket = filepath.Join(dir, "helper.sock")
	save()
	if err := run([]string{"enroll", "--config", cp.config}); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"run", "--config", cp.config}); !errors.Is(err, nodeclient.ErrNodeRevoked) {
		t.Fatal("expected verified revocation", err)
	}
	select {
	case err := <-disconnected:
		if err == nil || errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("expected relay disconnect on revocation", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("preview relay remained connected after run stopped")
	}
}
