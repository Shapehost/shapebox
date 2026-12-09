//go:build linux

package localhelper

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/installer"
)

func fakeUnixHelper(t *testing.T, h http.Handler) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "helper-client-")
	if err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "helper.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		os.RemoveAll(dir)
		t.Fatal(err)
	}
	server := &http.Server{Handler: h, ReadHeaderTimeout: time.Second}
	done := make(chan struct{})
	go func() { defer close(done); server.Serve(listener) }()
	t.Cleanup(func() { server.Close(); <-done; os.RemoveAll(dir) })
	return socket
}
func validProbe() ProbeResponse {
	return ProbeResponse{Version: ProtocolVersion, Scope: ProbeScope, Ready: false, Snapshot: installer.Snapshot{Status: "Blocked"}}
}
func TestProbeAuthenticatesUnixPeerAndFixedRequest(t *testing.T) {
	var count atomic.Int32
	socket := fakeUnixHelper(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		if r.Method != "GET" || r.URL.Path != "/v1/probe" || r.URL.RawQuery != "" || r.ContentLength > 0 {
			t.Error("unexpected probe request")
		}
		json.NewEncoder(w).Encode(validProbe())
	}))
	got, err := probeWithUID(context.Background(), socket, uint32(os.Geteuid()))
	if err != nil || got.Scope != ProbeScope || got.Ready {
		t.Fatal(got, err)
	}
	if count.Load() != 1 {
		t.Fatal("request not delivered")
	}
	if _, err = probeWithUID(context.Background(), socket, ^uint32(0)); err == nil {
		t.Fatal("accepted wrong server UID")
	}
	if count.Load() != 1 {
		t.Fatal("sent HTTP before peer authentication")
	}
}
func TestProbeRejectsRedirectWithoutTCPFallback(t *testing.T) {
	var tcpCalls atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { tcpCalls.Add(1) }))
	defer target.Close()
	socket := fakeUnixHelper(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL, http.StatusFound) }))
	if _, err := probeWithUID(context.Background(), socket, uint32(os.Geteuid())); err == nil {
		t.Fatal("followed redirect")
	}
	if tcpCalls.Load() != 0 {
		t.Fatal("connected to redirect TCP target")
	}
}
func TestProbeResponseBoundsAndProtocol(t *testing.T) {
	for _, test := range []struct {
		name string
		body string
	}{
		{"oversized", strings.Repeat("x", responseLimit+1)},
		{"unknown", `{"version":1,"scope":"observation_only","ready":false,"snapshot":{"status":"Blocked"},"command":"run"}`},
		{"version", `{"version":2,"scope":"observation_only","ready":false,"snapshot":{"status":"Blocked"}}`},
		{"ready", `{"version":1,"scope":"observation_only","ready":true,"snapshot":{"status":"PreflightPassed"}}`},
		{"scope", `{"version":1,"scope":"execution","ready":false,"snapshot":{"status":"Blocked"}}`},
		{"trailing", `{"version":1,"scope":"observation_only","ready":false,"snapshot":{"status":"Blocked"}} {}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			socket := fakeUnixHelper(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(test.body)) }))
			if _, err := probeWithUID(context.Background(), socket, uint32(os.Geteuid())); err == nil {
				t.Fatal("accepted invalid response")
			}
		})
	}
}
func TestProbeHonorsEarlierDeadlineAndRejectsUnsafePath(t *testing.T) {
	socket := fakeUnixHelper(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(time.Second):
		}
	}))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	started := time.Now()
	if _, err := probeWithUID(ctx, socket, uint32(os.Geteuid())); err == nil {
		t.Fatal("accepted timed out response")
	}
	if time.Since(started) > time.Second {
		t.Fatal("deadline not bounded")
	}
	if _, err := probeWithUID(context.Background(), "relative.sock", uint32(os.Geteuid())); err == nil {
		t.Fatal("accepted relative path")
	}
	link := filepath.Join(filepath.Dir(socket), "link.sock")
	if err := os.Symlink(socket, link); err != nil {
		t.Fatal(err)
	}
	if _, err := probeWithUID(context.Background(), link, uint32(os.Geteuid())); err == nil {
		t.Fatal("followed socket symlink")
	}
}
