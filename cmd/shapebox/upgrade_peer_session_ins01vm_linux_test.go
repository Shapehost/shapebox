//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/userclient"
)

func TestINS01PeerSessionCodes(t *testing.T) {
	for status, want := range map[int]int{400: 112, 401: 113, 403: 114, 429: 115, 500: 116} {
		err := ins01LoginRefusal(t.Context(), &userclient.APIError{Status: status, Code: "untrusted"})
		if ins01SessionCode(err) != want || err.Error() != "operator stage refused" {
			t.Fatal("unreviewed response escaped")
		}
	}
	for _, err := range []error{nil, errors.New("arbitrary"), ins01SessionRefusal(128 + 2), ins01SessionRefusal(0)} {
		if ins01SessionCode(err) != 129 {
			t.Fatal("unexpected code")
		}
	}
}

func ins01HTTPFixture(t *testing.T) *httptest.Server {
	t.Helper()
	expiry := time.Now().UTC().Add(time.Hour)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/login":
			http.SetCookie(w, &http.Cookie{Name: "__Host-shapebox", Value: "fixture", Path: "/", Secure: true, HttpOnly: true})
		case "/v1/session":
			cookie, err := r.Cookie("__Host-shapebox")
			if err != nil || cookie.Value != "fixture" {
				w.WriteHeader(401)
				return
			}
		case "/v1/logout":
			w.WriteHeader(204)
			return
		default:
			w.WriteHeader(404)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"user": map[string]any{"id": strings.Repeat("a", 32), "platform_admin": true}, "csrf": "fixture", "expires_at": expiry})
	}))
	t.Cleanup(server.Close)
	return server
}

func ins01TestListener(t *testing.T, ctx context.Context) *net.TCPListener {
	t.Helper()
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal("listen")
	}
	t.Cleanup(func() { l.Close() })
	until, _ := ctx.Deadline()
	if l.SetDeadline(until) != nil {
		t.Fatal("listener deadline")
	}
	return l
}

func TestINS01PeerLoopbackEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	l := ins01TestListener(t, ctx)
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp4", l.Addr().String())
	if err != nil {
		t.Fatal("dial")
	}
	defer c.Close()
	peer, err := l.Accept()
	if err != nil {
		t.Fatal("accept")
	}
	defer peer.Close()
	op := func(name string, errno syscall.Errno) error {
		return &net.OpError{Net: "tcp4", Source: c.LocalAddr(), Addr: c.RemoteAddr(), Op: name, Err: os.NewSyscallError(name, errno)}
	}
	reset, closed := op("read", syscall.ECONNRESET), op("close", syscall.ENOTCONN)
	if !ins01LoopbackEnd(c, "read", reset) || !ins01LoopbackEnd(c, "close", closed) {
		t.Fatal("loopback end")
	}
	for _, tc := range []struct {
		conn   net.Conn
		action string
		err    error
	}{
		{c, "read", syscall.ECONNRESET}, {c, "close", syscall.ENOTCONN},
		{c, "write", op("write", syscall.ECONNRESET)}, {c, "read", op("write", syscall.ECONNRESET)},
		{c, "read", op("read", syscall.EPIPE)}, {c, "close", op("close", syscall.EPIPE)},
		{c, "read", closed}, {c, "close", reset},
		{peer, "read", reset}, {peer, "close", closed},
		{c, "read", &net.OpError{Net: "tcp4", Op: "read", Err: syscall.ECONNRESET}},
		{c, "read", &net.OpError{Net: "udp", Source: c.LocalAddr(), Addr: c.RemoteAddr(), Op: "read", Err: syscall.ECONNRESET}},
		{tls.Client(c, &tls.Config{ServerName: "localhost"}), "read", reset},
		{tls.Server(peer, &tls.Config{}), "close", closed},
	} {
		if ins01LoopbackEnd(tc.conn, tc.action, tc.err) {
			t.Fatal("accepted a non-loopback or unsuccessful operation")
		}
	}
}

func TestINS01PeerIndependentLogin(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cp := ins01HTTPFixture(t)
	local, operator := ins01TestPeers(t)
	a, b := &ins01Link{local: local}, &ins01Link{local: operator}
	var err error
	a.peer, err = local.verify(operator.public, ins01Digest(operator.public.Root))
	if err != nil {
		t.Fatal("operator CA")
	}
	b.peer, err = operator.verify(local.public, ins01Digest(local.public.Root))
	if err != nil {
		t.Fatal("installed CA")
	}
	direct, outer := ins01TestListener(t, ctx), ins01TestListener(t, ctx)
	forward := func(l *net.TCPListener, addr string, role *ins01Link) error {
		c, err := l.Accept()
		if err != nil {
			return errINS01Peer
		}
		defer c.Close()
		until, _ := ctx.Deadline()
		if c.SetDeadline(until) != nil {
			return errINS01Peer
		}
		if role == a {
			c, err = role.handshake(ctx, c, ins01Dashboard)
			if err != nil {
				return errINS01Peer
			}
		}
		d, err := (&net.Dialer{}).DialContext(ctx, "tcp4", addr)
		if err != nil {
			return errINS01Peer
		}
		defer d.Close()
		if d.SetDeadline(until) != nil {
			return errINS01Peer
		}
		if role == b {
			d, err = role.handshake(ctx, d, ins01Dashboard)
			if err != nil {
				return errINS01Peer
			}
		}
		return ins01Duplex(ctx, c, d)
	}
	done := make(chan error, 6)
	for range 3 {
		go func() { done <- forward(direct, outer.Addr().String(), b) }()
		go func() { done <- forward(outer, cp.Listener.Addr().String(), a) }()
	}
	base := t.TempDir()
	ca := filepath.Join(base, "dashboard.pem")
	raw := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cp.Certificate().Raw})
	if !ins01DashboardCA(raw) || os.WriteFile(ca, raw, 0600) != nil {
		t.Fatal("dashboard CA")
	}
	client, err := userclient.Open(userclient.Config{Origin: "https://" + direct.Addr().String(), CAFile: ca, StateDirectory: filepath.Join(base, "profile")})
	if err != nil {
		t.Fatal("client")
	}
	defer client.Close()
	if client.Login(ctx, ins01Admin, "fixture") != nil {
		t.Fatal("login")
	}
	if _, err := client.Session(ctx); err != nil {
		t.Fatal("session")
	}
	if client.Logout(ctx) != nil {
		t.Fatal("logout")
	}
	for range 6 {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal("tunnel refused")
			}
		case <-ctx.Done():
			t.Fatal("deadline")
		}
	}
}
