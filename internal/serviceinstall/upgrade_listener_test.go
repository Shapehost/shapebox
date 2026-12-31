//go:build linux || darwin

package serviceinstall

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestUpgradeListener(t *testing.T) {
	client, server := custodyTLSFixture(t)
	client.NextProtos = []string{upgradegrant.OperatorALPN}
	peer := sha256.Sum256(client.Certificates[0].Certificate[0])
	self := sha256.Sum256(server.Certificates[0].Certificate[0])
	for _, fault := range []string{
		"nil_listener", "unbounded", "canceled", "missing_identity", "bad_certificate", "missing_key", "wrong_key", "no_roots", "empty_roots", "no_peer", "self", "wildcard",
		"no_directory", "unsafe_directory", "bad_node", "bad_plan", "deadline", "cancel_accept", "cancel_handshake",
	} {
		t.Run(fault, func(t *testing.T) {
			ctx, stop := context.WithTimeout(t.Context(), 10*time.Second)
			defer stop()
			ip := net.IPv4(127, 0, 0, 1)
			if fault == "wildcard" {
				ip = net.IPv4zero
			}
			listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: ip})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			endpoint := UpgradeListener{Listener: listener, Identity: server.Certificates[0], Roots: server.ClientCAs, Peer: peer}
			addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(listener.Addr().(*net.TCPAddr).Port))
			dial := func() net.Conn {
				t.Helper()
				conn, err := (&net.Dialer{}).DialContext(ctx, "tcp4", addr)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { conn.Close() })
				return conn
			}
			switch fault {
			case "deadline", "cancel_accept", "cancel_handshake":
				testUpgradeListenerReuse(t, ctx, endpoint, dial, client, self, fault)
				return
			}
			// Queue one loopback connection before validation. A refused attempt
			// must leave this exact connection for the next accept.
			queued := dial()
			if _, err := queued.Write([]byte("not TLS")); err != nil {
				t.Fatal(err)
			}
			step, cancel := context.WithCancel(ctx)
			defer cancel()
			switch fault {
			case "nil_listener":
				endpoint.Listener = nil
			case "unbounded":
				step = context.Background()
			case "canceled":
				cancel()
			case "missing_identity":
				endpoint.Identity = tls.Certificate{}
			case "bad_certificate":
				endpoint.Identity.Certificate = [][]byte{{1}}
			case "missing_key":
				endpoint.Identity.PrivateKey = nil
			case "wrong_key":
				endpoint.Identity.PrivateKey = client.Certificates[0].PrivateKey
			case "no_roots":
				endpoint.Roots = nil
			case "empty_roots":
				endpoint.Roots = x509.NewCertPool()
			case "no_peer":
				endpoint.Peer = [32]byte{}
			case "self":
				endpoint.Peer = self
			}
			switch fault {
			case "no_directory", "unsafe_directory", "bad_node", "bad_plan":
				node, plan := strings.Repeat("a", 32), hash([]byte("plan"))
				root := t.TempDir()
				if err := os.Chmod(root, 0700); err != nil {
					t.Fatal(err)
				}
				dir, err := os.Open(root)
				if err != nil {
					t.Fatal(err)
				}
				defer dir.Close()
				switch fault {
				case "no_directory":
					dir = nil
				case "unsafe_directory":
					if err := os.Chmod(root, 0755); err != nil {
						t.Fatal(err)
					}
				case "bad_node":
					node = "bad"
				case "bad_plan":
					plan = "bad"
				}
				if err := endpoint.ServePin(step, dir, node, plan, true); err == nil {
					t.Fatal("invalid custody scope")
				}
				if err := endpoint.ServeWitnessPin(step, dir, node, plan, true); err == nil {
					t.Fatal("invalid witness scope")
				}
				if err := endpoint.ServeIntentPin(step, dir, node, plan, true); err == nil {
					t.Fatal("invalid intent scope")
				}
			default:
				if stream, err := endpoint.AcceptInstaller(step); err == nil || stream != nil {
					t.Fatal("invalid installer scope")
				}
			}
			if err := listener.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			conn, err := listener.AcceptTCP()
			if err != nil {
				t.Fatal("refusal consumed connection", err)
			}
			defer conn.Close()
			if conn.RemoteAddr().String() != queued.LocalAddr().String() {
				t.Fatal("refusal replaced connection")
			}
		})
	}
}

func testUpgradeListenerReuse(t *testing.T, ctx context.Context, endpoint UpgradeListener, dial func() net.Conn, client *tls.Config, self [32]byte, fault string) {
	t.Helper()
	type result struct {
		stream *upgradegrant.OperatorStream
		err    error
	}
	accept := func(step context.Context) <-chan result {
		ch := make(chan result, 1)
		go func() {
			stream, err := endpoint.AcceptInstaller(step)
			ch <- result{stream, err}
		}()
		return ch
	}
	timeout := 8 * time.Second
	if fault == "deadline" {
		timeout = 100 * time.Millisecond
	}
	step, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	pending := accept(step)
	var finishHandshake func()
	switch fault {
	case "cancel_accept":
		select {
		case <-pending:
			t.Fatal("accept returned before cancellation")
		case <-time.After(100 * time.Millisecond):
			cancel()
		}
	case "cancel_handshake":
		// Stop after the server presents its identity but before sending the
		// client certificate. This proves cancellation reaches a live handshake.
		cfg := client.Clone()
		started := make(chan struct{})
		release := make(chan struct{})
		cfg.VerifyConnection = func(tls.ConnectionState) error {
			close(started)
			select {
			case <-release:
			case <-ctx.Done():
			}
			return context.Canceled
		}
		conn := tls.Client(dial(), cfg)
		ended := make(chan error, 1)
		go func() { ended <- conn.HandshakeContext(ctx) }()
		finishHandshake = func() {
			close(release)
			select {
			case <-ended:
			case <-ctx.Done():
				t.Fatal("stalled client")
			}
		}
		select {
		case <-started:
			cancel()
		case err := <-ended:
			t.Fatal("premature handshake exit", err)
		case <-ctx.Done():
			t.Fatal("server handshake did not start")
		}
	}
	select {
	case got := <-pending:
		if got.err == nil || got.stream != nil {
			t.Fatal("released canceled stream")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("cancellation did not interrupt listener")
	}
	if finishHandshake != nil {
		finishHandshake()
	}
	pending = accept(ctx)
	peer, err := upgradegrant.OpenOperatorStream(ctx, tls.Client(dial(), client), self)
	if err != nil {
		t.Fatal("listener could not be reused", err)
	}
	defer peer.Close()
	select {
	case got := <-pending:
		if got.err != nil || got.stream == nil {
			t.Fatal("failed subsequent accept", got.err)
		}
		defer got.stream.Close()
		if err := peer.Write(ctx, []byte("next")); err != nil {
			t.Fatal(err)
		}
		if raw, err := got.stream.Read(ctx); err != nil || string(raw) != "next" {
			t.Fatal("stale stream", err)
		}
	case <-ctx.Done():
		t.Fatal("subsequent accept blocked")
	}
}

func TestUpgradeListenerWitnessPin(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	client, server := custodyTLSFixture(t)
	socket, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	endpoint := UpgradeListener{
		Listener: socket, Identity: server.Certificates[0], Roots: server.ClientCAs,
		Peer: sha256.Sum256(client.Certificates[0].Certificate[0]),
	}
	pin := sha256.Sum256(server.Certificates[0].Certificate[0])
	open := func(step context.Context) (*upgradegrant.CustodyStream, error) {
		conn, err := (&net.Dialer{}).DialContext(step, "tcp4", socket.Addr().String())
		if err != nil {
			return nil, err
		}
		return upgradegrant.OpenCustodyStream(step, tls.Client(conn, client), pin)
	}
	node, plan := strings.Repeat("a", 32), hash([]byte("plan"))
	operator := OperatorPinClient{Node: node, Plan: plan, Open: open}
	type pinClient interface {
		Publish(context.Context, string) error
		Current(context.Context) (string, error)
	}
	roles := []struct {
		name   string
		serve  func(context.Context, *os.File, string, string, bool) error
		client pinClient
	}{
		{"witness", endpoint.ServeWitnessPin, WitnessPinClient(operator)},
		{"operator", endpoint.ServePin, operator},
		{"intent", endpoint.ServeIntentPin, IntentPinClient(operator)},
	}
	// Use the same authenticated peer and plan so only the supervisor's
	// chosen role distinguishes the three kinds of request.
	for _, role := range roles {
		t.Run(role.name, func(t *testing.T) {
			path := t.TempDir()
			if err := os.Chmod(path, 0700); err != nil {
				t.Fatal(err)
			}
			dir, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer dir.Close()
			digest := hash([]byte(role.name))
			exchange := func(allowPublish, wantOK bool, request func() error) {
				t.Helper()
				done := make(chan error, 1)
				go func() { done <- role.serve(ctx, dir, node, plan, allowPublish) }()
				clientErr := request()
				serverErr := <-done
				if ctx.Err() != nil || (clientErr == nil) != wantOK || (serverErr == nil) != wantOK {
					t.Fatalf("want success=%t, client=%v, server=%v", wantOK, clientErr, serverErr)
				}
			}
			var refused []pinClient
			for _, other := range roles {
				if other.name != role.name {
					refused = append(refused, other.client)
				}
			}
			if role.name == "intent" {
				otherNode, otherPlan := IntentPinClient(operator), IntentPinClient(operator)
				otherNode.Node = strings.Repeat("b", 32)
				otherPlan.Plan = hash([]byte("another plan"))
				refused = append(refused, otherNode, otherPlan)
			}
			for _, c := range refused {
				exchange(true, false, func() error { return c.Publish(ctx, digest) })
			}
			exchange(false, false, func() error { return role.client.Publish(ctx, digest) })
			exchange(true, true, func() error { return role.client.Publish(ctx, digest) })
			for _, c := range refused {
				exchange(false, false, func() error {
					got, err := c.Current(ctx)
					if got != "" {
						t.Error("returned a digest outside the provisioned scope")
					}
					return err
				})
			}
			exchange(false, true, func() error {
				got, err := role.client.Current(ctx)
				if got != digest {
					t.Errorf("wrong digest for %s", role.name)
				}
				return err
			})
		})
	}
}
