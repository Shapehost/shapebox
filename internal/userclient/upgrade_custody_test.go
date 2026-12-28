//go:build linux || darwin

package userclient

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"net"
	"os"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Interrupt only the custodian's acknowledgement. The handshake and request
// reach the real server, which has already synced the independent pin.
type custodyReplyConn struct {
	net.Conn
	lose bool
}

func (c *custodyReplyConn) Write(p []byte) (int, error) {
	if c.lose {
		c.Conn.Close()
		return 0, net.ErrClosed
	}
	return c.Conn.Write(p)
}

func TestUpgradeOperatorCustody(t *testing.T) {
	for _, name := range []string{"retained", "refused", "lost_ack"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			client, server := exchangeTLS(t, "custodian.test", upgradegrant.CustodyALPN)
			clientPin := sha256.Sum256(client.Certificates[0].Certificate[0])
			serverPin := sha256.Sum256(server.Certificates[0].Certificate[0])
			f := coordinatorFixture()
			node, plan := f.Node, f.Pending.Plan
			local, remote := privateDir(t), privateDir(t)
			var replies []<-chan error
			connect := func(writable, lose bool) serviceinstall.OperatorPinClient {
				return serviceinstall.OperatorPinClient{Node: node, Plan: plan, Open: func(step context.Context) (*upgradegrant.CustodyStream, error) {
					left, right := net.Pipe()
					replied := make(chan error, 1)
					replies = append(replies, replied)
					go func() {
						defer right.Close()
						peer := &custodyReplyConn{Conn: right}
						stream, err := upgradegrant.OpenCustodyStream(ctx, tls.Server(peer, server), clientPin)
						if err != nil {
							replied <- err
							return
						}
						defer stream.Close()
						dir, err := os.Open(remote)
						if err != nil {
							replied <- err
							return
						}
						peer.lose = lose
						err = serviceinstall.ServeOperatorPin(ctx, stream, dir, node, plan, writable)
						if e := dir.Close(); err == nil {
							err = e
						}
						replied <- err
					}()
					return upgradegrant.OpenCustodyStream(step, tls.Client(left, client), serverPin)
				}}
			}
			check := func(count int, success bool) {
				t.Helper()
				if len(replies) != count {
					t.Fatal("unexpected custody requests", len(replies), count)
				}
				for _, reply := range replies {
					select {
					case err := <-reply:
						if (err == nil) != success {
							t.Fatal("unexpected custody outcome", err)
						}
					case <-ctx.Done():
						t.Fatal("custody server timed out")
					}
				}
				replies = nil
			}
			dir, err := os.Open(local)
			if err != nil {
				t.Fatal(err)
			}
			writer := connect(name != "refused", name == "lost_ack")
			scenario := "rollback"
			if name != "retained" {
				scenario = "retention_failure"
			}
			var expected upgradegrant.RollbackHeartbeatConfirmation
			runUpgradeOperatorExchange(t, scenario, func(start context.Context, r upgradegrant.RollbackHeartbeatRegistration) (func(context.Context, upgradegrant.RollbackHeartbeatConfirmation) error, error) {
				retain, err := writer.PrepareRetention(start, dir, r)
				if err != nil {
					return nil, err
				}
				return func(step context.Context, c upgradegrant.RollbackHeartbeatConfirmation) error {
					expected = c
					return retain(step, c)
				}, nil
			})
			if err := dir.Close(); err != nil {
				t.Fatal(err)
			}
			if name == "retained" {
				check(3, true)
			} else {
				check(1, false)
			}
			// Recovery reopens the operator directory and uses a read-only peer.
			// An ambiguous publish must never be retried, even when the pin survived.
			reopened, err := os.Open(local)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			reader := connect(false, false).Archive(reopened)
			reader.Publish = nil
			got, err := reader.Load(ctx)
			if name == "refused" {
				if err == nil || got != (upgradegrant.RollbackHeartbeatConfirmation{}) {
					t.Fatal("unpublished confirmation released")
				}
				check(1, false)
				return
			}
			if err != nil || got != expected {
				t.Fatal("cold confirmation did not match the operator's observation", err)
			}
			check(2, true)
		})
	}
}

func listenExchange(t *testing.T, ctx context.Context, host, protocol string) (UpgradeEndpoint, serviceinstall.UpgradeListener) {
	t.Helper()
	client, server := exchangeTLS(t, host, protocol)
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	until, _ := ctx.Deadline()
	if err := l.SetDeadline(until); err != nil {
		t.Fatal(err)
	}
	endpoint := UpgradeEndpoint{
		Address: l.Addr().String(), ServerName: host, Roots: client.RootCAs,
		Identity: client.Certificates[0], Peer: sha256.Sum256(server.Certificates[0].Certificate[0]),
	}
	return endpoint, serviceinstall.UpgradeListener{
		Listener: l, Identity: server.Certificates[0], Roots: server.ClientCAs,
		Peer: sha256.Sum256(client.Certificates[0].Certificate[0]),
	}
}

func exchangePin(ctx context.Context, l serviceinstall.UpgradeListener, remote string, r upgradegrant.RollbackHeartbeatRegistration, publish, lose bool) error {
	dir, err := os.Open(remote)
	if err != nil {
		return err
	}
	defer dir.Close()
	if !lose {
		return l.ServePin(ctx, dir, r.Node, r.Binding.PlanSHA256, publish)
	}
	// Only the interrupted acknowledgement needs a wrapped connection.
	conn, err := l.Listener.Accept()
	if err != nil {
		return err
	}
	peer := &custodyReplyConn{Conn: conn}
	server := &tls.Config{
		Certificates: []tls.Certificate{l.Identity}, ClientCAs: l.Roots, ClientAuth: tls.RequireAndVerifyClientCert,
		NextProtos: []string{upgradegrant.CustodyALPN}, MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true,
	}
	stream, err := upgradegrant.OpenCustodyStream(ctx, tls.Server(peer, server), l.Peer)
	if err != nil {
		return err
	}
	defer stream.Close()
	peer.lose = true
	return serviceinstall.ServeOperatorPin(ctx, stream, dir, r.Node, r.Binding.PlanSHA256, publish)
}

func TestUpgradeOperatorEndpointExchange(t *testing.T) {
	for _, name := range []string{"forward", "wrong_peer", "wrong_client", "rollback", "refused", "wrong_custody_client", "lost_ack"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			scenario := name
			badInstallerLink := name == "wrong_peer" || name == "wrong_client"
			if badInstallerLink {
				scenario = "forward"
			}
			ex := newOperatorExchange(t, ctx, scenario)
			endpoint, installer := listenExchange(t, ctx, "installer.test", upgradegrant.OperatorALPN)
			cfg := UpgradeOperatorConfig{Installer: endpoint}
			if name == "wrong_peer" {
				cfg.Installer.Peer[0] ^= 1
			} else if name == "wrong_client" {
				installer.Peer[0] ^= 1
			}
			var local string
			reads := 0
			replies := make(chan error, 5)
			if r := ex.reviewed.Rollback; r != nil {
				remote := privateDir(t)
				local = privateDir(t)
				dir, err := os.Open(local)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { dir.Close() })
				cfg.Archive = dir
				cfg.Observe = func(context.Context) (string, error) {
					reads++
					return ex.poll.Invocation, nil
				}
				custody, custodian := listenExchange(t, ctx, "custodian.test", upgradegrant.CustodyALPN)
				cfg.Custodian = custody
				// Only the first connection may publish. Every subsequent
				// connection, including cold recovery, is read-only.
				count := map[string]int{"rollback": 5, "lost_ack": 3, "refused": 2, "wrong_custody_client": 2}[name]
				go func() {
					for i := 0; i < count; i++ {
						listener := custodian
						if i == 0 && name == "wrong_custody_client" {
							// Restore the correct client pin for read-only recovery.
							listener.Peer[0] ^= 1
						}
						replies <- exchangePin(ctx, listener, remote, *r, i == 0 && name != "refused", i == 0 && name == "lost_ack")
					}
				}()
			}
			done := make(chan exchangeOutcome, 1)
			go func() {
				stream, err := installer.AcceptInstaller(ctx)
				if err != nil {
					done <- exchangeOutcome{err: err}
					return
				}
				done <- ex.install(ctx, stream)
			}()
			err := ex.client.RunUpgradeOperator(ctx, ex.reviewed, cfg)
			got := <-done
			if ctx.Err() != nil {
				t.Fatal("endpoint exchange timed out")
			}
			if badInstallerLink {
				if err == nil || got.err == nil || got.armed || ex.registrations.Load() != 0 || ex.polls.Load() != 0 {
					t.Fatal("unverified installer connection reached control plane")
				}
				return
			}
			if !got.armed || ex.registrations.Load() != 1 || ex.polls.Load() != 1 || ex.sessions.Load() < 5 {
				t.Fatal("missing authenticated registration or consumption", err, got.err)
			}
			unpublished := name == "refused" || name == "wrong_custody_client"
			if unpublished || name == "lost_ack" {
				if err == nil || got.err == nil || got.result != (upgradegrant.CoordinationResult{}) {
					t.Fatal("released confirmation without custody acknowledgement")
				}
			} else if err != nil || got.err != nil || got.result.ID == ex.poll.ID {
				t.Fatal("failed exchange or exposed control-plane handle", err, got.err)
			}
			if f := ex.request.Forward; f != nil {
				if got.result.Forward == nil || !got.result.Forward.Matches(f.HeartbeatAttempt) || got.result.Rollback != nil {
					t.Fatal("incorrect forward confirmation")
				}
				return
			}
			check := func(n int, success bool) {
				t.Helper()
				for range n {
					select {
					case err := <-replies:
						if (err == nil) != success {
							t.Fatal("unexpected custody reply", err)
						}
					case <-ctx.Done():
						t.Fatal("custody exchange timed out")
					}
				}
			}
			if name == "rollback" {
				check(3, true)
				if reads < 3 || got.result.Rollback == nil || got.result.Forward != nil {
					t.Fatal("missing independently observed rollback")
				}
			} else {
				check(1, false)
			}
			if err := cfg.Archive.Close(); err != nil {
				t.Fatal(err)
			}
			dir, err := os.Open(local)
			if err != nil {
				t.Fatal(err)
			}
			defer dir.Close()
			r := ex.reviewed.Rollback
			reader := serviceinstall.OperatorPinClient{Node: r.Node, Plan: r.Binding.PlanSHA256, Open: cfg.Custodian.OpenCustody}
			archive := reader.Archive(dir)
			archive.Publish = nil
			endpointRead, operatorRead := listenExchange(t, ctx, "confirmation.test", upgradegrant.ConfirmationALPN)
			read, err := endpointRead.ConfirmationReader(*r, endpoint.Peer, installer.Peer, cfg.Custodian.Peer, sha256.Sum256(cfg.Custodian.Identity.Certificate[0]))
			if err != nil {
				t.Fatal(err)
			}
			served := make(chan error, 1)
			go func() { served <- operatorRead.ServeConfirmation(ctx, *r, archive) }()
			saved, err := read(ctx)
			if (<-served == nil) == unpublished {
				t.Fatal("unexpected confirmation server result")
			}
			if unpublished {
				check(1, false)
				if err == nil || saved != (upgradegrant.RollbackHeartbeatConfirmation{}) {
					t.Fatal("recovered unpinned confirmation")
				}
				return
			}
			check(2, true)
			if err != nil || !saved.Matches(*r, ex.poll.Invocation) || name == "rollback" && saved != *got.result.Rollback {
				t.Fatal("cold recovery disagreed with rollback", err)
			}
		})
	}
}

func TestUpgradeConfirmationReader(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	ex := newOperatorExchange(t, ctx, "rollback")
	e, _ := listenExchange(t, ctx, "confirmation.test", upgradegrant.ConfirmationALPN)
	local := sha256.Sum256(e.Identity.Certificate[0])
	if err := e.Prepare(nil); err == nil {
		t.Fatal("accepted nil endpoint pin set")
	}
	for _, name := range []string{"missing", "empty", "duplicate", "peer", "local", "enrolled_peer", "enrolled_local", "expired", "future", "invalid", "unbounded", "canceled"} {
		t.Run(name, func(t *testing.T) {
			r := *ex.reviewed.Rollback
			pins := [][32]byte{{2}, {3}, {4}, {5}}
			switch name {
			case "missing":
				pins = pins[:3]
			case "empty":
				pins[0] = [32]byte{}
			case "duplicate":
				pins[1] = pins[0]
			case "peer":
				pins[0] = e.Peer
			case "local":
				pins[0] = local
			case "enrolled_peer":
				r.Certificate = e.Peer
			case "enrolled_local":
				r.Certificate = local
			case "expired":
				r.Expires = time.Now().Add(-time.Second).Truncate(time.Second)
			case "future":
				r.RollbackIntent = time.Now().Add(time.Minute)
			case "invalid":
				r.Generation = r.SourceGeneration
			}
			read, err := e.ConfirmationReader(r, pins...)
			if name == "unbounded" || name == "canceled" {
				if err != nil {
					t.Fatal(err)
				}
				step := context.Background()
				if name == "canceled" {
					c, stop := context.WithCancel(ctx)
					stop()
					step = c
				}
				if got, err := read(step); err == nil || got != (upgradegrant.RollbackHeartbeatConfirmation{}) {
					t.Fatal("accepted unusable context")
				}
			} else if err == nil || read != nil {
				t.Fatal("accepted invalid confirmation scope")
			}
		})
	}
}
