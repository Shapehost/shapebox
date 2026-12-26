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

type exchangeListener struct {
	*net.TCPListener
	server *tls.Config
	pin    [32]byte
}

func listenExchange(t *testing.T, ctx context.Context, host, protocol string) (UpgradeEndpoint, exchangeListener) {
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
	return endpoint, exchangeListener{l, server, sha256.Sum256(client.Certificates[0].Certificate[0])}
}

func (l exchangeListener) servePin(ctx context.Context, remote string, r upgradegrant.RollbackHeartbeatRegistration, publish, lose bool) error {
	conn, err := l.Accept()
	if err != nil {
		return err
	}
	peer := &custodyReplyConn{Conn: conn}
	stream, err := upgradegrant.OpenCustodyStream(ctx, tls.Server(peer, l.server), l.pin)
	if err != nil {
		return err
	}
	defer stream.Close()
	dir, err := os.Open(remote)
	if err != nil {
		return err
	}
	defer dir.Close()
	peer.lose = lose
	return serviceinstall.ServeOperatorPin(ctx, stream, dir, r.Node, r.Binding.PlanSHA256, publish)
}

func TestUpgradeOperatorEndpointExchange(t *testing.T) {
	for _, name := range []string{"forward", "wrong_peer", "rollback", "refused", "lost_ack"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			scenario := name
			if name == "wrong_peer" {
				scenario = "forward"
			}
			ex := newOperatorExchange(t, ctx, scenario)
			endpoint, installer := listenExchange(t, ctx, "installer.test", upgradegrant.OperatorALPN)
			cfg := UpgradeOperatorConfig{Installer: endpoint}
			if name == "wrong_peer" {
				cfg.Installer.Peer[0] ^= 1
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
				count := map[string]int{"rollback": 5, "lost_ack": 3, "refused": 2}[name]
				go func() {
					for i := 0; i < count; i++ {
						replies <- custodian.servePin(ctx, remote, *r, i == 0 && name != "refused", i == 0 && name == "lost_ack")
					}
				}()
			}
			done := make(chan exchangeOutcome, 1)
			go func() {
				conn, err := installer.Accept()
				if err != nil {
					done <- exchangeOutcome{err: err}
					return
				}
				stream, err := upgradegrant.OpenOperatorStream(ctx, tls.Server(conn, installer.server), installer.pin)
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
			if name == "wrong_peer" {
				if err == nil || got.err == nil || got.armed || ex.registrations.Load() != 0 || ex.polls.Load() != 0 {
					t.Fatal("unreviewed installer reached control plane")
				}
				return
			}
			if !got.armed || ex.registrations.Load() != 1 || ex.polls.Load() != 1 || ex.sessions.Load() < 5 {
				t.Fatal("missing authenticated registration or consumption", err, got.err)
			}
			if name == "refused" || name == "lost_ack" {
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
			reader := serviceinstall.OperatorPinClient{Node: r.Node, Plan: r.Binding.PlanSHA256, Open: cfg.Custodian.openCustody}
			archive := reader.Archive(dir)
			archive.Publish = nil
			saved, err := archive.Load(ctx)
			if name == "refused" {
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
