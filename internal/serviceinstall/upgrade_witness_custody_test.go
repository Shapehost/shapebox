//go:build linux || darwin

package serviceinstall

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Fail the server's first application write after the TLS handshake.
// The real custodian must already have published and read back the pin.
type witnessReplyConn struct {
	net.Conn
	drop atomic.Bool
}

func (c *witnessReplyConn) Write(b []byte) (int, error) {
	if c.drop.Load() {
		return 0, net.ErrClosed
	}
	return c.Conn.Write(b)
}

func TestWitnessPinCustody(t *testing.T) {
	clientTLS, serverTLS := custodyTLSFixture(t)
	clientPin := sha256.Sum256(clientTLS.Certificates[0].Certificate[0])
	serverPin := sha256.Sum256(serverTLS.Certificates[0].Certificate[0])
	s, head, first, _ := rollbackSuccessorFixture(t, "/var/lib/test-service-data", 1, 12)
	modern := modernRollbackObservationFixture(t, head.Proofs[0], first["receipt.json"], hash([]byte("issuer")))
	node, plan := s.NodeID, modern.baseline.plan
	raw, err := encodeRollbackObservation(node, plan, modern)
	if err != nil {
		t.Fatal(err)
	}
	digest, other := hash(raw), hash([]byte("operator confirmation"))
	for _, fault := range []string{"cold_reopen", "missing_pin", "lost_ack", "read_only", "wrong_node", "wrong_plan",
		"operator_to_witness", "witness_to_operator", "coexistence", "copied_operator_pin", "copied_witness_pin", "duplicate"} {
		t.Run(fault, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			local, remote := t.TempDir(), t.TempDir()
			must(os.Chmod(local, 0700))
			must(os.Chmod(remote, 0700))
			health := filepath.Join(remote, plan+".health.pin")
			confirmation := filepath.Join(remote, plan+".pin")
			listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			must(err)
			defer listener.Close()
			end, _ := ctx.Deadline()
			must(listener.SetDeadline(end))
			var replies []<-chan error
			// Bind the role, access and scope on the server independently.
			// Each exchange reopens its directory and both sides of the TLS stream.
			connect := func(serve func(context.Context, *upgradegrant.CustodyStream, *os.File, string, string, bool) error, allow, lose bool) func(context.Context) (*upgradegrant.CustodyStream, error) {
				return func(step context.Context) (*upgradegrant.CustodyStream, error) {
					conn, err := (&net.Dialer{}).DialContext(step, "tcp4", listener.Addr().String())
					if err != nil {
						return nil, err
					}
					peer, err := listener.AcceptTCP()
					if err != nil {
						conn.Close()
						return nil, err
					}
					reply := make(chan error, 1)
					replies = append(replies, reply)
					go func() {
						defer peer.Close()
						wire := &witnessReplyConn{Conn: peer}
						stream, err := upgradegrant.OpenCustodyStream(ctx, tls.Server(wire, serverTLS), clientPin)
						if err != nil {
							reply <- err
							return
						}
						defer stream.Close()
						wire.drop.Store(lose)
						dir, err := os.Open(remote)
						if err != nil {
							reply <- err
							return
						}
						err = serve(ctx, stream, dir, node, plan, allow)
						if closeErr := dir.Close(); err == nil {
							err = closeErr
						}
						reply <- err
					}()
					return upgradegrant.OpenCustodyStream(step, tls.Client(conn, clientTLS), serverPin)
				}
			}
			check := func(count int, ok bool) {
				t.Helper()
				if len(replies) != count {
					t.Fatal("unexpected exchange count", len(replies), count)
				}
				for _, reply := range replies {
					select {
					case err := <-reply:
						if (err == nil) != ok {
							t.Fatal("unexpected custodian outcome", err)
						}
					case <-ctx.Done():
						t.Fatal("custodian did not finish")
					}
				}
				replies = nil
			}
			writer := WitnessPinClient{Node: node, Plan: plan, Open: connect(ServeWitnessPin, fault != "read_only", fault == "lost_ack")}
			reader := WitnessPinClient{Node: node, Plan: plan, Open: connect(ServeWitnessPin, false, false)}
			operator := OperatorPinClient{Node: node, Plan: plan, Open: connect(ServeOperatorPin, true, false)}
			empty := func() {
				t.Helper()
				entries, err := os.ReadDir(remote)
				must(err)
				if len(entries) != 0 {
					t.Fatal("refusal created a pin")
				}
			}
			switch fault {
			case "operator_to_witness":
				operator.Open = writer.Open
				if operator.Publish(ctx, digest) == nil {
					t.Fatal("operator published to witness")
				}
				check(1, false)
				empty()
				return
			case "witness_to_operator":
				writer.Open = operator.Open
				if writer.Publish(ctx, digest) == nil {
					t.Fatal("witness published to operator")
				}
				check(1, false)
				empty()
				return
			case "coexistence":
				must(operator.Publish(ctx, other))
				check(1, true)
			}
			dir, err := os.Open(local)
			must(err)
			archive := writer.archive(dir)
			err = archive.retain(ctx, modern)
			if fault == "lost_ack" || fault == "read_only" {
				if err != ErrRecoveryRequired || archive.retain(ctx, modern) != ErrRecoveryRequired {
					t.Fatal("accepted uncertain publication or allowed a retry")
				}
				check(1, false)
			} else {
				must(err)
				check(3, true)
			}
			must(dir.Close())
			if fault == "read_only" {
				empty()
				return
			}
			data, err := os.ReadFile(health)
			must(err)
			var stored storedOperatorPin
			if !canonicalUpgradeRecord(string(data), &stored) || stored != (storedOperatorPin{Version: 2, Node: node, Plan: plan, Digest: digest}) {
				t.Fatal("unexpected witness pin record")
			}
			switch fault {
			case "missing_pin":
				must(os.Remove(health))
			case "wrong_node":
				reader.Node = strings.Repeat("0", 32)
				if reader.Node == node {
					reader.Node = strings.Repeat("1", 32)
				}
			case "wrong_plan":
				reader.Plan = hash([]byte("different plan"))
			case "duplicate":
				if writer.Publish(ctx, other) == nil {
					t.Fatal("replaced existing witness pin")
				}
				check(1, false)
			case "coexistence":
				got, err := operator.Current(ctx)
				if err != nil || got != other {
					t.Fatal("operator lost its own pin", err)
				}
				check(1, true)
				// Both namespaces are populated, so a failed read cannot
				// be explained by an absent pin.
				wrongOperator, wrongWitness := operator, reader
				wrongOperator.Open, wrongWitness.Open = reader.Open, operator.Open
				if got, err := wrongOperator.Current(ctx); err == nil || got != "" {
					t.Fatal("operator read through the witness channel")
				}
				if got, err := wrongWitness.Current(ctx); err == nil || got != "" {
					t.Fatal("witness read through the operator channel")
				}
				check(2, false)
			case "copied_operator_pin":
				// Even an identical digest under the same plan is a different role.
				must(operator.Publish(ctx, digest))
				check(1, true)
				copied, err := os.ReadFile(confirmation)
				must(err)
				must(os.WriteFile(health, copied, 0600))
			case "copied_witness_pin":
				must(os.WriteFile(confirmation, data, 0600))
				if got, err := operator.Current(ctx); err == nil || got != "" {
					t.Fatal("operator accepted a witness record")
				}
				check(1, false)
			}
			reopened, err := os.Open(local)
			must(err)
			defer reopened.Close()
			cold := rollbackWitnessArchive{dir: reopened, node: node, plan: plan, current: reader.Current}
			got, err := cold.load(ctx)
			switch fault {
			case "missing_pin", "wrong_node", "wrong_plan", "copied_operator_pin":
				if err != ErrRecoveryRequired || got != (rollbackWitnessEvidence{}) {
					t.Fatal("released unverified evidence")
				}
				check(1, false)
				if fault == "missing_pin" {
					empty()
				}
			default:
				if err != nil || got != modern {
					t.Fatal("cold witness verification failed", err)
				}
				check(2, true)
			}
		})
	}
}
