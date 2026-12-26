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
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestUpgradeListenerConfirmation(t *testing.T) {
	for _, name := range []string{
		"confirmed", "late_publication", "lost_custody", "pin_drift", "file_drift", "missing_record", "registration_drift", "request_drift",
		"writer", "no_reader", "no_directory", "unsafe_directory", "wrong_node", "wrong_plan", "expired", "future", "enrolled_peer", "enrolled_server",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			root := t.TempDir()
			if err := os.Chmod(root, 0700); err != nil {
				t.Fatal(err)
			}
			dir, err := os.Open(root)
			if err != nil {
				t.Fatal(err)
			}
			defer dir.Close()
			now := time.Now().UTC().Truncate(time.Second)
			r := upgradegrant.RollbackHeartbeatRegistration{
				Node: strings.Repeat("a", 32), Certificate: [32]byte{1}, Expires: now.Add(time.Hour), Sequence: 3,
				Generation: hash([]byte("restored")), SourceGeneration: hash([]byte("source")),
				Binding:          upgradegrant.ReplayBinding{FromReceiptSHA256: hash([]byte("old")), PlanSHA256: hash([]byte("plan")), AuthorizationSHA256: hash([]byte("auth"))},
				IssuerHeadSHA256: hash([]byte("head")), RollbackIntentSHA256: hash([]byte("intent")),
				Intent: now.Add(-time.Hour), RollbackIntent: now.Add(-time.Minute),
			}
			expected := upgradegrant.RollbackHeartbeatConfirmation{Registration: r, Invocation: strings.Repeat("b", 32), AcceptedAt: now.Add(-123 * time.Nanosecond)}
			archive := OperatorConfirmationArchive{Directory: dir, Node: r.Node, Plan: r.Binding.PlanSHA256}
			pin, err := archive.storeForAttempt().store(ctx, expected)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(root, archive.Plan+".confirmation")
			reads := 0
			archive.Current = func(context.Context) (string, error) {
				reads++
				if name == "lost_custody" {
					return "", os.ErrNotExist
				}
				if reads == 2 {
					switch name {
					case "pin_drift":
						return hash([]byte("different")), nil
					case "file_drift":
						if err := os.WriteFile(path, []byte("changed"), 0600); err != nil {
							t.Error(err)
						}
					}
				}
				return pin, nil
			}
			client, server := custodyTLSFixture(t)
			client.NextProtos = []string{upgradegrant.ConfirmationALPN}
			socket, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer socket.Close()
			endpoint := UpgradeListener{
				Listener: socket, Identity: server.Certificates[0], Roots: server.ClientCAs,
				Peer: sha256.Sum256(client.Certificates[0].Certificate[0]),
			}
			serverPin := sha256.Sum256(server.Certificates[0].Certificate[0])
			preflight := true
			switch name {
			case "writer":
				archive.Publish = func(context.Context, string) error {
					t.Error("attempted publication")
					return nil
				}
			case "no_reader":
				archive.Current = nil
			case "no_directory":
				archive.Directory = nil
			case "unsafe_directory":
				if err := os.Chmod(root, 0755); err != nil {
					t.Fatal(err)
				}
			case "wrong_node":
				archive.Node = strings.Repeat("c", 32)
			case "wrong_plan":
				archive.Plan = hash([]byte("other"))
			case "expired":
				r.Expires = now
			case "future":
				r.RollbackIntent = now.Add(time.Minute)
			case "enrolled_peer":
				r.Certificate = endpoint.Peer
			case "enrolled_server":
				r.Certificate = serverPin
			default:
				preflight = false
			}
			conn, err := (&net.Dialer{}).DialContext(ctx, "tcp4", socket.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if preflight {
				if _, err := conn.Write([]byte("not TLS")); err != nil {
					t.Fatal(err)
				}
				if endpoint.ServeConfirmation(ctx, r, archive) != ErrRecoveryRequired || reads != 0 {
					t.Fatal("invalid confirmation scope accepted")
				}
				if err := socket.SetDeadline(time.Now().Add(time.Second)); err != nil {
					t.Fatal(err)
				}
				queued, err := socket.AcceptTCP()
				if err != nil {
					t.Fatal("preflight consumed a connection", err)
				}
				queued.Close()
				return
			}
			wantReads := 2
			switch name {
			case "late_publication":
				if err := os.Rename(path, path+".pending"); err != nil {
					t.Fatal(err)
				}
				client.VerifyConnection = func(tls.ConnectionState) error {
					return os.Rename(path+".pending", path)
				}
			case "missing_record":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				wantReads = 0
			case "lost_custody":
				wantReads = 1
			case "registration_drift":
				r.Sequence++
			}
			request := r
			if name == "request_drift" {
				request.Generation = hash([]byte("other generation"))
				wantReads = 0
			}
			done := make(chan error, 1)
			go func() { done <- endpoint.ServeConfirmation(ctx, r, archive) }()
			got, clientErr := upgradegrant.ReadConfirmation(ctx, tls.Client(conn, client), serverPin, request)
			serverErr := <-done
			if ctx.Err() != nil || reads != wantReads {
				t.Fatalf("custody reads=%d, context=%v", reads, ctx.Err())
			}
			if name == "confirmed" || name == "late_publication" {
				if clientErr != nil || serverErr != nil || got != expected {
					t.Fatalf("incorrect confirmation, client=%v server=%v", clientErr, serverErr)
				}
			} else if clientErr == nil || serverErr != ErrRecoveryRequired || got != (upgradegrant.RollbackHeartbeatConfirmation{}) {
				t.Fatal("released uncertain confirmation")
			}
		})
	}
}
