//go:build linux || darwin

package serviceinstall

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestCustodyListenerPublication(t *testing.T) {
	for _, role := range []string{"confirmation", "witness", "intent"} {
		for _, scenario := range []string{"publication_while_waiting", "existing_pin_replaced", "writer_directory_change", "unsafe_reader_directory"} {
			t.Run(role+"/"+scenario, func(t *testing.T) {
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
				client, server := custodyTLSFixture(t)
				socket, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				defer socket.Close()
				listener := UpgradeListener{
					Listener: socket, Identity: server.Certificates[0], Roots: server.ClientCAs,
					Peer: sha256.Sum256(client.Certificates[0].Certificate[0]),
				}
				pin := sha256.Sum256(server.Certificates[0].Certificate[0])
				store := operatorPinStore{dir: dir, node: strings.Repeat("a", 32), plan: hash([]byte("plan")), syncFile: (*os.File).Sync}
				c := OperatorPinClient{Node: store.node, Plan: store.plan, Open: func(step context.Context) (*upgradegrant.CustodyStream, error) {
					conn, err := (&net.Dialer{}).DialContext(step, "tcp4", socket.Addr().String())
					if err != nil {
						return nil, err
					}
					return upgradegrant.OpenCustodyStream(step, tls.Client(conn, client), pin)
				}}
				serve, publish, current := listener.ServePin, c.Publish, c.Current
				if role == "witness" {
					store.role = witnessPin
					serve, publish, current = listener.ServeWitnessPin, WitnessPinClient(c).Publish, WitnessPinClient(c).Current
				}
				if role == "intent" {
					store.role = intentPin
					serve, publish, current = listener.ServeIntentPin, IntentPinClient(c).Publish, IntentPinClient(c).Current
				}
				writer := scenario == "writer_directory_change"
				digest := hash([]byte("committed"))
				target := filepath.Join(root, store.filename())
				replacement := target + ".replacement"
				if scenario == "existing_pin_replaced" {
					if err := store.publish(ctx, digest); err != nil {
						t.Fatal(err)
					}
					raw, err := os.ReadFile(target)
					if err != nil {
						t.Fatal(err)
					}
					// Keep the bytes identical and change only the file identity.
					if err := os.WriteFile(replacement, raw, 0600); err != nil {
						t.Fatal(err)
					}
				}
				// The server has already sampled the directory and cannot finish
				// the handshake until this independent publication completes.
				changed := false
				client.VerifyConnection = func(tls.ConnectionState) error {
					if scenario == "existing_pin_replaced" {
						if err := os.Rename(replacement, target); err != nil {
							return err
						}
						changed = true
						return nil
					}
					other := store
					if writer {
						// Leave the target free so duplicate refusal cannot mask drift.
						other.plan = hash([]byte("another plan"))
					}
					if err := other.publish(ctx, digest); err != nil {
						return err
					}
					if scenario == "unsafe_reader_directory" {
						if err := os.Chmod(root, 0755); err != nil {
							return err
						}
					}
					changed = true
					return nil
				}
				done := make(chan error, 1)
				go func() { done <- serve(ctx, dir, store.node, store.plan, writer) }()
				var got string
				if writer {
					err = publish(ctx, digest)
				} else {
					got, err = current(ctx)
				}
				serverErr := <-done
				if !changed || ctx.Err() != nil {
					t.Fatalf("handshake fixture failed, changed=%t context=%v", changed, ctx.Err())
				}
				if scenario == "publication_while_waiting" {
					if err != nil || serverErr != nil || got != digest {
						t.Fatalf("lost committed pin, client=%v server=%v", err, serverErr)
					}
					return
				}
				if err == nil || serverErr != ErrRecoveryRequired || got != "" {
					t.Fatalf("accepted directory change, client=%v server=%v", err, serverErr)
				}
				if writer {
					if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
						t.Fatal("writer target was not left absent", err)
					}
				}
			})
		}
	}
}
