//go:build integration

package nodeteardown

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/teardownproof/jointtest"
)

type jointCommandCall struct {
	path        string
	body        []byte
	certificate [32]byte
	reply       chan []byte
}

// The bootstrap process is gone. Rebind its exact loopback endpoint with
// the same httptest certificate and require the enrolled peer on every POST.
func startJointCommandServer(t *testing.T, cfg nodeclient.Config, pin jointtest.ClientPin) <-chan jointCommandCall {
	t.Helper()
	calls := make(chan jointCommandCall)
	startJointListener(t, cfg, pin, nil, calls)
	return calls
}

func startJointListener(t *testing.T, cfg nodeclient.Config, pin jointtest.ClientPin, paired http.Handler, calls chan jointCommandCall) *httptest.Server {
	t.Helper()
	address, err := netip.ParseAddrPort(strings.TrimPrefix(cfg.ServerURL, "https://"))
	if err != nil || !address.Addr().IsLoopback() || address.Port() == 0 || cfg.ServerURL != "https://"+address.String() || cfg.ExpectedNodeID != pin.NodeID || pin.Certificate == [32]byte{} {
		t.Fatal("unexpected joint command endpoint or client")
	}
	ca, err := os.ReadFile(cfg.NodeCAFile)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := nodepki.ParseCA(ca)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(issuer)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Host != address.String() || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) != 1 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		leaf := r.TLS.PeerCertificates[0]
		fingerprint := sha256.Sum256(leaf.Raw)
		if fingerprint != pin.Certificate || len(leaf.URIs) != 1 || leaf.URIs[0].String() != "spiffe://shapebox/nodes/"+pin.NodeID {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if paired != nil {
			paired.ServeHTTP(w, r)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16384))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		call := jointCommandCall{r.RequestURI, body, fingerprint, make(chan []byte, 1)}
		select {
		case calls <- call:
		case <-r.Context().Done():
			return
		}
		select {
		case reply := <-call.reply:
			w.Header().Set("Content-Type", "application/json")
			if _, err := w.Write(reply); err != nil {
				t.Error("could not send command response")
			}
		case <-r.Context().Done():
		}
	}))
	if err := server.Listener.Close(); err != nil {
		t.Fatal(err)
	}
	server.Listener, err = net.Listen("tcp", address.String())
	if err != nil {
		t.Fatal(err)
	}
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
	server.StartTLS()
	t.Cleanup(server.Close)
	installed, err := os.ReadFile(cfg.ServerCAFile)
	if err != nil || server.URL != cfg.ServerURL || !bytes.Equal(installed, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})) {
		t.Fatal("restarted command endpoint differs from installed server")
	}
	return server
}

// Keep the wire on the test goroutine. Each client invocation closes its
// state lock before the next one opens the ticketless directory.
func runJointCommands(t *testing.T, ctx context.Context, cfg nodeclient.Config, pin jointtest.ClientPin, calls <-chan jointCommandCall, send, receive func(any)) jointtest.CommandRequest {
	t.Helper()

	var receipt machines.CommandReceipt
	for _, restart := range []bool{false, true} {
		func() {
			ctx, cancel := context.WithCancel(ctx)
			defer cancel()
			client, err := nodeclient.Open(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if err = client.EnsureEnrolled(ctx); err != nil {
				client.Close()
				t.Fatal(err)
			}
			type result struct {
				receipt *machines.CommandReceipt
				err     error
			}
			done := make(chan result, 1)
			finished := make(chan struct{})
			// Join the client even when an exchange fails mid-request.
			defer func() {
				cancel()
				<-finished
			}()
			go func() {
				defer close(finished)
				r, e := client.ReceiveCommand(ctx)
				client.Close()
				done <- result{r, e}
			}()
			exchange := func(action string, request jointtest.CommandRequest, reply any) {
				t.Helper()
				path, body := "/v1/nodes/commands/next", []byte("{}")
				if action == "ack" {
					path = "/v1/nodes/commands/ack"
					body = dvJSON(t, map[string]string{"operation_id": request.OperationID, "command_sha256": request.CommandSHA256})
				}
				select {
				case call := <-calls:
					if call.path != path || !bytes.Equal(call.body, body) {
						t.Fatal("unexpected command request", action)
					}
					if action == "ack" {
						// SQL has not received the acknowledgement yet.
						checkJointCommandFiles(t, cfg.StateDirectory, machines.CommandReceipt{OperationID: request.OperationID, CommandSHA256: request.CommandSHA256})
					}
					request.Action, request.Certificate = action, call.certificate
					send(request)
					receive(reply)
					call.reply <- dvJSON(t, reply)
				case failed := <-done:
					t.Fatal("client stopped before", action, failed.err)
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			}
			action := "next"
			if restart {
				action = "reopen"
			}
			var next struct {
				Command *machines.Command `json:"command"`
			}
			exchange(action, jointtest.CommandRequest{}, &next)
			if restart {
				if next.Command != nil {
					t.Fatal("acknowledged command redelivered")
				}
			} else {
				c := next.Command
				if c == nil || !c.Valid() || c.Version != 1 || c.NodeID != pin.NodeID {
					t.Fatal("unexpected joint create command")
				}
				exchange("ack", jointtest.CommandRequest{OperationID: c.OperationID, CommandSHA256: c.SHA256()}, &receipt)
			}
			select {
			case got := <-done:
				if got.err != nil {
					t.Fatal(got.err)
				}
				receipt.ReceivedAt = receipt.ReceivedAt.UTC()
				if restart && got.receipt != nil || !restart && (got.receipt == nil || *got.receipt != receipt) {
					t.Fatal("command result differs from SQL")
				}
			case <-calls:
				t.Fatal("unexpected additional command request")
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			checkJointCommandFiles(t, cfg.StateDirectory, receipt)
		}()
	}
	return jointtest.CommandRequest{Action: "done", Certificate: pin.Certificate, OperationID: receipt.OperationID, CommandSHA256: receipt.CommandSHA256}
}

func checkJointCommandFiles(t *testing.T, dir string, receipt machines.CommandReceipt) {
	t.Helper()
	inbox := filepath.Join(dir, "command-inbox")
	entries, err := os.ReadDir(inbox)
	want := 2
	if receipt.ReceivedAt.IsZero() {
		want = 1
	}
	if err != nil || len(entries) != want {
		t.Fatal("unexpected persisted command record count", len(entries), err)
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			t.Fatal("unexpected command inbox object")
		}
		data, err := os.ReadFile(filepath.Join(inbox, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		switch entry.Name() {
		case receipt.OperationID + ".command.json":
			if sum(data) != receipt.CommandSHA256 {
				t.Fatal("persisted command differs from assignment")
			}
		case receipt.OperationID + ".receipt.json":
			if want != 2 || !bytes.Equal(data, dvJSON(t, receipt)) {
				t.Fatal("persisted receipt differs from SQL")
			}
		default:
			t.Fatal("unexpected command record")
		}
	}
}
