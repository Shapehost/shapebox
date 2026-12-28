//go:build integration

package nodeteardown

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/teardownproof/jointtest"
)

type jointEnrollmentServer struct {
	url       string
	ca        []byte
	requests  chan []byte
	responses chan jointtest.Issued
}

const localTicket = "joint-loopback-only"

// The loopback server accepts a dummy ticket. Only the public CSR
// goes to the SQL supervisor for redemption.
func startJointEnrollment(t *testing.T) jointEnrollmentServer {
	t.Helper()
	requests := make(chan []byte)
	responses := make(chan jointtest.Issued, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		if r.Method != http.MethodPost || r.URL.Path != "/v1/node-enrollments/redeem" ||
			json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&body) != nil || body["token"] != localTicket {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		csr := []byte(body["csr_pem"])
		if _, err := nodepki.ParseCSR(csr); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		select {
		case requests <- csr:
		case <-r.Context().Done():
			return
		}
		select {
		case result := <-responses:
			w.Header().Set("Content-Type", "application/json")
			if json.NewEncoder(w).Encode(result) != nil {
				t.Error("could not send enrollment response")
			}
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(server.Close)
	return jointEnrollmentServer{url: server.URL, ca: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), requests: requests, responses: responses}
}

func (server jointEnrollmentServer) configure(t *testing.T, f *fixture, node string, ca []byte) {
	t.Helper()
	cfg, err := nodeclient.LoadConfig(f.ip.NodeConfig.Path)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ServerURL, cfg.ExpectedNodeID = server.url, node
	raw := dvJSON(t, cfg)
	f.ip.NodeConfig.SHA256 = sum(raw)
	f.write(f.ip.NodeConfig.Path, raw, 0600, 0, 0)
	f.nodeCA, f.server = ca, server.ca
	f.ip.NodeCA.SHA256, f.ip.ServerCA.SHA256 = sum(ca), sum(server.ca)
	f.write(f.ip.NodeCA.Path, ca, 0600, 0, 0)
	f.write(f.ip.ServerCA.Path, server.ca, 0600, 0, 0)
}

func (server jointEnrollmentServer) enroll(t *testing.T, ctx context.Context, f *fixture, node string, ca []byte, redeem func([]byte) jointtest.Issued) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	nodeCA := f.host(serviceinstall.TeardownConfigRoot + "/node-ca.pem")
	installed, err := os.ReadFile(nodeCA)
	must(err)
	if !bytes.Equal(installed, ca) || f.ip.NodeCA.SHA256 != sha(ca) {
		t.Fatal("installed issuer differs from enrollment CA")
	}
	// Keep the test client's private files separate from the service UID
	// until the ticketless client has validated its durable identity.
	dir := t.TempDir()
	config, err := nodeclient.LoadConfig(f.host(serviceinstall.TeardownConfigRoot + "/node.json"))
	must(err)
	if config.ServerURL != server.url || config.ExpectedNodeID != node {
		t.Fatal("unexpected installed enrollment endpoint or node")
	}
	// Resolve the credential and state paths directly in the isolated
	// fixture because systemd has not mounted the service directories.
	config.ServerCAFile = f.host(serviceinstall.TeardownConfigRoot + "/server-ca.pem")
	config.NodeCAFile = nodeCA
	config.TicketFile = filepath.Join(dir, "ticket")
	config.StateDirectory = filepath.Join(dir, "state")
	must(os.WriteFile(config.TicketFile, []byte(localTicket), 0600))
	client, err := nodeclient.Open(config)
	must(err)
	func() {
		defer client.Close()
		enrollCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- client.EnsureEnrolled(enrollCtx) }()
		select {
		case csr := <-server.requests:
			server.responses <- redeem(csr)
		case err := <-done:
			t.Fatal("node client exited before redemption", err)
		}
		must(<-done)
	}()
	must(os.Remove(config.TicketFile))
	path := filepath.Join(config.StateDirectory, "identity.json")
	original, err := os.ReadFile(path)
	must(err)
	defer clear(original)
	reopened, err := nodeclient.Open(config)
	must(err)
	err = reopened.EnsureEnrolled(ctx)
	reopened.Close()
	must(err)
	after, err := os.ReadFile(path)
	must(err)
	defer clear(after)
	if !bytes.Equal(original, after) {
		t.Fatal("ticketless restart changed the enrolled identity")
	}
	// Include the service lock in the original inventory. The later
	// read-only client must never create it or replace a missing identity.
	f.write(f.ip.Config.Installer.DataDir+"/service-agent/lock", nil, 0600, int(serviceinstall.UID), int(serviceinstall.GID))
	f.write(f.ip.Config.Installer.DataDir+"/service-agent/identity.json", original, 0600, int(serviceinstall.UID), int(serviceinstall.GID))
}
