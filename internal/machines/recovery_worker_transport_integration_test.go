//go:build integration && (darwin || linux)

package machines_test

import (
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/httpapi"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/nodepki"
)

// Use the restored issuer for ticket redemption, heartbeat, command
// receipt and restore authorization over the same TLS endpoint.
func recoveredClient(t *testing.T, db *sql.DB, s *machines.Store, issuer *nodepki.Issuer, backend machines.PublicationBackend) (nodeclient.Config, *x509.Certificate) {
	t.Helper()
	nodes := enrollment.NewStore(db, issuer)
	ticket, err := nodes.Issue(t.Context(), "admin", "lab", "recovery-worker", 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	ca := issuer.CAPEM()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		t.Fatal("invalid fixture issuer")
	}
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	nodeCA := write("node.pem", ca)
	server := httptest.NewUnstartedServer(nil)
	t.Cleanup(server.Close)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: roots}
	addr := server.Listener.Addr().String()
	// The handler receives its dependencies directly. Only the server
	// process would open the configured database and signing key files.
	handler, err := httpapi.NewWithMachines(auth.NewService(db), config.Config{
		Listen: addr, ExternalOrigin: "https://" + addr, DatabaseURLFile: "/unused/database",
		TLSCertFile: "/unused/server.pem", TLSKeyFile: "/unused/server.key",
		NodeCACertFile: nodeCA, NodeCAKeyFile: "/unused/node.key", ExecutionSigningKeyFile: "/unused/signing.key",
		PublicationBackendID: backend.ID, PublicationBackendSHA256: backend.ConfigSHA256, PublicationBackendScope: backend.Scope,
	}, nodes, s)
	if err != nil {
		t.Fatal(err)
	}
	server.Config.Handler = handler
	server.StartTLS()
	cfg := nodeclient.Config{
		ServerURL: server.URL, ServerCAFile: write("server.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})),
		NodeCAFile: nodeCA, TicketFile: write("ticket", []byte(ticket.Token)), StateDirectory: filepath.Join(dir, "state"),
		ExpectedNodeID: ticket.ReservedNodeID, LifecycleReconciliation: true, PublicationReconciliation: true,
		HelperSocket: "/unused/helper.sock", PublicationBackendFile: "/unused/backend.json",
	}
	client, err := nodeclient.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.Enroll(t.Context()); err != nil {
		t.Fatal("replacement worker enrollment", err)
	}
	if err := client.Heartbeat(t.Context()); err != nil {
		t.Fatal("replacement heartbeat", err)
	}
	var der []byte
	if err := db.QueryRowContext(t.Context(), "SELECT certificate_der FROM enrollment_tickets WHERE id=$1 AND node_id=$2 AND consumed_at IS NOT NULL", ticket.ID, ticket.ReservedNodeID).Scan(&der); err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cfg, leaf
}
