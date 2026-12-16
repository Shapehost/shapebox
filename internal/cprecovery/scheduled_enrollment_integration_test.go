package cprecovery

import (
	"bytes"
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/nodepki"
)

// Keep the old node's credentials only in memory for refusal probes.
type scheduledSourceNode struct {
	identity enrollment.Identity
	agentKey []byte
	pending  string
}

// Exercise the running control plane after source loss. Issue via the store
// as the fixture administrator. Only the server can sign the replacement.
func scheduledEnrollment(t *testing.T, ctx context.Context, db *sql.DB, prior scheduledSourceNode, cfg config.Config, client *http.Client, transport *http.Transport) {
	t.Helper()
	post := func(c *http.Client, path string, input any, want int, output any) error {
		t.Helper()
		raw, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.ExternalOrigin+path, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 32769))
		if err != nil || len(body) > 32768 || resp.StatusCode != want || json.Unmarshal(body, output) != nil {
			t.Fatalf("unexpected %s response, status %d", path, resp.StatusCode)
		}
		return nil
	}
	key, csr, err := nodepki.GenerateAgentCSR()
	if err != nil {
		t.Fatal(err)
	}
	const redeem = "/v1/node-enrollments/redeem"
	claim := func(token string, request []byte) map[string]string {
		return map[string]string{"token": token, "csr_pem": string(request)}
	}
	var refused struct {
		Error string `json:"error"`
	}
	if err = post(client, redeem, claim(prior.pending, csr), http.StatusConflict, &refused); err != nil || refused.Error != "unavailable" {
		t.Fatal("pending source ticket was not fenced", err)
	}
	ticket, err := enrollment.NewStore(db, nil).Issue(ctx, "admin", "lab", "replacement", time.Minute)
	if err != nil || ticket.Token == "" || ticket.ReservedNodeID == "" || ticket.ReservedNodeID == prior.identity.NodeID {
		t.Fatal("fresh enrollment ticket", err)
	}
	type issued struct {
		ID   string `json:"node_id"`
		Pool string `json:"pool"`
		Cert string `json:"certificate_pem"`
		CA   string `json:"ca_pem"`
	}
	var identity, replay issued
	if err = post(client, redeem, claim(ticket.Token, csr), http.StatusOK, &identity); err != nil {
		t.Fatal(err)
	}
	ca, err := os.ReadFile(cfg.NodeCACertFile)
	if err != nil || identity.ID != ticket.ReservedNodeID || identity.Pool != "lab" || identity.CA != string(ca) || bytes.Equal(ca, prior.identity.CAPEM) {
		t.Fatal("unexpected replacement node or issuer", err)
	}
	// Same-CSR retry is idempotent. A different key must not consume
	// the ticket a second time.
	if err = post(client, redeem, claim(ticket.Token, csr), http.StatusOK, &replay); err != nil || replay != identity {
		t.Fatal("replacement enrollment changed on exact replay", err)
	}
	_, other, err := nodepki.GenerateAgentCSR()
	if err != nil {
		t.Fatal(err)
	}
	if err = post(client, redeem, claim(ticket.Token, other), http.StatusConflict, &refused); err != nil || refused.Error != "conflict" {
		t.Fatal("replacement ticket reused for another CSR", err)
	}
	heartbeat := func(cert, key []byte) error {
		t.Helper()
		pair, err := tls.X509KeyPair(cert, key)
		if err != nil {
			t.Fatal(err)
		}
		tr := transport.Clone()
		defer tr.CloseIdleConnections()
		// Force presentation even when the source issuer is no longer among
		// the server's advertised CAs. Never reuse the unauthenticated connection.
		var presented atomic.Bool
		tr.TLSClientConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			presented.Store(true)
			return &pair, nil
		}
		c := *client
		c.Transport = tr
		var node enrollment.Node
		err = post(&c, "/v1/nodes/heartbeat", map[string]any{"sequence": 1, "capabilities": map[string]any{}}, http.StatusOK, &node)
		if !presented.Load() {
			t.Fatal("client certificate not requested")
		}
		if err == nil && (node.ID != identity.ID || node.Pool != "lab" || node.Sequence != 1 || node.LastHeartbeat == nil || node.LinuxSmokeCurrent) {
			t.Fatal("incorrect replacement heartbeat")
		}
		return err
	}
	var remote *net.OpError
	if err = heartbeat(prior.identity.CertificatePEM, prior.agentKey); !errors.As(err, &remote) || remote.Op != "remote error" || remote.Err.Error() != "tls: unknown certificate authority" {
		t.Fatal("expected source issuer rejection by restored TLS listener", err)
	}
	if err = heartbeat([]byte(identity.Cert), key); err != nil {
		t.Fatal("replacement heartbeat", err)
	}
	var valid bool
	if err = db.QueryRowContext(ctx, `SELECT
 (SELECT count(*) FROM nodes)=2
 AND EXISTS (SELECT FROM nodes WHERE id=$1 AND state='Revoked' AND revoked_at IS NOT NULL AND last_sequence=0)
 AND EXISTS (SELECT FROM nodes n JOIN enrollment_tickets e ON n.id=e.node_id
 WHERE n.id=$2 AND n.revoked_at IS NULL AND n.last_sequence=1 AND n.last_heartbeat_at IS NOT NULL AND e.id=$3 AND e.consumed_at IS NOT NULL)`,
		prior.identity.NodeID, identity.ID, ticket.ID).Scan(&valid); err != nil || !valid {
		t.Fatal("restored node inventory after enrollment", err)
	}
	t.Log("source ticket and certificate refused, fresh enrollment and heartbeat verified")
}
