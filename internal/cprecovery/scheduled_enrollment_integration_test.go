package cprecovery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/nodepki"
)

// Keep test node credentials in memory across listener restarts.
type scheduledSourceNode struct {
	identity enrollment.Identity
	agentKey []byte
	pending  string
}

// Exercise the running control plane after source loss. Issue via the store
// as the fixture administrator. Only the server can sign the replacement.
func scheduledEnrollment(t *testing.T, ctx context.Context, db *sql.DB, prior scheduledSourceNode, cfg config.Config, client *http.Client, transport *http.Transport) scheduledSourceNode {
	t.Helper()
	return scheduledCAProbe(t, ctx, db, prior, scheduledSourceNode{}, cfg, client, transport, 1)
}

func scheduledPost(t *testing.T, ctx context.Context, c *http.Client, cfg config.Config, path string, input any, want int, output any) error {
	t.Helper()
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.ExternalOrigin+path, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.Do(req)
		if err != nil {
			return err
		}

		body, err := io.ReadAll(io.LimitReader(resp.Body, 32769))
		resp.Body.Close()
		// The address budget spans restarts. Wait for the advertised delay
		// on a typed enrollment refusal and retry the identical request once.
		if attempt == 0 && path == "/v1/node-enrollments/redeem" && err == nil && len(body) <= 32768 && resp.StatusCode == http.StatusTooManyRequests && resp.Header.Get("Retry-After") == "2" {
			var limited struct {
				Error string `json:"error"`
			}
			if json.Unmarshal(body, &limited) == nil && limited.Error == "try_later" {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(2 * time.Second):
					continue
				}
			}
		}
		if err != nil || len(body) > 32768 || resp.StatusCode != want || json.Unmarshal(body, output) != nil {
			t.Fatalf("unexpected %s response, status %d", path, resp.StatusCode)
		}
		return nil
	}
}

// The first listener issues the receipt CA credential. Both later
// listeners must continue to accept it while issuing under their own CA.
func scheduledCAProbe(t *testing.T, ctx context.Context, db *sql.DB, prior, current scheduledSourceNode, cfg config.Config, client *http.Client, transport *http.Transport, sequence int64) scheduledSourceNode {
	t.Helper()
	post := func(c *http.Client, path string, input any, want int, output any) error {
		t.Helper()
		return scheduledPost(t, ctx, c, cfg, path, input, want, output)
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
	ticket, err := enrollment.NewStore(db, nil).Issue(ctx, "admin", "lab", "replacement-"+strconv.FormatInt(sequence, 10), time.Minute)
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
	scheduledIssuerRefusal(t, ctx, cfg, transport, prior)
	if sequence > 1 {
		if err := scheduledHeartbeat(t, ctx, cfg, transport, current, sequence); err != nil {
			t.Fatal("receipt CA heartbeat", err)
		}
		checkScheduledIssuer(t, ctx, db, current, sequence)
	}
	fresh := scheduledSourceNode{identity: enrollment.Identity{NodeID: identity.ID, Pool: identity.Pool, CertificatePEM: []byte(identity.Cert), CAPEM: ca}, agentKey: key}
	if err = scheduledHeartbeat(t, ctx, cfg, transport, fresh, 1); err != nil {
		t.Fatal("replacement heartbeat", err)
	}
	checkScheduledIssuer(t, ctx, db, fresh, 1)
	var valid bool
	if err = db.QueryRowContext(ctx, `SELECT
 (SELECT count(*) FROM nodes)=$4
 AND EXISTS (SELECT FROM nodes WHERE id=$1 AND state='Revoked' AND revoked_at IS NOT NULL AND last_sequence=0)
 AND EXISTS (SELECT FROM nodes n JOIN enrollment_tickets e ON n.id=e.node_id
 WHERE n.id=$2 AND n.revoked_at IS NULL AND n.last_sequence=1 AND n.last_heartbeat_at IS NOT NULL AND e.id=$3 AND e.consumed_at IS NOT NULL)`,
		prior.identity.NodeID, identity.ID, ticket.ID, sequence+1).Scan(&valid); err != nil || !valid {
		t.Fatal("restored node inventory after enrollment", err)
	}
	t.Log("source ticket and certificate refused, fresh enrollment and heartbeat verified")

	return fresh
}

func scheduledIssuerRefusal(t *testing.T, ctx context.Context, cfg config.Config, transport *http.Transport, rejected scheduledSourceNode) {
	t.Helper()
	var remote *net.OpError
	if err := scheduledHeartbeat(t, ctx, cfg, transport, rejected, 2); !errors.As(err, &remote) || remote.Op != "remote error" || remote.Err.Error() != "tls: unknown certificate authority" {
		t.Fatal("expected issuer rejection by restored TLS listener", err)
	}
}

func scheduledHeartbeat(t *testing.T, ctx context.Context, cfg config.Config, transport *http.Transport, credential scheduledSourceNode, sequence int64) error {
	t.Helper()
	pair, err := tls.X509KeyPair(credential.identity.CertificatePEM, credential.agentKey)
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
	c := http.Client{Transport: tr, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var node enrollment.Node
	err = scheduledPost(t, ctx, &c, cfg, "/v1/nodes/heartbeat", map[string]any{"sequence": sequence, "capabilities": map[string]any{}}, http.StatusOK, &node)
	if !presented.Load() {
		t.Fatal("client certificate not requested")
	}
	if err == nil && (node.ID != credential.identity.NodeID || node.Pool != "lab" || node.Sequence != sequence || node.LastHeartbeat == nil || node.LinuxSmokeCurrent) {
		t.Fatal("incorrect replacement heartbeat")
	}
	return err
}

func checkScheduledIssuer(t *testing.T, ctx context.Context, db *sql.DB, credential scheduledSourceNode, sequence int64) {
	t.Helper()
	ca, err := nodepki.ParseCA(credential.identity.CAPEM)
	if err != nil {
		t.Fatal("invalid scheduled issuer", err)
	}
	pair, err := tls.X509KeyPair(credential.identity.CertificatePEM, credential.agentKey)
	if err != nil || len(pair.Certificate) != 1 {
		t.Fatal("invalid scheduled leaf", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || leaf.CheckSignatureFrom(ca) != nil {
		t.Fatal("scheduled certificate not signed by expected CA", err)
	}
	issuer := sha256.Sum256(ca.Raw)
	fingerprint := sha256.Sum256(leaf.Raw)
	var valid bool
	if err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT FROM nodes n JOIN node_certificates c ON n.id=c.node_id
 WHERE n.id=$1 AND n.revoked_at IS NULL AND n.last_sequence=$2 AND n.last_heartbeat_at IS NOT NULL
 AND c.status='active' AND c.fingerprint=$3 AND c.issuer_sha256=$4)`,
		credential.identity.NodeID, sequence, fingerprint[:], issuer[:]).Scan(&valid); err != nil || !valid {
		t.Fatal("incorrect scheduled certificate issuer or heartbeat inventory", err)
	}
}
