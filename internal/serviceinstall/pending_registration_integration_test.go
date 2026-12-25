//go:build integration && (darwin || linux)

package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/migrations"
)

// Use a disposable issuer and a fresh schema. No installed paths, HTTP
// endpoint, systemd invocation or live enrollment authority are involved.
func registrationIssuer(t *testing.T) (*enrollment.Store, []byte) {
	t.Helper()
	dsn := os.Getenv("SHAPEBOX_TEST_DATABASE_URL")
	if dsn == "" || os.Getenv("SHAPEBOX_TEST_PYTHON") == "" {
		t.Skip("disposable PostgreSQL and SHAPEBOX_TEST_PYTHON required")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid test database configuration")
	}
	admin := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { admin.Close() })
	var nonce [16]byte
	rand.Read(nonce[:])
	schema := "ticket_handoff_test_" + hex.EncodeToString(nonce[:])
	if _, err := admin.ExecContext(t.Context(), "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := admin.ExecContext(ctx, "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Error(err)
		}
	})
	cfg = cfg.Copy()
	cfg.RuntimeParams["search_path"] = schema
	db := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { db.Close() })
	if err := migrations.Apply(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(t.Context(), "INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES('admin','admin@example.test','unused',true)"); err != nil {
		t.Fatal(err)
	}
	ca, key, err := nodepki.CreateCA(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	issuer, err := nodepki.NewIssuer(ca, key)
	if err != nil {
		t.Fatal(err)
	}
	return enrollment.NewStore(db, issuer), ca
}

func TestPendingRegistrationIssuerHandoff(t *testing.T) {
	store, ca := registrationIssuer(t)
	for _, disposition := range []enrollment.TicketDisposition{enrollment.InspectTicket, enrollment.WithdrawUnusedTicket} {
		t.Run(string(disposition), func(t *testing.T) {
			ctx := t.Context()
			const ttl = 137 * time.Second
			request := "pending-" + string(disposition)
			ticket, err := store.Issue(ctx, "admin", "pool", request, ttl)
			if err != nil || len(ticket.Token) != 43 {
				t.Fatal("issuer failed to supply a new credential")
			}
			want := enrollment.TicketExpectation{TicketID: ticket.ID, ReservedNodeID: ticket.ReservedNodeID,
				Pool: ticket.Pool, RequestKey: request, TTL: ttl, ExpiresAt: ticket.ExpiresAt}
			pending, err := store.ReconcileTicket(ctx, "admin", want, enrollment.InspectTicket)
			if err != nil || pending.Status != "pending" {
				t.Fatal("pending issuer confirmation missing", err)
			}
			// Only the channel clock uses whole seconds. Reconciliation
			// always retains the original PostgreSQL expiration.
			a, p, source, dir := registrationFixture(t)
			a.id, a.node = pending.TicketID, pending.ReservedNodeID
			a.issued, a.expires = pending.ExpiresAt.Add(-ttl).Unix(), pending.ExpiresAt.Unix()
			var nc nodeclient.Config
			if err := decode(source, &nc); err != nil {
				t.Fatal(err)
			}
			nc.ExpectedNodeID = a.node
			source, err = json.Marshal(nc)
			if err != nil {
				t.Fatal(err)
			}
			transport := registrationTransportForTest(t, ca)
			p.ServerCA.SHA256 = hash(transport.ca)
			p.NodeConfig.SHA256, p.NodeCA.SHA256 = hash(source), hash(ca)
			p.Digest = planHash(p)
			a.plan = p.Digest
			path := stageRegistrationForTest(t, a, p, source, dir, ticket.Token)
			ticket.Token = ""
			raw, err := json.Marshal(retirementCompletionForTest(t, p, source))
			if err != nil {
				t.Fatal(err)
			}
			review := func(receipt enrollment.TicketReceipt) (ticketRetirement, error) {
				return a.reviewRetirement(p, source, registrationPreflight(t, p), raw, hash(raw), strings.Repeat("1", 32), receipt)
			}
			// Successful staging, cleanup and installation have not redeemed
			// the ticket. An issuer withdrawal here must fence the written copy.
			after, err := store.ReconcileTicket(ctx, "admin", want, disposition)
			if err != nil || !after.ConsumedAt.IsZero() {
				t.Fatal("unexpected issuer state after staging", err)
			}
			credential, err := config.ReadSecret(path)
			if err != nil {
				t.Fatal("installed test credential unreadable")
			}
			defer clear(credential)
			key, csr, err := nodepki.GenerateAgentCSR()
			if err != nil {
				t.Fatal(err)
			}
			defer clear(key)
			want.CSRPEM = csr
			id, err := store.Redeem(ctx, string(credential), csr)
			if disposition == enrollment.WithdrawUnusedTicket {
				if after.Status != "cancelled" || !errors.Is(err, enrollment.ErrUnavailable) || id.NodeID != "" {
					t.Fatal("withdrawn credential admitted")
				}
				if _, err := review(after); !errors.Is(err, ErrRecoveryRequired) {
					t.Fatal("withdrawal permitted retirement")
				}
				return
			}
			if after.Status != "pending" || err != nil || id.NodeID != a.node || id.Pool != ticket.Pool || !bytes.Equal(id.CAPEM, ca) {
				t.Fatal("wrong redemption after handoff", err)
			}
			pair, err := tls.X509KeyPair(id.CertificatePEM, key)
			if err != nil || len(pair.Certificate) != 1 {
				t.Fatal("issued identity did not match the node key")
			}
			// A genuine consumption receipt alone cannot establish that the
			// intended host redeemed the ticket. Require its independent CSR.
			unbound := want
			unbound.CSRPEM = nil
			unconfirmed, err := store.ReconcileTicket(ctx, "admin", unbound, enrollment.InspectTicket)
			_, reviewErr := review(unconfirmed)
			if err != nil || unconfirmed.Status != "consumed" || unconfirmed.CSRMatched ||
				!errors.Is(reviewErr, ErrRecoveryRequired) {
				t.Fatal("consumption without a CSR was not fenced", err)
			}
			foreignKey, foreignCSR, err := nodepki.GenerateAgentCSR()
			clear(foreignKey)
			if err != nil {
				t.Fatal(err)
			}
			unbound.CSRPEM = foreignCSR
			if got, err := store.ReconcileTicket(ctx, "admin", unbound, enrollment.InspectTicket); !errors.Is(err, enrollment.ErrConflict) || got != (enrollment.TicketReceipt{}) {
				t.Fatal("issuer accepted a different host CSR", err)
			}
			// A lost acknowledgment must resolve to the original certificate.
			// No second channel delivery or issuance is necessary.
			receipt, err := store.ReconcileTicket(ctx, "admin", want, enrollment.WithdrawUnusedTicket)
			if err != nil || receipt.Status != "consumed" || !receipt.CSRMatched || receipt.CertificateSHA256 != hash(pair.Certificate[0]) {
				t.Fatal("redemption could not be reconciled", err)
			}
			retirement, err := review(receipt)
			if err != nil {
				t.Fatal("issuer receipt rejected by offline retirement review", err)
			}
			t.Run("persisted_history", func(t *testing.T) {
				checkIssuerRestart(t, store, want, transport, pair, retirement)
			})
		})
	}
}

type registrationTransport struct {
	ca     []byte
	server *tls.Config
	roots  *x509.CertPool
}

func registrationTransportForTest(t *testing.T, agentsCA []byte) registrationTransport {
	t.Helper()
	now := time.Now()
	ca, raw, err := nodepki.CreateCA(now)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	authority, err := tls.X509KeyPair(ca, raw)
	if err != nil {
		t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(key) })
	serverCert := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"cp.example"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, serverCert, authority.Leaf, pub, authority.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	roots, agents := x509.NewCertPool(), x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) || !agents.AppendCertsFromPEM(agentsCA) {
		t.Fatal("invalid CA")
	}
	server := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: agents, MinVersion: tls.VersionTLS13}
	return registrationTransport{ca: ca, server: server, roots: roots}
}

// Exercise possession of the issued key on each heartbeat without opening
// a listener. Only a client certificate verified against the disposable
// issuer's CA can reach the store. No HTTP handler or service is running.
func (transport registrationTransport) heartbeat(t *testing.T, store *enrollment.Store, pair tls.Certificate, sequence int64) (enrollment.Node, string, error) {
	t.Helper()
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	deadline := time.Now().Add(5 * time.Second)
	if left.SetDeadline(deadline) != nil || right.SetDeadline(deadline) != nil {
		t.Fatal("pipe deadline")
	}
	server := tls.Server(left, transport.server)
	client := tls.Client(right, &tls.Config{Certificates: []tls.Certificate{pair}, RootCAs: transport.roots, ServerName: "cp.example", MinVersion: tls.VersionTLS13})
	sent := make(chan error, 1)
	go func() {
		sent <- json.NewEncoder(client).Encode(map[string]any{"sequence": sequence, "capabilities": map[string]any{"reported_only": true}})
	}()
	var request struct {
		Sequence     int64           `json:"sequence"`
		Capabilities json.RawMessage `json:"capabilities"`
	}
	err := json.NewDecoder(server).Decode(&request)
	if sendErr := <-sent; err != nil || sendErr != nil {
		t.Fatal("heartbeat transport failed", err, sendErr)
	}
	peer := server.ConnectionState().VerifiedChains[0][0]
	n, err := store.Heartbeat(t.Context(), peer, request.Sequence, request.Capabilities)
	return n, hash(peer.Raw), err
}

// Installation, boot and invocation observations are synthetic. Heartbeat
// sequence, node identity and issuer status come from the disposable store.
func checkIssuerRestart(t *testing.T, store *enrollment.Store, want enrollment.TicketExpectation, transport registrationTransport, pair tls.Certificate, review ticketRetirement) {
	t.Helper()
	ctx := t.Context()
	inspect := func() enrollment.TicketReceipt {
		receipt, err := store.ReconcileTicket(ctx, "admin", want, enrollment.InspectTicket)
		if err != nil {
			t.Fatal(err)
		}
		return receipt
	}
	heartbeat := func(sequence int64) (enrollment.Node, string) {
		n, fingerprint, err := transport.heartbeat(t, store, pair, sequence)
		if err != nil || n.ID != want.ReservedNodeID || n.Sequence != sequence || n.LastHeartbeat == nil || fingerprint != review.issuer.CertificateSHA256 {
			t.Fatal("unconfirmed heartbeat", err)
		}
		return n, fingerprint
	}
	prior, _ := heartbeat(1)
	next, fingerprint := heartbeat(2)
	if _, _, err := transport.heartbeat(t, store, pair, 2); !errors.Is(err, enrollment.ErrStaleSequence) {
		t.Fatal("issuer accepted a replay", err)
	}
	s := retirementRestartForTest(review)
	s.node, s.sequence, s.fingerprint = next.ID, next.Sequence, fingerprint
	retired, err := review.confirmRestart(s, prior.Sequence, inspect())
	if err != nil {
		t.Fatal("restart", err)
	}
	appendObservation, reopen := issuerHistoryForTest(t, review, prior.Sequence, inspect)
	appendObservation(s)
	if _, err := reopen(); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("restart alone established removal", err)
	}
	s.files = slices.DeleteFunc(s.files, func(f record) bool { return f.Path == configRoot+"/ticket" })
	s.installedSourceAbsent = true
	if err := retired.verifyAfterRemoval(s, inspect()); err != nil {
		t.Fatal("projected source removal", err)
	}
	appendObservation(s)
	if got, err := reopen(); err != nil || !reflect.DeepEqual(got, retired) {
		t.Fatal("reopened removal differs from sequential review", err)
	}
	s.boot, s.state.BootID, s.invocation = hiBootB, hiBootB, strings.Repeat("3", 32)
	if err := retired.verifyAfterRemoval(s, inspect()); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("accepted previous heartbeat for new boot", err)
	}
	reboot, fingerprint := heartbeat(3)
	s.node, s.sequence, s.fingerprint = reboot.ID, reboot.Sequence, fingerprint
	if err := retired.verifyAfterRemoval(s, inspect()); err != nil {
		t.Fatal("projected reboot", err)
	}
	appendObservation(s)
	if got, err := reopen(); err != nil || !reflect.DeepEqual(got, retired) {
		t.Fatal("reopened reboot differs from sequential review", err)
	}
	if err := store.Revoke(ctx, "admin", want.ReservedNodeID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := transport.heartbeat(t, store, pair, 4); !errors.Is(err, enrollment.ErrUnauthorized) {
		t.Fatal("revoked heartbeat", err)
	}
	revoked := inspect()
	if !revoked.NodeRevoked || !errors.Is(retired.verifyAfterRemoval(s, revoked), ErrRecoveryRequired) {
		t.Fatal("revocation missed during issuer refresh")
	}
	if got, err := reopen(); !errors.Is(err, ErrRecoveryRequired) || !reflect.DeepEqual(got, ticketlessInstallation{}) {
		t.Fatal("revoked issuer history returned a usable installation", err)
	}
}

// Keep the simulated independent head outside the private transcript. Each
// lookup reconciles the original ticket and CSR against the disposable issuer.
func issuerHistoryForTest(t *testing.T, review ticketRetirement, prior int64, inspect func() enrollment.TicketReceipt) (func(ticketRestart), func() (ticketlessInstallation, error)) {
	t.Helper()
	base := t.TempDir()
	if err := os.Chmod(base, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(base+"/ticket-retirement", 0700); err != nil {
		t.Fatal(err)
	}
	open := func() *os.File {
		t.Helper()
		parent, err := os.Open(base)
		if err != nil {
			t.Fatal(err)
		}
		return parent
	}
	head, err := review.retirementRoot(prior)
	if err != nil {
		t.Fatal(err)
	}
	latest := func() (string, enrollment.TicketReceipt, error) {
		return head, inspect(), nil
	}
	appendObservation := func(s ticketRestart) {
		t.Helper()
		parent := open()
		defer parent.Close()
		next := retirementObservation{
			Previous: head, Boot: s.boot, Invocation: s.invocation, Node: s.node, Fingerprint: s.fingerprint,
			Sequence: s.sequence, InputAbsent: s.inputAbsent, CredentialAbsent: s.credentialAbsent,
			InstalledSourceAbsent: s.installedSourceAbsent, State: s.state, Mount: s.mount, Files: s.files, Issuer: inspect(),
		}
		candidate, err := review.appendRetirementHistory(parent, prior, latest, next)
		if err != nil {
			t.Fatal("append issuer history", err)
		}
		head = candidate
	}
	reopen := func() (ticketlessInstallation, error) {
		parent := open()
		defer parent.Close()
		return review.readRetirementHistory(parent, prior, latest)
	}
	return appendObservation, reopen
}
