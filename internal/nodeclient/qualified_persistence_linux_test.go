package nodeclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

// Review the bytes saved by Heartbeat. Only the helper evidence and the
// loopback control plane are simulated. No progress is installed by the test.
func TestQualifiedIdentityPersistsAcrossRestart(t *testing.T) {
	const node = "0123456789abcdef0123456789abcdef"
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ca := newTrustCA(t)
	defer clear(ca.key)
	key, err := executiongrant.GenerateKey()
	must(err)
	defer clear(key)
	signer, err := executiongrant.NewSigner(key)
	must(err)
	capture, _ := nodeProvenanceFixture(t)
	provenance := capture.SHA256()
	issued := capture.StartedAt.Truncate(time.Microsecond)
	q := qualificationChallenge{ID: capture.Receipt.OperationID, NodeID: node, Epoch: 3, GenerationSHA256: capture.Receipt.GenerationSHA256, IssuedAt: issued, ExpiresAt: issued.Add(5 * time.Minute)}
	accepted := issued.Add(10 * time.Millisecond)
	a := qualificationAccepted{ChallengeID: q.ID, Epoch: q.Epoch, GenerationSHA256: q.GenerationSHA256, ReceiptSHA256: capture.ReceiptSHA256, AcceptedAt: accepted, ValidUntil: accepted.Add(15 * time.Minute), Scope: "linux_smoke_only"}
	binding := hostruntime.QualificationProvenanceAcceptance{
		Version: 1, NodeID: node, ChallengeID: q.ID, Epoch: q.Epoch, GenerationSHA256: q.GenerationSHA256,
		ReceiptSHA256: a.ReceiptSHA256, ProvenanceSHA256: provenance, AcceptedAt: accepted, ValidUntil: a.ValidUntil,
	}
	want := teardownproof.QualifiedClient{NodeID: node, ChallengeID: q.ID, GenerationSHA256: q.GenerationSHA256,
		ReceiptSHA256: a.ReceiptSHA256, Sequence: 1, Epoch: q.Epoch,
		IssuedMicros: issued.UnixMicro(), ExpiresMicros: q.ExpiresAt.UnixMicro(),
		AcceptedMicros: accepted.UnixMicro(), ValidUntilMicros: a.ValidUntil.UnixMicro(),
	}
	steps := []string{"/v1/node-enrollments/redeem", "/v1/nodes/heartbeat", "/v1/nodes/qualification/challenge", "/v1/nodes/qualification/result", "/v1/nodes/qualification/provenance-authorize"}
	var mu sync.Mutex
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if len(steps) == 0 || r.Method != http.MethodPost || r.URL.Path != steps[0] {
			t.Error("unexpected qualification request", r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		steps = steps[1:]
		if r.URL.Path != "/v1/node-enrollments/redeem" && (len(r.TLS.VerifiedChains) == 0 || sha256.Sum256(r.TLS.PeerCertificates[0].Raw) != want.Certificate) {
			t.Error("request lacks enrolled client certificate")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		d, reply := json.NewDecoder(r.Body), json.NewEncoder(w)
		switch r.URL.Path {
		case "/v1/node-enrollments/redeem":
			var req map[string]string
			if d.Decode(&req) != nil || req["token"] != "test-ticket" {
				t.Error("wrong enrollment request")
				return
			}
			csr, e := nodepki.ParseCSR([]byte(req["csr_pem"]))
			if e != nil {
				t.Error(e)
				return
			}
			cert, _, e := ca.issuer.Issue(csr, node, "lab")
			if e != nil {
				t.Error(e)
				return
			}
			leaf, _ := pem.Decode(cert)
			want.CSR, want.Certificate = sha256.Sum256(csr.Raw), sha256.Sum256(leaf.Bytes)
			reply.Encode(issuedIdentity{NodeID: node, CertificatePEM: string(cert), CAPEM: string(ca.pem)})
		case "/v1/nodes/heartbeat":
			var req struct {
				Sequence     int64
				Capabilities map[string]any
			}
			if d.Decode(&req) != nil || req.Sequence != want.Sequence || req.Capabilities["host_generation_sha256"] != q.GenerationSHA256 {
				t.Error("unexpected heartbeat")
				return
			}
			reply.Encode(map[string]any{"id": node, "sequence": req.Sequence, "state": "Validating"})
		case "/v1/nodes/qualification/challenge":
			var req map[string]string
			if d.Decode(&req) != nil || !qualificationHex32.MatchString(req["key"]) || req["generation_sha256"] != q.GenerationSHA256 {
				t.Error("unexpected challenge")
				return
			}
			want.RequestKeySHA256 = sha256.Sum256([]byte(req["key"]))
			reply.Encode(q)
		case "/v1/nodes/qualification/result":
			var receipt hostruntime.Receipt
			if d.Decode(&receipt) != nil || !receipt.ValidQualificationEvidence() || receiptDigest(receipt) != a.ReceiptSHA256 {
				t.Error("wrong qualification receipt")
				return
			}
			reply.Encode(a)
		case "/v1/nodes/qualification/provenance-authorize":
			var got hostruntime.QualificationProvenance
			if d.Decode(&got) != nil || got.SHA256() != provenance || !binding.ValidFor(got) {
				t.Error("wrong provenance")
				return
			}
			now := time.Now().UTC()
			grant, e := signer.SignCheckpoint(executiongrant.QualificationProvenanceAcceptScope, binding.SHA256(), node, q.GenerationSHA256, q.ID, now, now.Add(30*time.Second))
			if e != nil {
				t.Error(e)
				return
			}
			reply.Encode(machines.QualificationProvenanceAuthorization{Acceptance: binding, Grant: grant})
		}
	}))
	roots := x509.NewCertPool()
	roots.AddCert(ca.issuer.Certificate())
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientCAs: roots, ClientAuth: tls.VerifyClientCertIfGiven}
	server.StartTLS()
	defer server.Close()
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		t.Helper()
		p := filepath.Join(dir, name)
		must(os.WriteFile(p, b, 0600))
		return p
	}
	serverCA := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	h := sha256.Sum256(serverCA)
	serverHash := hex.EncodeToString(h[:])
	cfg := Config{
		ServerURL: server.URL, ServerCAFile: write("server.pem", serverCA), NodeCAFile: write("node.pem", ca.pem),
		ExpectedNodeID: node, StateDirectory: filepath.Join(dir, "state"), TicketFile: write("ticket", []byte("test-ticket")),
		AutoQualification: true, HelperSocket: "/run/test/helper.sock",
	}
	path := filepath.Join(cfg.StateDirectory, "identity.json")
	ctx := t.Context()
	client, err := Open(cfg)
	must(err)
	defer client.Close()
	must(client.EnsureEnrolled(ctx))
	must(os.Remove(cfg.TicketFile))
	client.SetHelperProbe(func(context.Context, string) (string, error) { return "PreflightPassed", nil })
	client.SetQualificationHelpers(func(context.Context, string) (hostruntime.GenerationObservation, error) {
		return hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: capture.Lane, SHA256: q.GenerationSHA256, RestrictedNetwork: true}, nil
	}, func(_ context.Context, _ string, id string) (hostruntime.Receipt, error) {
		if id != q.ID {
			t.Fatal("unexpected smoke challenge")
		}
		return capture.Receipt, nil
	})
	bound := false
	client.SetQualificationProvenanceHelpers(func(_ context.Context, _ string, id string) (*hostruntime.QualificationProvenance, error) {
		if id != q.ID {
			t.Fatal("unexpected provenance lookup")
		}
		return &capture, nil
	}, func(_ context.Context, _ string, result hostruntime.QualificationProvenanceAcceptance, grant executiongrant.Grant) error {
		proof := hostruntime.AcceptedQualificationProvenance{Version: 1, Acceptance: result, Grant: grant}
		if bound || !proof.ValidFor(capture, signer.PublicKey()) {
			t.Fatal("invalid or repeated helper binding")
		}
		// Acceptance alone must not release a review while binding is in flight.
		pending := readFile(t, path)
		defer clear(pending)
		var partial struct{ Qualification *qualificationProgress }
		if json.Unmarshal(pending, &partial) != nil || partial.Qualification == nil || partial.Qualification.Accepted == nil || *partial.Qualification.Accepted != a || partial.Qualification.ProvenanceSHA256 != "" {
			t.Fatal("expected a saved acceptance awaiting provenance")
		}
		if pin, ok := ReviewQualifiedIdentity(pending, ca.pem, node, server.URL, serverHash, provenance); ok || pin != (teardownproof.QualifiedClient{}) {
			t.Fatal("unbound qualification disclosed")
		}
		bound = true
		return nil
	})
	must(client.Heartbeat(ctx))
	client.Close()
	server.Close()
	if !bound || len(steps) != 0 {
		t.Fatal("incomplete qualification exchange")
	}
	saved := readFile(t, path)
	defer clear(saved)
	reopened, err := Open(cfg)
	must(err)
	defer reopened.Close()
	must(reopened.EnsureEnrolled(ctx))
	reopened.Close()
	raw := readFile(t, path)
	defer clear(raw)
	if !bytes.Equal(raw, saved) {
		t.Fatal("restart changed qualified state")
	}
	if pin, ok := ReviewQualifiedIdentity(raw, ca.pem, node, server.URL, serverHash, provenance); !ok || pin != want {
		t.Fatal("review differs from enrollment and accepted qualification")
	}
	if pin, ok := ReviewQualifiedIdentity(raw, ca.pem, node, server.URL, serverHash, a.ReceiptSHA256); ok || pin != (teardownproof.QualifiedClient{}) {
		t.Fatal("receipt digest substituted for provenance")
	}
}
