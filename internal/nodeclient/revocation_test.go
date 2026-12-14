package nodeclient

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/nodepki"
)

const revokedTestNode = "0123456789abcdef0123456789abcdef"

// revocationCP is a fake control plane over mTLS: it verifies client
// certificates against the node CA (as the real one does), enrolls one node
// and answers identity-bearing requests with the current answer.
type revocationCP struct {
	server   *httptest.Server
	cfg      Config
	requests atomic.Int64 // requests other than enrollment redemption
	mu       sync.Mutex
	answer   func(http.ResponseWriter, *http.Request)
}

func newRevocationCP(t *testing.T) *revocationCP {
	t.Helper()
	ca, key, e := nodepki.GenerateCA()
	if e != nil {
		t.Fatal(e)
	}
	issuer, e := nodepki.LoadIssuer(ca, key)
	if e != nil {
		t.Fatal(e)
	}
	cp := &revocationCP{}
	cp.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/node-enrollments/redeem" {
			var in map[string]string
			if json.NewDecoder(r.Body).Decode(&in) != nil {
				w.WriteHeader(400)
				return
			}
			csr, e := nodepki.ParseCSR([]byte(in["csr_pem"]))
			if e != nil {
				w.WriteHeader(400)
				return
			}
			cert, _, e := issuer.Issue(csr, revokedTestNode, "lab")
			if e != nil {
				w.WriteHeader(500)
				return
			}
			json.NewEncoder(w).Encode(map[string]string{"node_id": revokedTestNode, "certificate_pem": string(cert), "ca_pem": string(ca)})
			return
		}
		cp.requests.Add(1)
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(401)
			w.Write([]byte(`{"error":"node_identity_required"}`))
			return
		}
		cp.mu.Lock()
		answer := cp.answer
		cp.mu.Unlock()
		answer(w, r)
	}))
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca)
	cp.server.TLS = &tls.Config{ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: roots, MinVersion: tls.VersionTLS13}
	cp.server.StartTLS()
	t.Cleanup(cp.server.Close)
	dir := t.TempDir()
	for name, b := range map[string][]byte{"server.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cp.server.Certificate().Raw}), "node.pem": ca, "ticket": []byte("test-ticket")} {
		if e := os.WriteFile(filepath.Join(dir, name), b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	cp.cfg = Config{ServerURL: cp.server.URL, ServerCAFile: filepath.Join(dir, "server.pem"), NodeCAFile: filepath.Join(dir, "node.pem"), TicketFile: filepath.Join(dir, "ticket"), StateDirectory: filepath.Join(dir, "state")}
	cp.set(heartbeatAccepted)
	return cp
}

func (cp *revocationCP) set(answer func(http.ResponseWriter, *http.Request)) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	cp.answer = answer
}

// enrolled opens and enrolls a client against the fake control plane.
func (cp *revocationCP) enrolled(t *testing.T) *Client {
	t.Helper()
	c, e := Open(cp.cfg)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(c.Close)
	if e = c.EnsureEnrolled(context.Background()); e != nil {
		t.Fatal(e)
	}
	return c
}

func heartbeatAccepted(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Sequence int64 `json:"sequence"`
	}
	json.NewDecoder(r.Body).Decode(&in)
	json.NewEncoder(w).Encode(map[string]any{"id": revokedTestNode, "state": "Validating", "sequence": in.Sequence})
}

func answerWith(status int, body string) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		w.Write([]byte(body))
	}
}

const revokedBody = `{"error":"node_revoked","node_id":"` + revokedTestNode + `"}` + "\n"

func markerPresent(t *testing.T, cfg Config) bool {
	t.Helper()
	_, e := os.Lstat(filepath.Join(cfg.StateDirectory, revocationFile))
	if e != nil && !errors.Is(e, os.ErrNotExist) {
		t.Fatal(e)
	}
	return e == nil
}

func TestVerifiedRevocationStopsAndPersists(t *testing.T) {
	cp := newRevocationCP(t)
	c := cp.enrolled(t)
	ctx := context.Background()
	if e := c.Heartbeat(ctx); e != nil {
		t.Fatal("healthy heartbeat", e)
	}
	cp.set(answerWith(403, revokedBody))
	e := c.Heartbeat(ctx)
	if !errors.Is(e, ErrNodeRevoked) || e != ErrNodeRevoked {
		t.Fatalf("verified revocation not typed: %v", e)
	}
	if Retryable(e) || HeartbeatAccepted(e) {
		t.Fatal("revocation is retryable")
	}
	if !c.Revoked() {
		t.Fatal("revocation not recorded in memory")
	}
	m, err := readRevocationMarker(cp.cfg.StateDirectory)
	if err != nil || m == nil || m.NodeID != revokedTestNode || m.Version != 1 || m.Path != "/v1/nodes/heartbeat" || len(m.CertificateSHA256) != 64 {
		t.Fatalf("marker %+v %v", m, err)
	}
	info, err := os.Stat(filepath.Join(cp.cfg.StateDirectory, revocationFile))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("marker is not private", err)
	}
	// Every later identity-bearing request, relays included, stops locally.
	before := cp.requests.Load()
	sequence := c.state.Sequence
	if e = c.Heartbeat(ctx); !errors.Is(e, ErrNodeRevoked) {
		t.Fatal("heartbeat after revocation", e)
	}
	if c.state.Sequence != sequence {
		t.Fatal("heartbeat after revocation advanced the sequence")
	}
	if e = c.Rotate(ctx); !errors.Is(e, ErrNodeRevoked) {
		t.Fatal("rotation after revocation", e)
	}
	if c.state.Pending != nil {
		t.Fatal("rotation after revocation staged a new identity")
	}
	c.mu.Lock()
	_, _, relayErr := c.httpClient(true)
	_, _, anonymousErr := c.httpClient(false)
	c.mu.Unlock()
	if !errors.Is(relayErr, ErrNodeRevoked) || anonymousErr != nil {
		t.Fatal("identity-bearing connections not refused after revocation", relayErr, anonymousErr)
	}
	if cp.requests.Load() != before {
		t.Fatal("revoked client still reached the control plane")
	}
	// A restart stops before any request or enrollment.
	c.Close()
	cp.set(heartbeatAccepted)
	if again, e := Open(cp.cfg); !errors.Is(e, ErrNodeRevoked) {
		if again != nil {
			again.Close()
		}
		t.Fatal("restart with marker did not stop", e)
	}
	if cp.requests.Load() != before {
		t.Fatal("restart with marker reached the control plane")
	}
	// Historical recovery commands are explicit operator tools, not gated.
	h, e := OpenHistoricalRecovery(cp.cfg)
	if e != nil {
		t.Fatal("historical recovery gated by marker", e)
	}
	h.Close()
}

func TestRotationRevocationStopsAndPersists(t *testing.T) {
	cp := newRevocationCP(t)
	c := cp.enrolled(t)
	cp.set(answerWith(403, revokedBody))
	if e := c.Rotate(context.Background()); !errors.Is(e, ErrNodeRevoked) {
		t.Fatal("revoked rotation", e)
	}
	if !markerPresent(t, cp.cfg) {
		t.Fatal("rotation revocation not persisted")
	}
}

func TestHeartbeatLostReplyThenStaleAcknowledgementAfterRestart(t *testing.T) {
	cp := newRevocationCP(t)
	c := cp.enrolled(t)
	ctx := context.Background()
	var lost atomic.Int64
	cp.set(func(_ http.ResponseWriter, r *http.Request) {
		var in struct {
			Sequence int64 `json:"sequence"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			t.Error(err)
		}
		lost.Store(in.Sequence)
		panic(http.ErrAbortHandler) // The request arrived but the reply was lost.
	})
	if err := c.Heartbeat(ctx); !Retryable(err) || HeartbeatAccepted(err) || lost.Load() <= 0 {
		t.Fatal("lost reply", err, lost.Load())
	}
	c.Close()
	again, err := Open(cp.cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	cp.set(func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"id": revokedTestNode, "state": "Ready", "sequence": lost.Load()})
	})
	if err := again.Heartbeat(ctx); err == nil || HeartbeatAccepted(err) || again.state.Sequence != lost.Load()+1 {
		t.Fatal("stale acknowledgement after restart", err, again.state.Sequence)
	}
	cp.set(heartbeatAccepted)
	if err := again.Heartbeat(ctx); err != nil || again.state.Sequence != lost.Load()+2 {
		t.Fatal("fresh acknowledgement", err, again.state.Sequence)
	}
}

// Nothing but the exact typed answer to this node's certificate is a
// revocation: transient and ambiguous refusals keep the RequestError path and
// never write the marker.
func TestUnverifiedRefusalsNeverRevoke(t *testing.T) {
	other := strings.Repeat("b", 32)
	for _, tc := range []struct {
		name      string
		status    int
		body      string
		retryable bool
	}{
		{"unavailable", 503, revokedBody, true},
		{"server error", 500, `{"error":"temporarily_unavailable"}`, true},
		{"throttled", 429, revokedBody, true},
		{"identity required", 401, revokedBody, false},
		{"plain unauthorized", 403, `{"error":"unauthorized"}`, false},
		{"another node", 403, `{"error":"node_revoked","node_id":"` + other + `"}`, false},
		{"no node", 403, `{"error":"node_revoked"}`, false},
		{"extra field", 403, `{"error":"node_revoked","node_id":"` + revokedTestNode + `","retry":true}`, false},
		{"duplicate error", 403, strings.Replace(revokedBody, "{", `{"error":"unauthorized",`, 1), false},
		{"trailing value", 403, revokedBody + `{}`, false},
		{"conflict", 409, revokedBody, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cp := newRevocationCP(t)
			c := cp.enrolled(t)
			cp.set(answerWith(tc.status, tc.body))
			e := c.Heartbeat(context.Background())
			var request *RequestError
			if errors.Is(e, ErrNodeRevoked) || !errors.As(e, &request) || request.Status != tc.status || Retryable(e) != tc.retryable {
				t.Fatalf("got %v", e)
			}
			if c.Revoked() || markerPresent(t, cp.cfg) {
				t.Fatal("unverified refusal recorded a revocation")
			}
			c.Close()
			cp.set(heartbeatAccepted)
			again, err := Open(cp.cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer again.Close()
			if err := again.Heartbeat(context.Background()); err != nil {
				t.Fatal("heartbeat after restart", err)
			}
		})
	}
}

func TestTransportFailuresNeverRevoke(t *testing.T) {
	t.Run("closed", func(t *testing.T) {
		cp := newRevocationCP(t)
		c := cp.enrolled(t)
		cp.server.Close()
		e := c.Heartbeat(context.Background())
		if errors.Is(e, ErrNodeRevoked) || !Retryable(e) || c.Revoked() || markerPresent(t, cp.cfg) {
			t.Fatal("transport failure", e)
		}
	})
	// A network attacker without the control plane's server key answers the
	// exact revocation body from a server certificate the node does not pin.
	t.Run("untrusted server", func(t *testing.T) {
		cp := newRevocationCP(t)
		c := cp.enrolled(t)
		var reached atomic.Bool
		attacker := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reached.Store(true)
			answerWith(403, revokedBody)(w, r)
		}))
		attacker.TLS = &tls.Config{Certificates: []tls.Certificate{selfSignedServer(t)}, ClientAuth: tls.RequestClientCert, MinVersion: tls.VersionTLS13}
		attacker.StartTLS()
		defer attacker.Close()
		c.mu.Lock()
		c.cfg.ServerURL = attacker.URL
		c.mu.Unlock()
		e := c.Heartbeat(context.Background())
		if errors.Is(e, ErrNodeRevoked) || !Retryable(e) || c.Revoked() || markerPresent(t, cp.cfg) || reached.Load() {
			t.Fatal("unauthenticated answer accepted", e, reached.Load())
		}
	})
}

func TestVerifiedRevocationRequiresEveryCondition(t *testing.T) {
	verified := &tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13, VerifiedChains: [][]*x509.Certificate{{{}}}}
	body := []byte(revokedBody)
	response := func(status int, state *tls.ConnectionState) *http.Response {
		return &http.Response{StatusCode: status, TLS: state}
	}
	if !verifiedRevocation(response(403, verified), body, true, revokedTestNode) {
		t.Fatal("exact verified answer refused")
	}
	reordered := []byte(` { "node_id": "` + revokedTestNode + `", "error": "node_revoked" } `)
	if !verifiedRevocation(response(403, verified), reordered, true, revokedTestNode) {
		t.Fatal("reordered verified answer refused")
	}
	for name, invalid := range map[string]string{
		"case alias":        strings.Replace(revokedBody, "node_id", "Node_ID", 1),
		"error alias":       strings.Replace(revokedBody, "error", "Error", 1),
		"duplicate error":   strings.Replace(revokedBody, "{", `{"error":"unauthorized",`, 1),
		"duplicate node":    strings.Replace(revokedBody, "{", `{"node_id":"other",`, 1),
		"escaped duplicate": strings.Replace(revokedBody, "}", `,"\u0065rror":"node_revoked"}`, 1),
		"trailing value":    revokedBody + `{}`,
		"extra member":      strings.Replace(revokedBody, "}", `,"retry":true}`, 1),
	} {
		if verifiedRevocation(response(403, verified), []byte(invalid), true, revokedTestNode) {
			t.Error("revocation accepted with", name)
		}
	}
	for name, ok := range map[string]bool{
		"anonymous request": verifiedRevocation(response(403, verified), body, false, revokedTestNode),
		"no TLS":            verifiedRevocation(response(403, nil), body, true, revokedTestNode),
		"handshake":         verifiedRevocation(response(403, &tls.ConnectionState{Version: tls.VersionTLS13, VerifiedChains: verified.VerifiedChains}), body, true, revokedTestNode),
		"TLS 1.2":           verifiedRevocation(response(403, &tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS12, VerifiedChains: verified.VerifiedChains}), body, true, revokedTestNode),
		"unverified chain":  verifiedRevocation(response(403, &tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13}), body, true, revokedTestNode),
		"status":            verifiedRevocation(response(401, verified), body, true, revokedTestNode),
		"unenrolled":        verifiedRevocation(response(403, verified), []byte(`{"error":"node_revoked","node_id":""}`), true, ""),
		"other node":        verifiedRevocation(response(403, verified), body, true, strings.Repeat("c", 32)),
		"nil response":      verifiedRevocation(nil, body, true, revokedTestNode),
	} {
		if ok {
			t.Fatal("revocation accepted without", name)
		}
	}
}

func TestRevocationMarkerOnStart(t *testing.T) {
	write := func(t *testing.T, cfg Config, data string, mode os.FileMode) {
		t.Helper()
		if e := os.WriteFile(filepath.Join(cfg.StateDirectory, revocationFile), []byte(data), mode); e != nil {
			t.Fatal(e)
		}
		if e := os.Chmod(filepath.Join(cfg.StateDirectory, revocationFile), mode); e != nil {
			t.Fatal(e)
		}
	}
	t.Run("kept marker, recreated identity", func(t *testing.T) {
		cp := newRevocationCP(t)
		c := cp.enrolled(t)
		c.Close()
		write(t, cp.cfg, `{"version":1,"node_id":"`+strings.Repeat("d", 32)+`","certificate_sha256":"","path":"/v1/nodes/heartbeat","observed_at":"2026-11-19T12:47:40Z"}`, 0600)
		_, e := Open(cp.cfg)
		if !errors.Is(e, ErrNodeRevoked) || e == ErrNodeRevoked || !strings.Contains(e.Error(), "remove the whole state directory") {
			t.Fatal("marker for another identity", e)
		}
	})
	// Only identity.json removed: the marker refuses before a new key is
	// generated or saved, so the host keeps no fresh identity.
	t.Run("kept marker, removed identity", func(t *testing.T) {
		cp := newRevocationCP(t)
		c := cp.enrolled(t)
		c.Close()
		identity := filepath.Join(cp.cfg.StateDirectory, "identity.json")
		if e := os.Remove(identity); e != nil {
			t.Fatal(e)
		}
		write(t, cp.cfg, `{"version":1,"node_id":"`+revokedTestNode+`","certificate_sha256":"","path":"/v1/nodes/heartbeat","observed_at":"2026-11-19T12:47:40Z"}`, 0600)
		again, e := Open(cp.cfg)
		if again != nil {
			again.Close()
		}
		if !errors.Is(e, ErrNodeRevoked) || !strings.Contains(e.Error(), "remove the whole state directory") {
			t.Fatal("marker without identity", e)
		}
		if _, e = os.Lstat(identity); !errors.Is(e, os.ErrNotExist) {
			t.Fatal("a new identity was saved on a revoked host", e)
		}
	})
	for name, tc := range map[string]struct {
		data string
		mode os.FileMode
	}{
		"malformed": {`{"version":1`, 0600},
		"version":   {`{"version":2,"node_id":"` + revokedTestNode + `"}`, 0600},
		"unknown":   {`{"version":1,"node_id":"` + revokedTestNode + `","later":true}`, 0600},
		"shared":    {`{"version":1,"node_id":"` + revokedTestNode + `"}`, 0644},
	} {
		t.Run(name, func(t *testing.T) {
			cp := newRevocationCP(t)
			c := cp.enrolled(t)
			c.Close()
			write(t, cp.cfg, tc.data, tc.mode)
			if again, e := Open(cp.cfg); e == nil || errors.Is(e, ErrNodeRevoked) {
				if again != nil {
					again.Close()
				}
				t.Fatal("invalid marker", e)
			}
		})
	}
}

// A marker that cannot be written still stops the agent; the restart then
// learns the revocation again from the control plane.
func TestUnpersistedRevocationStillStops(t *testing.T) {
	cp := newRevocationCP(t)
	c := cp.enrolled(t)
	if e := os.Mkdir(filepath.Join(cp.cfg.StateDirectory, revocationFile), 0700); e != nil {
		t.Fatal(e)
	}
	cp.set(answerWith(403, revokedBody))
	e := c.Heartbeat(context.Background())
	if !errors.Is(e, ErrNodeRevoked) || e == ErrNodeRevoked || !strings.Contains(e.Error(), "revocation marker not persisted") || !c.Revoked() {
		t.Fatal("unpersisted revocation", e)
	}
}

func selfSignedServer(t *testing.T) tls.Certificate {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "attacker"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, DNSNames: []string{"example.com"}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
