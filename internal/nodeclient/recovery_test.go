package nodeclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/nodepki"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestQualificationRecoveryLostReplyAndHistory(t *testing.T) {
	ca, key, e := nodepki.GenerateCA()
	if e != nil {
		t.Fatal(e)
	}
	issuer, e := nodepki.LoadIssuer(ca, key)
	if e != nil {
		t.Fatal(e)
	}
	const node = "0123456789abcdef0123456789abcdef"
	g := testQualificationObservation()
	issued := time.Now().UTC().Add(-10 * time.Minute)
	q := qualificationChallenge{ID: strings.Repeat("1", 32), NodeID: node, Epoch: 1, GenerationSHA256: g.SHA256, IssuedAt: issued, ExpiresAt: issued.Add(5 * time.Minute)}
	receipt := testQualificationReceipt(q, g)
	accepted := qualificationAccepted{ChallengeID: q.ID, Epoch: q.Epoch, GenerationSHA256: g.SHA256, ReceiptSHA256: receiptDigest(receipt), AcceptedAt: issued.Add(time.Second), ValidUntil: issued.Add(15 * time.Minute), Scope: "linux_smoke_only"}
	remote := qualificationStatus{Found: true, Challenge: &q, Accepted: &accepted}
	var mu sync.Mutex
	retireCalls := 0
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path != "/v1/node-enrollments/redeem" && len(r.TLS.VerifiedChains) == 0 {
			http.Error(w, "no identity", 401)
			return
		}
		switch r.URL.Path {
		case "/v1/node-enrollments/redeem":
			var in map[string]string
			json.NewDecoder(r.Body).Decode(&in)
			csr, e := nodepki.ParseCSR([]byte(in["csr_pem"]))
			if e != nil {
				t.Error(e)
				return
			}
			cert, _, e := issuer.Issue(csr, node, "lab")
			if e != nil {
				t.Error(e)
				return
			}
			json.NewEncoder(w).Encode(map[string]string{"node_id": node, "certificate_pem": string(cert), "ca_pem": string(ca)})
		case "/v1/nodes/qualification/status":
			json.NewEncoder(w).Encode(remote)
		case "/v1/nodes/qualification/retire":
			var in map[string]any
			json.NewDecoder(r.Body).Decode(&in)
			retireCalls++
			at := time.Now().UTC()
			remote.RetiredAt = &at
			remote.RetirementKey = in["retirement_key"].(string)
			conn, _, e := w.(http.Hijacker).Hijack()
			if e != nil {
				t.Error(e)
				return
			}
			conn.Close()
		default:
			t.Error("unexpected request", r.URL.Path)
			http.Error(w, "unexpected", 400)
		}
	}))
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca)
	server.TLS = &tls.Config{ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: roots, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if e := os.WriteFile(p, data, 0600); e != nil {
			t.Fatal(e)
		}
		return p
	}
	cfg := Config{ServerURL: server.URL, ServerCAFile: write("server.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})), NodeCAFile: write("node.pem", ca), TicketFile: write("ticket", []byte("test")), StateDirectory: filepath.Join(dir, "state"), HelperSocket: "/run/helper.sock"}
	open := func() *Client {
		c, e := Open(cfg)
		if e != nil {
			t.Fatal(e)
		}
		c.SetQualificationLookup(func(context.Context, string, string) (hostruntime.Receipt, bool, error) { return receipt, true, nil })
		return c
	}
	c := open()
	defer func() { c.Close() }()
	if e = c.EnsureEnrolled(context.Background()); e != nil {
		t.Fatal(e)
	}
	originalKey := strings.Repeat("2", 32)
	c.state.Qualification = &qualificationProgress{Key: originalKey, Generation: g.SHA256, Challenge: &q, Started: true}
	if e = c.save(); e != nil {
		t.Fatal(e)
	}
	if e = c.RecoverQualification(context.Background()); !Retryable(e) {
		t.Fatal("expected lost retirement response", e)
	}
	retirementKey := c.state.Qualification.RetirementKey
	c.Close()
	c = open()
	if e = c.RecoverQualification(context.Background()); e != nil {
		t.Fatal(e)
	}
	if c.state.Qualification != nil {
		t.Fatal("retired progress retained as active")
	}
	raw, e := os.ReadFile(filepath.Join(cfg.StateDirectory, "qualification-history", originalKey+".json"))
	if e != nil {
		t.Fatal(e)
	}
	var archive qualificationArchive
	if e = json.Unmarshal(raw, &archive); e != nil {
		t.Fatal(e)
	}
	p := archive.Progress
	if p == nil || p.Receipt == nil || p.Accepted == nil || p.Retirement == nil || p.RetirementKey != retirementKey || p.Accepted.ReceiptSHA256 != receiptDigest(receipt) || !p.Accepted.ValidUntil.Equal(accepted.ValidUntil) {
		t.Fatal("recovery lost history", archive)
	}
	mu.Lock()
	calls := retireCalls
	mu.Unlock()
	if calls != 1 {
		t.Fatal("retirement replay mutated server", calls)
	}
	// Crash after archive but before progress clear replays the identical archive.
	c.state.Qualification = p
	if e = c.save(); e != nil {
		t.Fatal(e)
	}
	c.Close()
	c = open()
	if e = c.RecoverQualification(context.Background()); e != nil {
		t.Fatal(e)
	}
	again, e := os.ReadFile(filepath.Join(cfg.StateDirectory, "qualification-history", originalKey+".json"))
	if e != nil || string(again) != string(raw) {
		t.Fatal("archive replay changed", e)
	}
	// A started operation with no completed helper receipt remains blocked.
	c.state.Qualification = &qualificationProgress{Key: originalKey, Generation: g.SHA256, Challenge: &q, Started: true, RetirementKey: retirementKey}
	c.SetQualificationLookup(func(context.Context, string, string) (hostruntime.Receipt, bool, error) {
		return hostruntime.Receipt{}, false, nil
	})
	if e = c.RecoverQualification(context.Background()); e == nil || c.state.Qualification == nil {
		t.Fatal("missing runtime evidence cleared progress")
	}
	if e = c.qualifyLocked(context.Background(), g.SHA256, false); e == nil {
		t.Fatal("automatic qualification bypassed recovery")
	}
}
func TestQualificationHistoryCollisionPreservesProgress(t *testing.T) {
	c := Client{cfg: Config{StateDirectory: t.TempDir()}, state: state{NodeID: "node"}}
	p := &qualificationProgress{Key: strings.Repeat("1", 32), Generation: strings.Repeat("a", 64)}
	if e := c.archiveQualification(p, "generation_changed"); e != nil {
		t.Fatal(e)
	}
	if e := c.archiveQualification(p, "generation_changed"); e != nil {
		t.Fatal(e)
	}
	if e := c.archiveQualification(p, "explicit_retirement"); e == nil {
		t.Fatal("different history overwrote archive")
	}
	path := filepath.Join(c.cfg.StateDirectory, "qualification-history", p.Key+".json")
	if e := os.WriteFile(path, []byte("partial"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := c.archiveQualification(p, "generation_changed"); e == nil {
		t.Fatal("partial archive accepted")
	}
}

func TestQualificationArchiveClearFailureRetainsInMemoryProgress(t *testing.T) {
	for _, accepted := range []bool{false, true} {
		t.Run(map[bool]string{false: "generation", true: "renewal"}[accepted], func(t *testing.T) {
			g := testQualificationObservation()
			now := time.Now().UTC()
			q := qualificationChallenge{ID: strings.Repeat("1", 32), NodeID: strings.Repeat("2", 32), Epoch: 1, GenerationSHA256: g.SHA256, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
			p := &qualificationProgress{Key: strings.Repeat("3", 32), Generation: g.SHA256, Challenge: &q}
			next := strings.Repeat("f", 64)
			if accepted {
				r := testQualificationReceipt(q, g)
				p.Started = true
				p.Receipt = &r
				p.Accepted = &qualificationAccepted{ChallengeID: q.ID, Epoch: 1, GenerationSHA256: g.SHA256, ReceiptSHA256: receiptDigest(r), Scope: "linux_smoke_only", AcceptedAt: now, ValidUntil: now.Add(15 * time.Minute)}
				next = g.SHA256
			}
			c := Client{cfg: Config{StateDirectory: t.TempDir()}, state: state{NodeID: q.NodeID, Qualification: p}}
			if e := os.Mkdir(filepath.Join(c.cfg.StateDirectory, "identity.json"), 0700); e != nil {
				t.Fatal(e)
			}
			if e := c.qualifyLocked(context.Background(), next, false); e == nil {
				t.Fatal("expected state publication failure")
			}
			if c.state.Qualification != p {
				t.Fatal("failed publication erased in-memory progress")
			}
			if _, e := os.Stat(filepath.Join(c.cfg.StateDirectory, "qualification-history", p.Key+".json")); e != nil {
				t.Fatal("history not retained", e)
			}
		})
	}
}
