package nodeclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/nodepki"
)

func fenceRecoveryFixture(t *testing.T, accepted bool) (func() *Client, qualificationChallenge, func() int) {
	t.Helper()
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
	remote := qualificationStatus{Found: true, Challenge: &q}
	retireCalls := 0
	var mu sync.Mutex
	if accepted {
		r := testQualificationReceipt(q, g)
		remote.Accepted = &qualificationAccepted{ChallengeID: q.ID, Epoch: q.Epoch, GenerationSHA256: g.SHA256, ReceiptSHA256: receiptDigest(r), AcceptedAt: issued.Add(time.Second), ValidUntil: issued.Add(15 * time.Minute), Scope: "linux_smoke_only"}
	}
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
			json.NewEncoder(w).Encode(remote)
		default:
			t.Error("unexpected request", r.URL.Path)
			http.Error(w, "unexpected", 400)
		}
	}))
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca)
	server.TLS = &tls.Config{ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: roots, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	t.Cleanup(server.Close)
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
		c.SetQualificationLookup(func(context.Context, string, string) (hostruntime.Receipt, bool, error) {
			return hostruntime.Receipt{}, false, nil
		})
		return c
	}
	c := open()
	if e = c.EnsureEnrolled(context.Background()); e != nil {
		t.Fatal(e)
	}
	c.state.Qualification = &qualificationProgress{Key: strings.Repeat("2", 32), Generation: g.SHA256, Challenge: &q, Started: true}
	if e = c.save(); e != nil {
		t.Fatal(e)
	}
	c.Close()
	return open, q, func() int { mu.Lock(); defer mu.Unlock(); return retireCalls }
}
func TestRecoveryFenceLostReplyReopenPreservesProof(t *testing.T) {
	open, q, calls := fenceRecoveryFixture(t, false)
	fence := hostruntime.FenceReceipt{Version: 1, Scope: "linux_smoke_fence", OperationID: q.ID, ProfileSHA256: strings.Repeat("a", 64), CreatedAt: time.Now().UTC()}
	attempts := 0
	install := func(c *Client) {
		c.SetQualificationFence(func(context.Context, string, string) (hostruntime.FenceReceipt, error) {
			attempts++
			if attempts == 1 {
				return hostruntime.FenceReceipt{}, errors.New("lost fence reply")
			}
			return fence, nil
		})
	}
	c := open()
	defer func() { c.Close() }()
	install(c)
	if e := c.RecoverQualification(context.Background()); e == nil || calls() != 0 {
		t.Fatal("lost fence reply allowed retirement", e)
	}
	key := c.state.Qualification.RetirementKey
	c.Close()
	c = open()
	install(c)
	if e := c.RecoverQualification(context.Background()); e != nil {
		t.Fatal(e)
	}
	if c.state.Qualification != nil || calls() != 1 || attempts != 2 {
		t.Fatal("fenced recovery did not complete")
	}
	path := filepath.Join(c.cfg.StateDirectory, "qualification-history", strings.Repeat("2", 32)+".json")
	raw, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var archive qualificationArchive
	if e = json.Unmarshal(raw, &archive); e != nil {
		t.Fatal(e)
	}
	p := archive.Progress
	if p.Fence == nil || p.Fence.OperationID != q.ID || !p.Fence.CreatedAt.Equal(fence.CreatedAt) || p.RetirementKey != key || p.Receipt != nil || p.Accepted != nil {
		t.Fatal("fence history changed", p)
	}
	// A crash after archiving must reuse persisted proof, not fence a second time.
	c.state.Qualification = p
	if e = c.save(); e != nil {
		t.Fatal(e)
	}
	c.Close()
	c = open()
	c.SetQualificationFence(func(context.Context, string, string) (hostruntime.FenceReceipt, error) {
		t.Fatal("re-fenced persisted proof")
		return fence, nil
	})
	if e = c.RecoverQualification(context.Background()); e != nil {
		t.Fatal(e)
	}
}
func TestRecoveryFenceRejectsContradictoryStatusAndProof(t *testing.T) {
	for _, kind := range []string{"accepted", "wrong-id", "ready", "bad-profile", "missing-time"} {
		t.Run(kind, func(t *testing.T) {
			open, q, calls := fenceRecoveryFixture(t, kind == "accepted")
			c := open()
			defer c.Close()
			fenceCalls := 0
			f := hostruntime.FenceReceipt{Version: 1, Scope: "linux_smoke_fence", OperationID: q.ID, ProfileSHA256: strings.Repeat("a", 64), CreatedAt: time.Now().UTC()}
			switch kind {
			case "wrong-id":
				f.OperationID = strings.Repeat("3", 32)
			case "ready":
				f.Ready = true
			case "bad-profile":
				f.ProfileSHA256 = "invalid"
			case "missing-time":
				f.CreatedAt = time.Time{}
			}
			c.SetQualificationFence(func(context.Context, string, string) (hostruntime.FenceReceipt, error) { fenceCalls++; return f, nil })
			if e := c.RecoverQualification(context.Background()); e == nil || calls() != 0 || c.state.Qualification == nil {
				t.Fatal("unsafe fence allowed retirement", e)
			}
			if kind == "accepted" && fenceCalls != 0 {
				t.Fatal("accepted server evidence was fenced as absent")
			}
		})
	}
}
