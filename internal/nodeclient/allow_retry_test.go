package nodeclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/allowretryfixture"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/nodepki"
)

// t5Receipt is the clean failed receipt of a smoke whose dns-allow failed on
// both attempts (T5): the record holds two failed attempts.
func t5Receipt(q qualificationChallenge, g hostruntime.GenerationObservation) hostruntime.Receipt {
	r := testQualificationReceipt(q, g)
	allowretryfixture.Add(&r, "dns-allow")
	n := r.Evidence.Network
	n.DNS, n.HTTP, n.TCP443, n.FailedStage, n.Counters = false, false, false, "dns-allow", nil
	n.PrivateDenied, n.MetadataDenied, n.GatewayDenied, n.OtherPortDenied, n.SpoofedIPDenied, n.SpoofedMACDenied, n.IPv6Denied = false, false, false, false, false, false, false
	n.AllowRetry.Attempts[1] = hostruntime.AllowProbeAttempt{ExitCode: 1, DurationMS: 2950}
	r.Success, r.ErrorCode = false, "smoke_failed"
	return r
}

// T35: qualification-recover on a T5-shaped failed receipt reads it through
// the lookup, retires it, and archives it with its record unchanged; no
// guest is launched.
func TestQualificationRecoveryArchivesRetriedFailedReceipt(t *testing.T) {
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
	receipt := t5Receipt(q, g)
	if receipt.ValidSmokeEvidence() || !receipt.Evidence.CleanupVerified {
		t.Fatal("fixture")
	}
	remote := qualificationStatus{Found: true, Challenge: &q}
	var mu sync.Mutex
	retires := 0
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
			retires++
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
	lookups := 0
	open := func() *Client {
		c, e := Open(cfg)
		if e != nil {
			t.Fatal(e)
		}
		c.SetQualificationLookup(func(context.Context, string, string) (hostruntime.Receipt, bool, error) {
			lookups++
			return receipt, true, nil
		})
		c.SetQualificationHelpers(func(context.Context, string) (hostruntime.GenerationObservation, error) { return g, nil }, func(context.Context, string, string) (hostruntime.Receipt, error) {
			t.Error("recovery launched a guest")
			return hostruntime.Receipt{}, nil
		})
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
	c.Close()
	c = open()
	if e = c.RecoverQualification(context.Background()); e != nil {
		t.Fatal(e)
	}
	if c.state.Qualification != nil || lookups == 0 || retires != 1 {
		t.Fatal("recovery incomplete", lookups, retires)
	}
	raw, e := os.ReadFile(filepath.Join(cfg.StateDirectory, "qualification-history", originalKey+".json"))
	if e != nil {
		t.Fatal(e)
	}
	var archive qualificationArchive
	if e = json.Unmarshal(raw, &archive); e != nil || archive.Progress == nil || archive.Progress.Receipt == nil {
		t.Fatal(e)
	}
	if !reflect.DeepEqual(archive.Progress.Receipt.Evidence.Network.AllowRetry, receipt.Evidence.Network.AllowRetry) || receiptDigest(*archive.Progress.Receipt) != receiptDigest(receipt) {
		t.Fatal("archive changed the retry record")
	}
}

// The observer sees a retried receipt once per outcome, with the record's
// own first attempt, and never a receipt without a record.
func TestQualificationAllowRetryObserver(t *testing.T) {
	c := &Client{}
	var got []QualificationAllowRetry
	c.SetQualificationAllowRetryObserver(func(e QualificationAllowRetry) { got = append(got, e) })
	g := testQualificationObservation()
	q := qualificationChallenge{ID: strings.Repeat("1", 32), GenerationSHA256: g.SHA256, IssuedAt: time.Now().UTC()}
	plain := testQualificationReceipt(q, g)
	c.observeAllowRetry(&plain, "accepted")
	c.observeAllowRetry(nil, "accepted")
	retried := testQualificationReceipt(q, g)
	allowretryfixture.Add(&retried, "tcp443-allow")
	retried.Evidence.Network.AllowRetry.Attempts[0] = hostruntime.AllowProbeAttempt{ExitCode: -1, TimedOut: true, DurationMS: 3001}
	c.observeAllowRetry(&retried, "accepted")
	if len(got) != 1 || got[0] != (QualificationAllowRetry{Stage: "tcp443-allow", Result: "accepted", FirstExitCode: -1, FirstTimedOut: true}) {
		t.Fatal(got)
	}
}
