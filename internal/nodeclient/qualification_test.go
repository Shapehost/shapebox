package nodeclient

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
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

func testQualificationObservation() hostruntime.GenerationObservation {
	g := hostruntime.HostGeneration{Artifacts: &hostruntime.RuntimeArtifacts{Architecture: "amd64", Helper: strings.Repeat("c", 64), Firecracker: strings.Repeat("1", 64), Jailer: strings.Repeat("2", 64), Kernel: strings.Repeat("3", 64), RootFS: strings.Repeat("4", 64), DataDisk: strings.Repeat("5", 64)}, PreflightPolicySHA256: strings.Repeat("e", 64), Version: 1, BootID: "01234567-89ab-cdef-0123-456789abcdef", MachineIDHash: strings.Repeat("a", 64), Architecture: "amd64", Kernel: "test", CPUIdentitySHA256: strings.Repeat("b", 64), HelperSHA256: strings.Repeat("c", 64), ProfileSHA256: strings.Repeat("d", 64), WorkspaceDevice: 1, WorkspaceInode: 2, FilesystemType: 3}
	b, _ := json.Marshal(g)
	h := sha256.Sum256(b)
	return hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: g, SHA256: hex.EncodeToString(h[:]), RestrictedNetwork: true}
}
func testQualificationReceipt(q qualificationChallenge, g hostruntime.GenerationObservation) hostruntime.Receipt {
	return hostruntime.Receipt{Version: 2, Scope: "linux_smoke_only", OperationID: q.ID, ProfileSHA256: g.Generation.ProfileSHA256, HostGeneration: &g.Generation, GenerationSHA256: g.SHA256, StartedAt: q.IssuedAt.Add(time.Millisecond), CompletedAt: q.IssuedAt.Add(2 * time.Millisecond), Success: true, Evidence: hostruntime.Evidence{Storage: &hostruntime.StorageEvidence{SourceImagesUnchanged: true, Mode: "xfs_reflink_v1", ProbeBytes: 1 << 20, CloneVerified: true, IndependentWrites: true, ReopenedVerified: true, RootImageCloned: true, DataImageCloned: true}, GuestReady: true, GuestBootID: g.Generation.BootID, BlockProbeVerified: true, CleanupVerified: true, VMState: "Running", RuntimeUID: 61001, SeccompMode: 2, CgroupVerified: true, NetworkNamespaceVerified: true, ChrootVerified: true, CgroupLimits: map[string]string{"memory.max": "805306368", "cpu.max": "100000 100000", "pids.max": "64"}, Network: &hostruntime.NetworkEvidence{Mode: "restricted_ipv4_egress", DNS: true, HTTP: true, TCP443: true, PrivateDenied: true, MetadataDenied: true, GatewayDenied: true, OtherPortDenied: true, SpoofedIPDenied: true, SpoofedMACDenied: true, IPv6Denied: true, Counters: map[string]uint64{"private_drops": 2, "host_drops": 1, "other_drops": 1, "ip_spoof_drops": 1, "mac_spoof_drops": 1, "ipv6_drops": 1}}}}
}
func TestQualificationLostResponsesRetainIdentityAcrossRestart(t *testing.T) {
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
	var mu sync.Mutex
	var q qualificationChallenge
	var a qualificationAccepted
	var seenKey string
	challengeCalls, resultCalls, smokeCalls := 0, 0, 0
	heartbeatReject := false
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		drop := func() {
			conn, _, e := w.(http.Hijacker).Hijack()
			if e != nil {
				t.Error(e)
				return
			}
			conn.Close()
		}
		if r.URL.Path != "/v1/node-enrollments/redeem" && len(r.TLS.VerifiedChains) == 0 {
			http.Error(w, "unauthorized", 401)
			return
		}
		switch r.URL.Path {
		case "/v1/node-enrollments/redeem":
			var input map[string]string
			json.NewDecoder(r.Body).Decode(&input)
			csr, e := nodepki.ParseCSR([]byte(input["csr_pem"]))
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
		case "/v1/nodes/heartbeat":
			if heartbeatReject {
				http.Error(w, "unavailable", 503)
				return
			}
			var input struct {
				Sequence     int64          `json:"sequence"`
				Capabilities map[string]any `json:"capabilities"`
			}
			json.NewDecoder(r.Body).Decode(&input)
			if input.Capabilities["host_generation_sha256"] != g.SHA256 {
				t.Error("generation missing from heartbeat")
			}
			json.NewEncoder(w).Encode(map[string]any{"id": node, "sequence": input.Sequence, "state": "Validating", "linux_smoke_current": resultCalls > 0})
		case "/v1/nodes/qualification/challenge":
			challengeCalls++
			var input map[string]string
			json.NewDecoder(r.Body).Decode(&input)
			if challengeCalls == 1 {
				seenKey = input["key"]
				q = qualificationChallenge{ID: strings.Repeat("1", 32), NodeID: node, Epoch: 1, GenerationSHA256: g.SHA256, IssuedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(5 * time.Minute)}
				drop()
				return
			}
			if input["key"] != seenKey {
				t.Error("lost response changed request key")
			}
			json.NewEncoder(w).Encode(q)
		case "/v1/nodes/qualification/result":
			resultCalls++
			var receipt hostruntime.Receipt
			json.NewDecoder(r.Body).Decode(&receipt)
			if !receipt.ValidQualificationEvidence() {
				t.Error("invalid submitted receipt")
			}
			if resultCalls == 1 {
				a = qualificationAccepted{ChallengeID: q.ID, Epoch: q.Epoch, GenerationSHA256: g.SHA256, ReceiptSHA256: receiptDigest(receipt), AcceptedAt: time.Now().UTC(), ValidUntil: time.Now().UTC().Add(15 * time.Minute), Scope: "linux_smoke_only"}
				drop()
				return
			}
			if receiptDigest(receipt) != a.ReceiptSHA256 {
				t.Error("retry changed receipt")
			}
			json.NewEncoder(w).Encode(a)
		default:
			http.NotFound(w, r)
		}
	}))
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca)
	server.TLS = &tls.Config{ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: roots, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if e := os.WriteFile(p, b, 0600); e != nil {
			t.Fatal(e)
		}
		return p
	}
	cfg := Config{ServerURL: server.URL, ServerCAFile: write("server.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})), NodeCAFile: write("node.pem", ca), TicketFile: write("ticket", []byte("ticket")), StateDirectory: filepath.Join(dir, "state"), AutoQualification: true, HelperSocket: "/run/test/helper.sock"}
	open := func() *Client {
		c, e := Open(cfg)
		if e != nil {
			t.Fatal(e)
		}
		c.SetHelperProbe(func(context.Context, string) (string, error) { return "PreflightPassed", nil })
		c.SetQualificationHelpers(func(context.Context, string) (hostruntime.GenerationObservation, error) { return g, nil }, func(_ context.Context, _, id string) (hostruntime.Receipt, error) {
			mu.Lock()
			defer mu.Unlock()
			smokeCalls++
			if id != q.ID {
				t.Error("changed smoke operation")
			}
			if smokeCalls == 1 {
				return hostruntime.Receipt{}, errors.New("lost helper reply")
			}
			return testQualificationReceipt(q, g), nil
		})
		return c
	}
	c := open()
	defer func() { c.Close() }()
	if e = c.EnsureEnrolled(context.Background()); e != nil {
		t.Fatal(e)
	}
	for stage := 0; stage < 3; stage++ {
		if e = c.Heartbeat(context.Background()); !Retryable(e) || !HeartbeatAccepted(e) {
			t.Fatal("expected retryable loss", stage, e)
		}
		c.Close()
		c = open()
	}
	if e = c.Heartbeat(context.Background()); e != nil {
		t.Fatal(e)
	}
	before := c.state.Qualification.Key
	c.Close()
	c = open()
	if e = c.Heartbeat(context.Background()); e != nil {
		t.Fatal(e)
	}
	if c.state.Qualification.Key != before || c.state.Qualification.Accepted == nil {
		t.Fatal("accepted progress lost")
	}
	// Expired started work is retained and never rerun, but its successful
	// heartbeat still permits cleanup dispatch rather than terminating the node.
	progress := c.state.Qualification
	progress.Accepted = nil
	progress.Receipt = nil
	progress.Challenge.IssuedAt = time.Now().Add(-6 * time.Minute)
	progress.Challenge.ExpiresAt = time.Now().Add(-time.Minute)
	for attempt := 0; attempt < 2; attempt++ {
		if e = c.Heartbeat(context.Background()); !HeartbeatAccepted(e) || !errors.Is(e, errQualificationExpired) {
			t.Fatal("expired qualification blocked cleanup", e)
		}
		if c.state.Qualification != progress || !progress.Started || progress.Receipt != nil {
			t.Fatal("expired evidence discarded")
		}
	}
	mu.Lock()
	heartbeatReject = true
	mu.Unlock()
	if e = c.Heartbeat(context.Background()); !Retryable(e) || HeartbeatAccepted(e) {
		t.Fatal("failed heartbeat permitted reconciliation", e)
	}
	mu.Lock()
	defer mu.Unlock()
	if challengeCalls != 2 || resultCalls != 2 || smokeCalls != 2 {
		t.Fatal(challengeCalls, resultCalls, smokeCalls)
	}
}
func TestQualificationUnresolvedExpiryAndGenerationFailClosed(t *testing.T) {
	g := testQualificationObservation()
	q := qualificationChallenge{ID: strings.Repeat("1", 32), NodeID: strings.Repeat("2", 32), Epoch: 1, GenerationSHA256: g.SHA256, IssuedAt: time.Now().Add(-6 * time.Minute), ExpiresAt: time.Now().Add(-time.Minute)}
	c := &Client{state: state{NodeID: q.NodeID, Qualification: &qualificationProgress{Key: strings.Repeat("3", 32), Generation: g.SHA256, Challenge: &q, Started: true}}}
	c.qualificationSmoke = func(context.Context, string, string) (hostruntime.Receipt, error) {
		t.Fatal("relaunched unresolved runtime")
		return hostruntime.Receipt{}, nil
	}
	if e := c.qualifyLocked(context.Background(), g.SHA256, false); e == nil {
		t.Fatal("expired unresolved work advanced")
	}
	if e := c.qualifyLocked(context.Background(), strings.Repeat("f", 64), false); e == nil {
		t.Fatal("changed generation discarded unresolved work")
	}
	if c.state.Qualification.Challenge.ID != q.ID {
		t.Fatal("lost recovery identity")
	}
}

func TestHistoricalAcceptedProgressSurvivesPolicyUpgrade(t *testing.T) {
	g := testQualificationObservation()
	g.Generation.PreflightPolicySHA256 = ""
	b, _ := json.Marshal(g.Generation)
	sum := sha256.Sum256(b)
	g.SHA256 = hex.EncodeToString(sum[:])
	q := qualificationChallenge{ID: strings.Repeat("1", 32), NodeID: strings.Repeat("2", 32), Epoch: 1, GenerationSHA256: g.SHA256, IssuedAt: time.Now(), ExpiresAt: time.Now().Add(5 * time.Minute)}
	r := testQualificationReceipt(q, g)
	if !r.ValidSmokeEvidence() || r.ValidQualificationEvidence() {
		t.Fatal("historical/current evidence distinction lost")
	}
	a := qualificationAccepted{ChallengeID: q.ID, Epoch: 1, GenerationSHA256: g.SHA256, ReceiptSHA256: receiptDigest(r), Scope: "linux_smoke_only", AcceptedAt: time.Now(), ValidUntil: time.Now().Add(15 * time.Minute)}
	c := Client{state: state{NodeID: q.NodeID, Qualification: &qualificationProgress{Key: strings.Repeat("3", 32), Generation: g.SHA256, Challenge: &q, Started: true, Receipt: &r, Accepted: &a}}}
	if e := c.validateQualification(); e != nil {
		t.Fatal("clean historical progress cannot be reopened", e)
	}
}
