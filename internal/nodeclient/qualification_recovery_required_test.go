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
	"fmt"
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

// failedQualificationReceipt has the exact shape of the lab02 renewal receipt
// that started the crash loop (challenge 0aff1a8e…, 2026-11-23 10:12:45Z,
// docs/reports/m5-lab02-node-journal-2026-11-23.md): the guest booted, the
// storage probe passed and cleanup was verified, but the first guest internet
// probe (nslookup example.com 1.1.1.1) failed, so the later network probes
// never ran, and the guest was already torn down (empty VM state, no cgroup,
// namespace, chroot or seccomp fields). It is retainable evidence of a clean
// attempt, never qualification evidence.
func failedQualificationReceipt(q qualificationChallenge, g hostruntime.GenerationObservation) hostruntime.Receipt {
	return hostruntime.Receipt{Version: 2, Scope: "linux_smoke_only", OperationID: q.ID, ProfileSHA256: g.Generation.ProfileSHA256, HostGeneration: &g.Generation, GenerationSHA256: g.SHA256, StartedAt: q.IssuedAt.Add(1700 * time.Millisecond), CompletedAt: q.IssuedAt.Add(11800 * time.Millisecond), Success: false, ErrorCode: "smoke_failed", Evidence: hostruntime.Evidence{Storage: &hostruntime.StorageEvidence{SourceImagesUnchanged: true, Mode: "xfs_reflink_v1", ProbeBytes: 1 << 20, CloneVerified: true, IndependentWrites: true, ReopenedVerified: true, RootImageCloned: true, DataImageCloned: true}, GuestReady: true, GuestBootID: "1d0a4788-b6d1-4ef3-87ad-c724b4a4c0c1", BlockProbeVerified: true, CleanupVerified: true, VMState: "", CgroupVerified: false, NetworkNamespaceVerified: false, ChrootVerified: false, RuntimeUID: 0, SeccompMode: 0, Network: &hostruntime.NetworkEvidence{Mode: "restricted_ipv4_egress", FailedStage: "dns-allow"}}}
}

// failedOnlyDNSReceipt is a clean failed receipt in which every other piece
// of evidence passes: only the DNS probe failed.
func failedOnlyDNSReceipt(q qualificationChallenge, g hostruntime.GenerationObservation) hostruntime.Receipt {
	r := testQualificationReceipt(q, g)
	r.Success = false
	r.ErrorCode = "smoke_failed"
	network := *r.Evidence.Network
	network.DNS = false
	network.FailedStage = "dns-allow"
	r.Evidence.Network = &network
	return r
}

type renewalHeartbeat struct {
	Sequence     int64                      `json:"sequence"`
	Capabilities map[string]json.RawMessage `json:"capabilities"`
}

// renewalCP is a fake control plane for qualification renewals: challenge,
// result, status and retirement, with a switchable heartbeat answer.
type renewalCP struct {
	t        *testing.T
	server   *httptest.Server
	mu       sync.Mutex
	node     string
	g        hostruntime.GenerationObservation
	issued   []qualificationChallenge
	keys     []string
	results  []hostruntime.Receipt
	statuses int
	retired  map[string]string // challenge ID -> retirement key
	revoked  bool
	// refuseChallenge and refuseResult, when set, answer that request with
	// this status (the request is still counted).
	refuseChallenge, refuseResult int
	challenges                    int
	lastHeartbeat                 renewalHeartbeat
	// revokeQualification answers only the qualification requests with the
	// typed revocation (the heartbeat itself is still accepted).
	revokeQualification bool
	// revokedQualification lists the qualification paths answered with the
	// revocation.
	revokedQualification []string
	// mangleChallenge, when set, edits the JSON form of the issued challenge
	// on the wire; the stored challenge for the key stays well formed.
	mangleChallenge func(map[string]any)
	// mangleAcceptance, when set, edits the JSON form of the acceptance on
	// the wire.
	mangleAcceptance func(map[string]any)
	// retires counts retirement requests; refuseStatus answers the status
	// request with this status, and statusBody, when set, replaces the
	// status reply of an unknown key with this raw body.
	retires      int
	refuseStatus int
	statusBody   string
	// mangleStatus, when set, edits the JSON form of a found status or
	// retirement reply on the wire (path names which).
	mangleStatus func(path string, m map[string]any)
	// oversize answers the named path with this status and a body over the
	// 64 KiB response bound: a revocation-shaped JSON object padded past it.
	// requests counts every request by path.
	oversize map[string]int
	requests map[string]int
	// hexIDs issues challenge n with the ID fmt.Sprintf("%032x", n), so a
	// long run gets distinct, valid IDs; refuseBody, when set, is the body
	// of a refused challenge (default {"error":"unavailable"}).
	hexIDs     bool
	refuseBody string
	// rotations holds the certificate issued per rotation key, so a
	// repeated rotation request gets the same identity (as the real
	// control plane's rotation receipt does).
	rotations map[string][]byte
}

func newRenewalCP(t *testing.T, g hostruntime.GenerationObservation) (*renewalCP, Config) {
	t.Helper()
	ca, key, e := nodepki.GenerateCA()
	if e != nil {
		t.Fatal(e)
	}
	issuer, e := nodepki.LoadIssuer(ca, key)
	if e != nil {
		t.Fatal(e)
	}
	cp := &renewalCP{t: t, node: "0123456789abcdef0123456789abcdef", g: g, retired: map[string]string{}, oversize: map[string]int{}, requests: map[string]int{}, rotations: map[string][]byte{}}
	cp.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cp.mu.Lock()
		defer cp.mu.Unlock()
		if r.URL.Path != "/v1/node-enrollments/redeem" && len(r.TLS.VerifiedChains) == 0 {
			http.Error(w, "unauthorized", 401)
			return
		}
		cp.requests[r.URL.Path]++
		if status, ok := cp.oversize[r.URL.Path]; ok {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			w.Write([]byte(`{"error":"node_revoked","node_id":"` + cp.node + `","pad":"` + strings.Repeat("x", 70000) + `"}`))
			return
		}
		if (cp.revoked && r.URL.Path != "/v1/node-enrollments/redeem") || (cp.revokeQualification && strings.HasPrefix(r.URL.Path, "/v1/nodes/qualification/")) {
			if strings.HasPrefix(r.URL.Path, "/v1/nodes/qualification/") {
				cp.revokedQualification = append(cp.revokedQualification, r.URL.Path)
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(403)
			w.Write([]byte(`{"error":"node_revoked","node_id":"` + cp.node + `"}`))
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
			cert, _, e := issuer.Issue(csr, cp.node, "lab")
			if e != nil {
				t.Error(e)
				return
			}
			json.NewEncoder(w).Encode(map[string]string{"node_id": cp.node, "certificate_pem": string(cert), "ca_pem": string(ca)})
		case "/v1/nodes/rotate":
			var input map[string]string
			json.NewDecoder(r.Body).Decode(&input)
			cert, ok := cp.rotations[input["rotation_key"]]
			if !ok {
				csr, e := nodepki.ParseCSR([]byte(input["csr_pem"]))
				if e != nil {
					t.Error(e)
					return
				}
				if cert, _, e = issuer.Issue(csr, cp.node, "lab"); e != nil {
					t.Error(e)
					return
				}
				cp.rotations[input["rotation_key"]] = cert
			}
			json.NewEncoder(w).Encode(map[string]string{"node_id": cp.node, "certificate_pem": string(cert), "ca_pem": string(ca)})
		case "/v1/nodes/rotate/ack":
			json.NewEncoder(w).Encode(map[string]bool{"acknowledged": true})
		case "/v1/nodes/heartbeat":
			var input renewalHeartbeat
			if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
				t.Error(err)
				http.Error(w, "invalid heartbeat", http.StatusBadRequest)
				return
			}
			cp.lastHeartbeat = input
			json.NewEncoder(w).Encode(map[string]any{"id": cp.node, "sequence": input.Sequence, "state": "Validating", "linux_smoke_current": false})
		case "/v1/nodes/qualification/challenge":
			var input map[string]string
			json.NewDecoder(r.Body).Decode(&input)
			cp.challenges++
			if cp.refuseChallenge != 0 {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(cp.refuseChallenge)
				if cp.refuseBody != "" {
					w.Write([]byte(cp.refuseBody))
					return
				}
				w.Write([]byte(`{"error":"unavailable"}`))
				return
			}
			reply := func(q qualificationChallenge) {
				if cp.mangleChallenge == nil {
					json.NewEncoder(w).Encode(q)
					return
				}
				var m map[string]any
				b, _ := json.Marshal(q)
				json.Unmarshal(b, &m)
				cp.mangleChallenge(m)
				json.NewEncoder(w).Encode(m)
			}
			for i, k := range cp.keys {
				if k == input["key"] {
					reply(cp.issued[i])
					return
				}
			}
			id := strings.Repeat(string(rune('1'+len(cp.issued))), 32)
			if cp.hexIDs {
				id = fmt.Sprintf("%032x", len(cp.issued)+1)
			}
			q := qualificationChallenge{ID: id, NodeID: cp.node, Epoch: 1, GenerationSHA256: cp.g.SHA256, IssuedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(5 * time.Minute)}
			cp.keys, cp.issued = append(cp.keys, input["key"]), append(cp.issued, q)
			reply(q)
		case "/v1/nodes/qualification/result":
			var receipt hostruntime.Receipt
			json.NewDecoder(r.Body).Decode(&receipt)
			cp.results = append(cp.results, receipt)
			if cp.refuseResult != 0 {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(cp.refuseResult)
				w.Write([]byte(`{"error":"conflict"}`))
				return
			}
			if !receipt.ValidQualificationEvidence() {
				http.Error(w, "invalid qualification evidence", 409)
				return
			}
			q := cp.issued[len(cp.issued)-1]
			a := qualificationAccepted{ChallengeID: q.ID, Epoch: q.Epoch, GenerationSHA256: q.GenerationSHA256, ReceiptSHA256: receiptDigest(receipt), AcceptedAt: time.Now().UTC(), ValidUntil: time.Now().UTC().Add(15 * time.Minute), Scope: "linux_smoke_only"}
			if cp.mangleAcceptance == nil {
				json.NewEncoder(w).Encode(a)
				return
			}
			var m map[string]any
			b, _ := json.Marshal(a)
			json.Unmarshal(b, &m)
			cp.mangleAcceptance(m)
			json.NewEncoder(w).Encode(m)
		case "/v1/nodes/qualification/status", "/v1/nodes/qualification/retire":
			var input map[string]any
			json.NewDecoder(r.Body).Decode(&input)
			if r.URL.Path == "/v1/nodes/qualification/status" {
				cp.statuses++
				if cp.refuseStatus != 0 {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(cp.refuseStatus)
					w.Write([]byte(`{"error":"unavailable"}`))
					return
				}
			} else {
				cp.retires++
			}
			for i, k := range cp.keys {
				if k != input["key"] {
					continue
				}
				q := cp.issued[i]
				status := qualificationStatus{Found: true, Challenge: &q}
				if r.URL.Path == "/v1/nodes/qualification/retire" {
					if input["challenge_id"] != q.ID {
						http.Error(w, "challenge mismatch", 409)
						return
					}
					if _, ok := cp.retired[q.ID]; !ok {
						cp.retired[q.ID] = input["retirement_key"].(string)
					}
				}
				if rk, ok := cp.retired[q.ID]; ok {
					at := time.Now().UTC()
					status.RetiredAt, status.RetirementKey = &at, rk
				}
				if cp.mangleStatus == nil {
					json.NewEncoder(w).Encode(status)
					return
				}
				var m map[string]any
				b, _ := json.Marshal(status)
				json.Unmarshal(b, &m)
				cp.mangleStatus(r.URL.Path, m)
				json.NewEncoder(w).Encode(m)
				return
			}
			if cp.statusBody != "" && r.URL.Path == "/v1/nodes/qualification/status" {
				w.Header().Set("Content-Type", "application/json")
				w.Write([]byte(cp.statusBody))
				return
			}
			if r.URL.Path == "/v1/nodes/qualification/retire" {
				// The real control plane: no row for the key.
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(409)
				w.Write([]byte(`{"error":"unavailable"}`))
				return
			}
			json.NewEncoder(w).Encode(qualificationStatus{})
		default:
			http.NotFound(w, r)
		}
	}))
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca)
	cp.server.TLS = &tls.Config{ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: roots, MinVersion: tls.VersionTLS13}
	cp.server.StartTLS()
	t.Cleanup(cp.server.Close)
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if e := os.WriteFile(p, b, 0600); e != nil {
			t.Fatal(e)
		}
		return p
	}
	cfg := Config{ServerURL: cp.server.URL, ServerCAFile: write("server.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cp.server.Certificate().Raw})), NodeCAFile: write("node.pem", ca), TicketFile: write("ticket", []byte("ticket")), StateDirectory: filepath.Join(dir, "state"), AutoQualification: true, HelperSocket: "/run/test/helper.sock"}
	return cp, cfg
}

// A clean failed renewal receipt is retained and waits for explicit recovery.
// Before the fix, qualify's refusal of it was fatal for `run`, and every
// restart met the same stored receipt and exited again (the M5 lab02 crash
// loop). Now the heartbeat is accepted and deferred like an expired challenge:
// the receipt is never replaced, the smoke never reruns, nothing is submitted
// as evidence, revocation still stops the node, and qualification-recover
// retires the attempt so that a fresh qualification can follow.
func TestFailedRenewalReceiptDefersUntilExplicitRecovery(t *testing.T) {
	g := testQualificationObservation()
	cp, cfg := newRenewalCP(t, g)
	var smokeMu sync.Mutex
	var smokeIDs []string
	open := func() *Client {
		c, e := Open(cfg)
		if e != nil {
			t.Fatal(e)
		}
		c.SetHelperProbe(func(context.Context, string) (string, error) { return "PreflightPassed", nil })
		c.SetQualificationHelpers(func(context.Context, string) (hostruntime.GenerationObservation, error) { return g, nil }, func(_ context.Context, _, id string) (hostruntime.Receipt, error) {
			smokeMu.Lock()
			smokeIDs = append(smokeIDs, id)
			first := len(smokeIDs) == 1
			smokeMu.Unlock()
			cp.mu.Lock()
			q := cp.issued[len(cp.issued)-1]
			cp.mu.Unlock()
			if first {
				return failedQualificationReceipt(q, g), nil
			}
			return testQualificationReceipt(q, g), nil
		})
		c.SetQualificationLookup(func(context.Context, string, string) (hostruntime.Receipt, bool, error) {
			t.Error("lookup used although the receipt is retained")
			return hostruntime.Receipt{}, false, errors.New("unexpected")
		})
		return c
	}
	smokes := func() int {
		smokeMu.Lock()
		defer smokeMu.Unlock()
		return len(smokeIDs)
	}
	c := open()
	defer func() { c.Close() }()
	if e := c.EnsureEnrolled(context.Background()); e != nil {
		t.Fatal(e)
	}
	// The failing renewal, then restarts: each heartbeat is accepted and
	// deferred, the same retained receipt answers, and nothing reruns.
	var retained hostruntime.Receipt
	for attempt := 0; attempt < 4; attempt++ {
		e := c.Heartbeat(context.Background())
		if !HeartbeatAccepted(e) || !QualificationRecoveryRequired(e) || !errors.Is(e, errQualificationSmokeFailed) || Retryable(e) {
			t.Fatal("failed renewal receipt was not deferred", attempt, e)
		}
		p := c.state.Qualification
		if p == nil || p.Receipt == nil || p.Receipt.Success || !p.Started || p.Accepted != nil {
			t.Fatal("failed receipt not retained", attempt)
		}
		if attempt == 0 {
			retained = *p.Receipt
		} else if receiptDigest(*p.Receipt) != receiptDigest(retained) {
			t.Fatal("retained receipt replaced", attempt)
		}
		if attempt%2 == 1 {
			c.Close()
			c = open()
		}
	}
	cp.mu.Lock()
	issued, results := len(cp.issued), len(cp.results)
	cp.mu.Unlock()
	if smokes() != 1 || issued != 1 || results != 0 {
		t.Fatal("failed renewal reran or was submitted", smokes(), issued, results)
	}
	// Expiry keeps its own precedence and still defers.
	p := c.state.Qualification
	challenge := *p.Challenge
	p.Challenge.IssuedAt, p.Challenge.ExpiresAt = time.Now().Add(-6*time.Minute), time.Now().Add(-time.Minute)
	// (qualify directly: Heartbeat would persist the altered challenge.)
	if e := qualificationHeartbeatError(c.qualify(context.Background(), g.SHA256, false)); !HeartbeatAccepted(e) || !errors.Is(e, errQualificationExpired) {
		t.Fatal("expired failed renewal", e)
	}
	*p.Challenge = challenge
	// Explicit recovery retires the exact attempt, archives the failed
	// receipt unchanged and clears progress; it launches nothing.
	c.Close()
	c = open()
	key := c.state.Qualification.Key
	if e := c.RecoverQualification(context.Background()); e != nil {
		t.Fatal("recovery of a clean failed receipt", e)
	}
	if c.state.Qualification != nil || smokes() != 1 {
		t.Fatal("recovery left progress or launched a guest")
	}
	raw, e := os.ReadFile(filepath.Join(cfg.StateDirectory, "qualification-history", key+".json"))
	if e != nil {
		t.Fatal(e)
	}
	var archived qualificationArchive
	if e = json.Unmarshal(raw, &archived); e != nil || archived.Reason != "explicit_retirement" || archived.Progress.Receipt == nil || receiptDigest(*archived.Progress.Receipt) != receiptDigest(retained) || archived.Progress.Retirement == nil {
		t.Fatal("failed receipt not archived unchanged", e, archived.Reason)
	}
	cp.mu.Lock()
	if cp.retired[challenge.ID] == "" {
		t.Error("control plane did not retire the failed challenge")
	}
	cp.mu.Unlock()
	// The next renewal is fresh: a new key, challenge and operation ID.
	if e = c.Heartbeat(context.Background()); e != nil {
		t.Fatal("fresh qualification after recovery", e)
	}
	if c.state.Qualification == nil || c.state.Qualification.Key == key || c.state.Qualification.Accepted == nil || c.state.Qualification.Challenge.ID == challenge.ID {
		t.Fatal("recovery did not lead to fresh qualification")
	}
	smokeMu.Lock()
	if len(smokeIDs) != 2 || smokeIDs[0] != challenge.ID || smokeIDs[1] == challenge.ID {
		t.Fatal("unexpected smoke operations", smokeIDs)
	}
	smokeMu.Unlock()
}

// Besides explicit recovery, a host generation change is the one automatic
// way out (a reboot changes the boot ID; a helper or artifact change changes
// the profile): it is not a recovery-required deferral. The failed receipt is
// archived unchanged as generation_changed, never submitted, and a fresh
// qualification for the new generation follows with a new key and challenge.
func TestFailedRenewalReceiptArchivedOnGenerationChange(t *testing.T) {
	g1 := testQualificationObservation()
	g2 := testQualificationObservation()
	g2.Generation.BootID = "11111111-89ab-cdef-0123-456789abcdef"
	b, _ := json.Marshal(g2.Generation)
	h := sha256.Sum256(b)
	g2.SHA256 = hex.EncodeToString(h[:])
	cp, cfg := newRenewalCP(t, g1)
	c, e := Open(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	var mu sync.Mutex
	current, smokes := g1, 0
	c.SetHelperProbe(func(context.Context, string) (string, error) { return "PreflightPassed", nil })
	c.SetQualificationHelpers(func(context.Context, string) (hostruntime.GenerationObservation, error) {
		mu.Lock()
		defer mu.Unlock()
		return current, nil
	}, func(_ context.Context, _, id string) (hostruntime.Receipt, error) {
		mu.Lock()
		g := current
		smokes++
		n := smokes
		mu.Unlock()
		cp.mu.Lock()
		q := cp.issued[len(cp.issued)-1]
		cp.mu.Unlock()
		if n == 1 {
			return failedQualificationReceipt(q, g), nil
		}
		return testQualificationReceipt(q, g), nil
	})
	if e = c.EnsureEnrolled(context.Background()); e != nil {
		t.Fatal(e)
	}
	if e = c.Heartbeat(context.Background()); !QualificationRecoveryRequired(e) || !errors.Is(e, errQualificationSmokeFailed) {
		t.Fatal("failed renewal", e)
	}
	key, failed := c.state.Qualification.Key, *c.state.Qualification.Receipt
	mu.Lock()
	current = g2
	mu.Unlock()
	cp.mu.Lock()
	cp.g = g2
	cp.mu.Unlock()
	if e = c.Heartbeat(context.Background()); e != nil {
		t.Fatal("generation change did not lead to fresh qualification", e)
	}
	p := c.state.Qualification
	if p == nil || p.Key == key || p.Generation != g2.SHA256 || p.Accepted == nil || p.Challenge.ID == failed.OperationID {
		t.Fatal("no fresh qualification for the new generation")
	}
	raw, e := os.ReadFile(filepath.Join(cfg.StateDirectory, "qualification-history", key+".json"))
	if e != nil {
		t.Fatal(e)
	}
	var archived qualificationArchive
	if e = json.Unmarshal(raw, &archived); e != nil || archived.Reason != "generation_changed" || archived.Progress.Receipt == nil || receiptDigest(*archived.Progress.Receipt) != receiptDigest(failed) {
		t.Fatal("failed receipt not archived unchanged", e, archived.Reason)
	}
	cp.mu.Lock()
	defer cp.mu.Unlock()
	if smokes != 2 || len(cp.issued) != 2 || len(cp.results) != 1 || cp.results[0].OperationID == failed.OperationID {
		t.Fatal("failed receipt submitted or smoke reran on the old generation", smokes, len(cp.issued), len(cp.results))
	}
}

// Revocation is never deferred: a node holding a failed renewal receipt still
// stops with ErrNodeRevoked (exit 77 in `run`) at its next heartbeat.
func TestFailedRenewalReceiptStillStopsOnRevocation(t *testing.T) {
	g := testQualificationObservation()
	cp, cfg := newRenewalCP(t, g)
	c, e := Open(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetHelperProbe(func(context.Context, string) (string, error) { return "PreflightPassed", nil })
	smokes := 0
	c.SetQualificationHelpers(func(context.Context, string) (hostruntime.GenerationObservation, error) { return g, nil }, func(_ context.Context, _, id string) (hostruntime.Receipt, error) {
		smokes++
		cp.mu.Lock()
		defer cp.mu.Unlock()
		return failedQualificationReceipt(cp.issued[len(cp.issued)-1], g), nil
	})
	if e = c.EnsureEnrolled(context.Background()); e != nil {
		t.Fatal(e)
	}
	if e = c.Heartbeat(context.Background()); !QualificationRecoveryRequired(e) {
		t.Fatal(e)
	}
	cp.mu.Lock()
	cp.revoked = true
	cp.mu.Unlock()
	e = c.Heartbeat(context.Background())
	if !errors.Is(e, ErrNodeRevoked) || HeartbeatAccepted(e) || QualificationRecoveryRequired(e) {
		t.Fatal("revocation while awaiting recovery", e)
	}
	if _, e = os.Stat(filepath.Join(cfg.StateDirectory, revocationFile)); e != nil {
		t.Fatal("no revocation marker", e)
	}
	if smokes != 1 {
		t.Fatal("smoke reran", smokes)
	}
}

// Every refusal that waits for explicit recovery is deferred; corruption, a
// changed request and revocation are not.
func TestQualificationRecoveryRequiredClass(t *testing.T) {
	g := testQualificationObservation()
	node := strings.Repeat("2", 32)
	fresh := func() qualificationChallenge {
		return qualificationChallenge{ID: strings.Repeat("1", 32), NodeID: node, Epoch: 1, GenerationSHA256: g.SHA256, IssuedAt: time.Now(), ExpiresAt: time.Now().Add(5 * time.Minute)}
	}
	noSmoke := func(context.Context, string, string) (hostruntime.Receipt, error) {
		t.Fatal("relaunched retained work")
		return hostruntime.Receipt{}, nil
	}
	cases := []struct {
		name       string
		progress   func() *qualificationProgress
		generation string
		want       error
	}{
		{"failed receipt", func() *qualificationProgress {
			q := fresh()
			r := failedQualificationReceipt(q, g)
			return &qualificationProgress{Key: strings.Repeat("3", 32), Generation: g.SHA256, Challenge: &q, Started: true, Receipt: &r}
		}, g.SHA256, errQualificationSmokeFailed},
		{"failed receipt, only DNS failed", func() *qualificationProgress {
			q := fresh()
			r := failedOnlyDNSReceipt(q, g)
			return &qualificationProgress{Key: strings.Repeat("3", 32), Generation: g.SHA256, Challenge: &q, Started: true, Receipt: &r}
		}, g.SHA256, errQualificationSmokeFailed},
		{"failed receipt expired", func() *qualificationProgress {
			q := fresh()
			r := failedQualificationReceipt(q, g)
			q.IssuedAt, q.ExpiresAt = time.Now().Add(-6*time.Minute), time.Now().Add(-time.Minute)
			return &qualificationProgress{Key: strings.Repeat("3", 32), Generation: g.SHA256, Challenge: &q, Started: true, Receipt: &r}
		}, g.SHA256, errQualificationExpired},
		{"started expired", func() *qualificationProgress {
			q := fresh()
			q.IssuedAt, q.ExpiresAt = time.Now().Add(-6*time.Minute), time.Now().Add(-time.Minute)
			return &qualificationProgress{Key: strings.Repeat("3", 32), Generation: g.SHA256, Challenge: &q, Started: true}
		}, g.SHA256, errQualificationExpired},
		{"recovery pending", func() *qualificationProgress {
			q := fresh()
			return &qualificationProgress{Key: strings.Repeat("3", 32), RetirementKey: strings.Repeat("4", 32), Generation: g.SHA256, Challenge: &q, Started: true}
		}, g.SHA256, errQualificationRecoveryPending},
		{"previous generation unresolved", func() *qualificationProgress {
			q := fresh()
			return &qualificationProgress{Key: strings.Repeat("3", 32), Generation: g.SHA256, Challenge: &q, Started: true}
		}, strings.Repeat("f", 64), errQualificationPreviousUnsolved},
	}
	for _, tc := range cases {
		p := tc.progress()
		before, _ := json.Marshal(p)
		c := &Client{state: state{NodeID: node, Qualification: p}, qualificationSmoke: noSmoke}
		e := qualificationHeartbeatError(c.qualify(context.Background(), tc.generation, false))
		if !HeartbeatAccepted(e) || !QualificationRecoveryRequired(e) || !errors.Is(e, tc.want) || Retryable(e) {
			t.Fatal(tc.name, e)
		}
		after, _ := json.Marshal(c.state.Qualification)
		if c.state.Qualification != p || string(before) != string(after) {
			t.Fatal(tc.name, "retained progress changed")
		}
		want := tc.want.Error()
		if tc.want == errQualificationRecoveryPending {
			// The marker names the retained condition it waits on.
			want += " (started smoke has no retained receipt)"
		}
		if e.(*QualificationDeferred).Unwrap().Error() != want {
			t.Fatal(tc.name, "message changed", e.(*QualificationDeferred).Unwrap())
		}
	}
	// The messages are what operators and the lab journal observer match.
	for _, m := range []struct {
		want string
		err  error
	}{
		{"qualification smoke failed; retained receipt requires recovery", errQualificationSmokeFailed},
		{"qualification challenge expired; retained progress requires recovery", errQualificationExpired},
		{"qualification recovery pending; explicit recovery required", errQualificationRecoveryPending},
		{"unresolved qualification on previous generation; recovery required", errQualificationPreviousUnsolved},
	} {
		if m.err.Error() != m.want {
			t.Fatal("message", m.err.Error())
		}
	}
	// Outside the class: invalid persisted progress (corruption), a refused
	// control-plane request, revocation and plain failures stay fatal.
	q := fresh()
	bad := &Client{state: state{NodeID: node, Qualification: &qualificationProgress{Key: "short", Generation: g.SHA256, Challenge: &q}}}
	if e := qualificationHeartbeatError(bad.qualify(context.Background(), g.SHA256, false)); HeartbeatAccepted(e) || QualificationRecoveryRequired(e) || e == nil {
		t.Fatal("invalid progress deferred", e)
	}
	for _, e := range []error{&RequestError{Status: 409}, ErrNodeRevoked, errors.New("qualification smoke failed; retained receipt requires recovery"), errors.New("qualification history retention required")} {
		if d := qualificationHeartbeatError(e); HeartbeatAccepted(d) || QualificationRecoveryRequired(d) || d != e {
			t.Fatal("deferred outside the class", e)
		}
	}
	if !QualificationRecoveryRequired(&QualificationDeferred{cause: errQualificationSmokeFailed}) || QualificationRecoveryRequired(nil) {
		t.Fatal("predicate")
	}
}
