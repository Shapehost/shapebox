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
	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/machines"
	"github.com/ccycv/agents-cloud/internal/resourcepolicy"
	"github.com/ccycv/agents-cloud/internal/runtimeprofile"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func nodeProvenanceFixture(t *testing.T) (hostruntime.QualificationProvenance, *qualificationProgress) {
	t.Helper()
	g := testQualificationObservation().Generation
	shape := runtimeprofile.Legacy()
	g.RuntimeProfile = &shape
	g.RuntimeProfileSHA256 = shape.SHA256()
	g.CgroupDevice = 1
	g.CgroupInode = 3
	envelope := hostruntime.ResourceEnvelope{Version: 1, Policy: resourcepolicy.Policy{Version: 1, Node: resourcepolicy.NodeProcess{MemoryMaxBytes: 64 << 20, TransferSlots: 1}, Host: resourcepolicy.HostAllocation{SystemReserveBytes: 1 << 30, HelperReserveBytes: 256 << 20, NodeReserveBytes: 128 << 20, RuntimeBudgetBytes: 3 << 30}}, HostTotalBytes: 8 << 30, Fleet: hostruntime.FleetLimits{UIDBase: 65536, GIDBase: 65536, VCPUs: 2, MemoryMiB: 1536, DiskMiB: 3072}, QualificationReserve: &hostruntime.QualificationReserve{VCPUs: 1, MemoryMiB: 768, DiskMiB: 768}, NodeExecutableSHA256: g.HelperSHA256}
	for _, path := range []string{"/", "/system.slice", "/system.slice/agents-cloud-helper.service", "/system.slice/agents-cloud-helper.service/persistent", "/system.slice/agents-cloud-helper.service/smoke", "/system.slice/agents-cloud-helper.service/supervisor", "/system.slice/agents-cloud-node.service"} {
		envelope.Cgroups = append(envelope.Cgroups, hostruntime.ResourceCgroup{Path: path, MemoryMax: "max", MemorySwapMax: "max"})
	}
	envelope.Cgroups[6].MemoryMax = "67108864"
	envelope.Cgroups[6].MemorySwapMax = "0"
	g.ResourceEnvelope = &envelope
	root := g
	root.WorkspaceInode = 4
	root.ProfileSHA256 = strings.Repeat("f", 64)
	hash := func(v any) string {
		raw, _ := json.Marshal(v)
		sum := sha256.Sum256(raw)
		return hex.EncodeToString(sum[:])
	}
	now := time.Now().UTC().Add(-time.Second)
	q := qualificationChallenge{ID: strings.Repeat("1", 32), NodeID: "node", Epoch: 1, GenerationSHA256: hash(g), IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
	r := testQualificationReceipt(q, hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: g, SHA256: q.GenerationSHA256})
	comp := checkpoint.Compatibility{Architecture: g.Architecture, HostID: g.MachineIDHash, HostBootID: g.BootID, HostKernel: g.Kernel, CPUFingerprintSHA256: g.CPUIdentitySHA256, MicrocodeFingerprintSHA256: strings.Repeat("e", 64), FirecrackerVersion: "1.16.0", JailerVersion: "1.16.0", DeviceLayoutSHA256: strings.Repeat("a", 64)}
	capture := hostruntime.QualificationProvenance{Version: 1, Root: root, Lane: g, RootCompatibility: comp, LaneCompatibility: comp, Receipt: r, ReceiptSHA256: receiptDigest(r), StartedAt: now, CompletedAt: now.Add(3 * time.Millisecond)}
	a := qualificationAccepted{ChallengeID: q.ID, Epoch: q.Epoch, GenerationSHA256: q.GenerationSHA256, ReceiptSHA256: receiptDigest(r), AcceptedAt: now.Add(4 * time.Millisecond), ValidUntil: now.Add(15 * time.Minute), Scope: "linux_smoke_only"}
	p := &qualificationProgress{Key: strings.Repeat("2", 32), Generation: q.GenerationSHA256, Challenge: &q, Started: true, Receipt: &r, Accepted: &a}
	if !capture.Valid() {
		t.Fatal("node capture fixture")
	}
	return capture, p
}
func TestQualificationProvenanceBindingRetriesLostHelperAck(t *testing.T) {
	capture, p := nodeProvenanceFixture(t)
	key, _ := executiongrant.GenerateKey()
	signer, _ := executiongrant.NewSigner(key)
	posts := 0
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/nodes/qualification/provenance-authorize" || len(r.TLS.PeerCertificates) == 0 {
			t.Error("wrong authenticated endpoint")
			http.Error(w, "bad", 403)
			return
		}
		var got hostruntime.QualificationProvenance
		if json.NewDecoder(r.Body).Decode(&got) != nil || got.SHA256() != capture.SHA256() {
			t.Error("changed capture")
			http.Error(w, "bad", 400)
			return
		}
		posts++
		a := hostruntime.QualificationProvenanceAcceptance{Version: 1, NodeID: p.Challenge.NodeID, ChallengeID: p.Challenge.ID, Epoch: p.Accepted.Epoch, GenerationSHA256: p.Generation, ReceiptSHA256: p.Accepted.ReceiptSHA256, ProvenanceSHA256: capture.SHA256(), AcceptedAt: p.Accepted.AcceptedAt, ValidUntil: p.Accepted.ValidUntil}
		now := time.Now().UTC()
		g, e := signer.SignCheckpoint(executiongrant.QualificationProvenanceAcceptScope, a.SHA256(), a.NodeID, a.GenerationSHA256, a.ChallengeID, now, now.Add(30*time.Second))
		if e != nil {
			t.Error(e)
		}
		json.NewEncoder(w).Encode(machines.QualificationProvenanceAuthorization{Acceptance: a, Grant: g})
	}))
	server.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	pair := server.TLS.Certificates[0]
	private, e := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if e != nil {
		t.Fatal(e)
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]})
	c := &Client{cfg: Config{StateDirectory: t.TempDir(), HelperSocket: "/run/helper.sock", ServerURL: server.URL}, rootPEM: cert, state: state{NodeID: p.Challenge.NodeID, Qualification: p, CertificatePEM: cert, KeyPEM: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})}}
	binds := 0
	lookups := 0
	c.SetQualificationProvenanceHelpers(func(context.Context, string, string) (*hostruntime.QualificationProvenance, error) {
		lookups++
		return &capture, nil
	}, func(_ context.Context, _ string, a hostruntime.QualificationProvenanceAcceptance, g executiongrant.Grant) error {
		binds++
		if !a.ValidFor(capture) {
			t.Fatal("changed binding")
		}
		if binds == 1 {
			return errors.New("lost helper acknowledgement")
		}
		return nil
	})
	if e = c.bindQualificationProvenanceLocked(context.Background(), p); !Retryable(e) || p.ProvenanceSHA256 != "" {
		t.Fatal("lost reply discarded retry", e)
	}
	if e = c.bindQualificationProvenanceLocked(context.Background(), p); e != nil || p.ProvenanceSHA256 != capture.SHA256() {
		t.Fatal("binding retry", e)
	}
	if e = c.bindQualificationProvenanceLocked(context.Background(), p); e != nil || posts != 2 || binds != 2 || lookups != 2 {
		t.Fatal("completed binding repeated network", e, posts, binds, lookups)
	}
	raw, e := os.ReadFile(filepath.Join(c.cfg.StateDirectory, "identity.json"))
	if e != nil {
		t.Fatal(e)
	}
	var persisted state
	if json.Unmarshal(raw, &persisted) != nil || persisted.Qualification.ProvenanceSHA256 != capture.SHA256() {
		t.Fatal("binding not durable")
	}
}

func TestQualificationProvenanceUnavailableAndInvalidProgress(t *testing.T) {
	_, p := nodeProvenanceFixture(t)
	c := &Client{cfg: Config{StateDirectory: t.TempDir()}, state: state{NodeID: p.Challenge.NodeID, Qualification: p}}
	calls := 0
	c.SetQualificationProvenanceHelpers(func(context.Context, string, string) (*hostruntime.QualificationProvenance, error) {
		calls++
		if calls == 1 {
			return nil, errors.New("helper unavailable")
		}
		return nil, nil
	}, func(context.Context, string, hostruntime.QualificationProvenanceAcceptance, executiongrant.Grant) error {
		t.Fatal("missing capture bound")
		return nil
	})
	if e := c.bindQualificationProvenanceLocked(context.Background(), p); !Retryable(e) || p.ProvenanceUnavailable {
		t.Fatal("temporary failure became permanent", e)
	}
	if e := c.bindQualificationProvenanceLocked(context.Background(), p); e != nil || !p.ProvenanceUnavailable {
		t.Fatal("legacy absence", e)
	}
	if e := c.bindQualificationProvenanceLocked(context.Background(), p); e != nil || calls != 2 {
		t.Fatal("legacy absence repeatedly queried", e, calls)
	}
	if e := c.validateQualification(); e != nil {
		t.Fatal("legacy absence invalidated accepted qualification", e)
	}
	p.ProvenanceSHA256 = strings.Repeat("a", 64)
	if e := c.validateQualification(); e == nil {
		t.Fatal("both accepted and unavailable provenance")
	}
	p.ProvenanceUnavailable = false
	p.Accepted = nil
	if e := c.validateQualification(); e == nil {
		t.Fatal("binding without CP acceptance")
	}
}
