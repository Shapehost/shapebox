package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/nodepki"
)

// renewalAgentCP is a fake control plane for whole `node-agent run` calls with
// automatic qualification: heartbeat, challenge and result, and a switch that
// revokes the node.
type renewalAgentCP struct {
	server     *httptest.Server
	config     string
	state      string
	heartbeats atomic.Int64
	challenges atomic.Int64
	results    atomic.Int64
	statuses   atomic.Int64
	retires    atomic.Int64
	mu         sync.Mutex
	challenge  map[string]any
	revoked    bool
	// refuseChallenge, when set, answers the challenge with this status, and
	// refuseBody, when set, with this body instead of {"error":"unavailable"}.
	refuseChallenge int
	refuseBody      string
	// acceptance, when set, answers the result with 200 and this body
	// instead of 409.
	acceptance map[string]any
	// oversize answers the named path with this status and a
	// revocation-shaped body padded past the 64 KiB response bound (the
	// heartbeat is still counted).
	oversize map[string]int
	// currentAfterResult reports linux_smoke_current once a result was
	// answered, as the control plane does after an acceptance.
	currentAfterResult bool
	beatObserved       func(int64)
}

func newRenewalAgentCP(t *testing.T, generation string) *renewalAgentCP {
	t.Helper()
	requireAgentJournal(t)
	ca, key, e := nodepki.GenerateCA()
	if e != nil {
		t.Fatal(e)
	}
	issuer, e := nodepki.LoadIssuer(ca, key)
	if e != nil {
		t.Fatal(e)
	}
	cp := &renewalAgentCP{}
	cp.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/node-enrollments/redeem" {
			var in map[string]string
			json.NewDecoder(r.Body).Decode(&in)
			csr, e := nodepki.ParseCSR([]byte(in["csr_pem"]))
			if e != nil {
				w.WriteHeader(400)
				return
			}
			cert, _, e := issuer.Issue(csr, agentTestNode, "lab")
			if e != nil {
				w.WriteHeader(500)
				return
			}
			json.NewEncoder(w).Encode(map[string]string{"node_id": agentTestNode, "certificate_pem": string(cert), "ca_pem": string(ca)})
			return
		}
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			w.WriteHeader(401)
			return
		}
		cp.mu.Lock()
		defer cp.mu.Unlock()
		if cp.revoked {
			w.WriteHeader(403)
			w.Write([]byte(`{"error":"node_revoked","node_id":"` + agentTestNode + `"}`))
			return
		}
		if status, ok := cp.oversize[r.URL.Path]; ok {
			if r.URL.Path == "/v1/nodes/heartbeat" {
				cp.heartbeats.Add(1)
			}
			w.WriteHeader(status)
			w.Write([]byte(`{"error":"node_revoked","node_id":"` + agentTestNode + `","pad":"` + strings.Repeat("x", 70000) + `"}`))
			return
		}
		switch r.URL.Path {
		case "/v1/nodes/heartbeat":
			cp.heartbeats.Add(1)
			var in struct {
				Sequence int64 `json:"sequence"`
			}
			json.NewDecoder(r.Body).Decode(&in)
			if cp.beatObserved != nil {
				cp.beatObserved(in.Sequence)
			}
			json.NewEncoder(w).Encode(map[string]any{"id": agentTestNode, "sequence": in.Sequence, "state": "Validating", "linux_smoke_current": cp.currentAfterResult && cp.results.Load() > 0})
		case "/v1/nodes/qualification/challenge":
			cp.challenges.Add(1)
			if cp.refuseChallenge != 0 {
				w.WriteHeader(cp.refuseChallenge)
				if cp.refuseBody != "" {
					w.Write([]byte(cp.refuseBody))
					return
				}
				w.Write([]byte(`{"error":"unavailable"}`))
				return
			}
			if cp.challenge == nil {
				now := time.Now().UTC()
				cp.challenge = map[string]any{"id": strings.Repeat("1", 32), "node_id": agentTestNode, "epoch": 1, "generation_sha256": generation, "issued_at": now, "expires_at": now.Add(5 * time.Minute)}
			}
			json.NewEncoder(w).Encode(cp.challenge)
		case "/v1/nodes/qualification/result":
			cp.results.Add(1)
			if cp.acceptance != nil {
				json.NewEncoder(w).Encode(cp.acceptance)
				return
			}
			w.WriteHeader(409)
		case "/v1/nodes/qualification/status":
			// No row for any request key (the challenge is only refused or
			// answered here, never recorded).
			cp.statuses.Add(1)
			w.Write([]byte(`{"found":false}`))
		case "/v1/nodes/qualification/retire":
			cp.retires.Add(1)
			w.WriteHeader(409)
			w.Write([]byte(`{"error":"unavailable"}`))
		default:
			w.WriteHeader(404)
		}
	}))
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca)
	cp.server.TLS = &tls.Config{ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: roots, MinVersion: tls.VersionTLS13}
	cp.server.StartTLS()
	t.Cleanup(cp.server.Close)
	dir := t.TempDir()
	cp.state = filepath.Join(dir, "state")
	files := map[string][]byte{"server.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cp.server.Certificate().Raw}), "node.pem": ca, "ticket": []byte("test-ticket")}
	cfg, _ := json.Marshal(map[string]any{"server_url": cp.server.URL, "server_ca_file": filepath.Join(dir, "server.pem"), "node_ca_file": filepath.Join(dir, "node.pem"), "ticket_file": filepath.Join(dir, "ticket"), "state_directory": cp.state, "auto_qualification": true, "helper_socket": "/run/agents-cloud-test/helper.sock"})
	files["node.json"] = cfg
	for name, b := range files {
		if e := os.WriteFile(filepath.Join(dir, name), b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	cp.config = filepath.Join(dir, "node.json")
	return cp
}

func renewalTestGeneration() hostruntime.GenerationObservation {
	g := hostruntime.HostGeneration{Artifacts: &hostruntime.RuntimeArtifacts{Architecture: "amd64", Helper: strings.Repeat("c", 64), Firecracker: strings.Repeat("1", 64), Jailer: strings.Repeat("2", 64), Kernel: strings.Repeat("3", 64), RootFS: strings.Repeat("4", 64), DataDisk: strings.Repeat("5", 64)}, PreflightPolicySHA256: strings.Repeat("e", 64), Version: 1, BootID: "01234567-89ab-cdef-0123-456789abcdef", MachineIDHash: strings.Repeat("a", 64), Architecture: "amd64", Kernel: "test", CPUIdentitySHA256: strings.Repeat("b", 64), HelperSHA256: strings.Repeat("c", 64), ProfileSHA256: strings.Repeat("d", 64), WorkspaceDevice: 1, WorkspaceInode: 2, FilesystemType: 3}
	b, _ := json.Marshal(g)
	h := sha256.Sum256(b)
	return hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: g, SHA256: hex.EncodeToString(h[:]), RestrictedNetwork: true}
}

// captureStderr redirects os.Stderr until the returned function is called,
// which restores it and returns what was written.
func captureStderr(t *testing.T) func() string {
	t.Helper()
	reader, writer, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	saved := os.Stderr
	os.Stderr = writer
	captured := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(reader)
		captured <- string(b)
	}()
	return func() string {
		os.Stderr = saved
		writer.Close()
		return <-captured
	}
}

// The M5 lab02 crash loop: one failed renewal smoke (a guest internet probe
// blip) left a clean failed receipt that `run` treated as fatal, so the
// service exited, met the same retained receipt at every restart, and the
// start limit stopped the unit for good. Now `run` keeps heartbeating while the
// receipt waits for qualification-recover, never reruns or submits it, and a
// revocation still stops it with exit 77.
func TestRunKeepsHeartbeatingWithFailedRenewalReceipt(t *testing.T) {
	g := renewalTestGeneration()
	cp := newRenewalAgentCP(t, g.SHA256)
	var smokes atomic.Int64
	savedInterval, savedOverride := heartbeatInterval, overrideQualificationHelpers
	t.Cleanup(func() { heartbeatInterval, overrideQualificationHelpers = savedInterval, savedOverride })
	heartbeatInterval = 20 * time.Millisecond
	overrideQualificationHelpers = func(c *nodeclient.Client) {
		c.SetHelperProbe(func(context.Context, string) (string, error) { return "PreflightPassed", nil })
		c.SetQualificationHelpers(func(context.Context, string) (hostruntime.GenerationObservation, error) { return g, nil }, func(_ context.Context, _, id string) (hostruntime.Receipt, error) {
			smokes.Add(1)
			now := time.Now().UTC()
			// The lab02 receipt of 2026-11-23 10:12:45Z (failed_stage=dns-allow,
			// guest ready, storage passed, cleanup verified, guest torn down).
			return hostruntime.Receipt{Version: 2, Scope: "linux_smoke_only", OperationID: id, ProfileSHA256: g.Generation.ProfileSHA256, HostGeneration: &g.Generation, GenerationSHA256: g.SHA256, StartedAt: now, CompletedAt: now.Add(10 * time.Second), Success: false, ErrorCode: "smoke_failed", Evidence: hostruntime.Evidence{Storage: &hostruntime.StorageEvidence{SourceImagesUnchanged: true, Mode: "xfs_reflink_v1", ProbeBytes: 1 << 20, CloneVerified: true, IndependentWrites: true, ReopenedVerified: true, RootImageCloned: true, DataImageCloned: true}, GuestReady: true, GuestBootID: "1d0a4788-b6d1-4ef3-87ad-c724b4a4c0c1", BlockProbeVerified: true, CleanupVerified: true, Network: &hostruntime.NetworkEvidence{Mode: "restricted_ipv4_egress", FailedStage: "dns-allow"}}}, nil
		})
	}
	args := []string{"run", "--ensure-enrolled", "--config", cp.config}
	// Start 1 runs the failing renewal; start 2 is the restart that used to
	// exit at once on the retained receipt.
	for start := 1; start <= 2; start++ {
		stop := captureStderr(t)
		done := make(chan error, 1)
		base := cp.heartbeats.Load()
		go func() { done <- run(args) }()
		deadline := time.Now().Add(20 * time.Second)
		for cp.heartbeats.Load() < base+3 {
			select {
			case e := <-done:
				t.Fatalf("start %d: run returned with a retained failed receipt: %v\n%s", start, e, stop())
			default:
			}
			if time.Now().After(deadline) {
				stop()
				t.Fatal("no heartbeats", start)
			}
			time.Sleep(5 * time.Millisecond)
		}
		if start == 1 {
			// The service manager's stop.
			if e := syscall.Kill(os.Getpid(), syscall.SIGTERM); e != nil {
				t.Fatal(e)
			}
			var runErr error
			select {
			case runErr = <-done:
			case <-time.After(20 * time.Second):
				t.Fatal("run did not stop on SIGTERM")
			}
			log := stop()
			if runErr != nil {
				t.Fatal("stop result", runErr)
			}
			if !strings.Contains(log, "Qualification awaiting explicit recovery (node-agent qualification-recover): qualification smoke failed; retained receipt requires recovery") || strings.Contains(log, "node agent failed") {
				t.Fatalf("start 1 log:\n%s", log)
			}
			// A one-shot heartbeat still exits 1, and still names the reason
			// (the deferral's own message does not carry it).
			stop = captureStderr(t)
			oneShot := []string{"heartbeat", "--config", cp.config}
			e := run(oneShot)
			var out bytes.Buffer
			code := exitStatus(oneShot, e, &out)
			log = stop()
			if !nodeclient.QualificationRecoveryRequired(e) || code != 1 || !strings.Contains(log, "Qualification awaiting explicit recovery (node-agent qualification-recover): qualification smoke failed; retained receipt requires recovery") {
				t.Fatalf("one-shot heartbeat: %v %d\n%s%s", e, code, log, out.String())
			}
			continue
		}
		// Recovery cannot run beside the daemon: the state lock is held.
		if cfg, e := nodeclient.LoadConfig(cp.config); e != nil {
			t.Fatal(e)
		} else if c, e := nodeclient.Open(cfg); e == nil || !strings.Contains(e.Error(), "node state already in use") {
			if c != nil {
				c.Close()
			}
			t.Fatal("state opened beside the running agent", e)
		}
		cp.mu.Lock()
		cp.revoked = true
		cp.mu.Unlock()
		var runErr error
		select {
		case runErr = <-done:
		case <-time.After(20 * time.Second):
			stop()
			t.Fatal("revocation did not stop run")
		}
		log := stop()
		var out bytes.Buffer
		if !errors.Is(runErr, nodeclient.ErrNodeRevoked) || exitStatus(args, runErr, &out) != nodeclient.RevokedExitStatus {
			t.Fatalf("revocation while awaiting recovery: %v\n%s", runErr, log)
		}
		if !strings.Contains(log, "qualification smoke failed; retained receipt requires recovery") {
			t.Fatalf("start 2 log:\n%s", log)
		}
	}
	if smokes.Load() != 1 || cp.challenges.Load() != 1 || cp.results.Load() != 0 {
		t.Fatal("failed receipt reran or was submitted", smokes.Load(), cp.challenges.Load(), cp.results.Load())
	}
	if _, e := os.Stat(filepath.Join(cp.state, "revoked.json")); e != nil {
		t.Fatal("no revocation marker", e)
	}
}
