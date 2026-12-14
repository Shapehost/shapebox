package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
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

	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/nodepki"
)

const agentTestNode = "fb235e48527d8c1a2f7c2796216921b7"

func TestExitStatusForRevocation(t *testing.T) {
	var out bytes.Buffer
	if code := exitStatus([]string{"run"}, nodeclient.ErrNodeRevoked, &out); code != nodeclient.RevokedExitStatus || out.String() != "node revoked by control plane; stopping\n" {
		t.Fatalf("revoked: %d %q", code, out.String())
	}
	out.Reset()
	if code := exitStatus([]string{"run"}, errors.Join(nodeclient.ErrNodeRevoked, errors.New("marker detail")), &out); code != nodeclient.RevokedExitStatus || !strings.HasPrefix(out.String(), "node revoked by control plane; stopping\n") || !strings.Contains(out.String(), "marker detail") {
		t.Fatalf("revoked with detail: %d %q", code, out.String())
	}
	out.Reset()
	if code := exitStatus([]string{"run"}, &nodeclient.RequestError{Status: 403}, &out); code != 1 || out.String() != "node agent failed: control-plane request failed\n" {
		t.Fatalf("other failure: %d %q", code, out.String())
	}
	out.Reset()
	if code := exitStatus([]string{"run"}, nil, &out); code != 0 || out.Len() != 0 {
		t.Fatal("success", code)
	}
	// Only the service command exits 77. A one-shot command (often run from a
	// copy of the node unit that keeps SuccessExitStatus=77) fails with 1, so
	// systemd never reports the refused operation as a success.
	for _, args := range [][]string{{"qualification-recover"}, {"receive-command"}, {"runtime-start"}, {"heartbeat"}, {"reboot-observe"}, nil} {
		out.Reset()
		if code := exitStatus(args, nodeclient.ErrNodeRevoked, &out); code != 1 || out.String() != "node agent failed: node revoked by control plane\n" {
			t.Fatalf("one-shot %v: %d %q", args, code, out.String())
		}
	}
	if nodeclient.RevokedExitStatus == 1 || nodeclient.RevokedExitStatus == 2 || nodeclient.RevokedExitStatus > 125 {
		t.Fatal("revoked exit status collides with ordinary, panic or shell statuses")
	}
}

// agentCP is a fake control plane over mTLS for whole `node-agent run` calls.
type agentCP struct {
	server     *httptest.Server
	config     string
	state      string
	redeemed   atomic.Int64
	heartbeats atomic.Int64
	mu         sync.Mutex
	status     int
	body       string
}

func newAgentCP(t *testing.T) *agentCP {
	t.Helper()
	requireAgentJournal(t)
	return newAgentCPWithNodeHandler(t, nil)
}

func newAgentCPWithNodeHandler(t *testing.T, handler http.Handler) *agentCP {
	t.Helper()
	ca, key, e := nodepki.GenerateCA()
	if e != nil {
		t.Fatal(e)
	}
	issuer, e := nodepki.LoadIssuer(ca, key)
	if e != nil {
		t.Fatal(e)
	}
	cp := &agentCP{}
	cp.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/node-enrollments/redeem" {
			cp.redeemed.Add(1)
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
		if handler != nil {
			handler.ServeHTTP(w, r)
			return
		}
		cp.heartbeats.Add(1)
		if r.URL.Path != "/v1/nodes/heartbeat" || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			w.WriteHeader(401)
			w.Write([]byte(`{"error":"node_identity_required"}`))
			return
		}
		cp.mu.Lock()
		status, body := cp.status, cp.body
		cp.mu.Unlock()
		w.WriteHeader(status)
		w.Write([]byte(body))
	}))
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca)
	cp.server.TLS = &tls.Config{ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: roots, MinVersion: tls.VersionTLS13}
	cp.server.StartTLS()
	t.Cleanup(cp.server.Close)
	dir := t.TempDir()
	cp.state = filepath.Join(dir, "state")
	files := map[string][]byte{"server.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cp.server.Certificate().Raw}), "node.pem": ca, "ticket": []byte("test-ticket")}
	cfg, _ := json.Marshal(map[string]string{"server_url": cp.server.URL, "server_ca_file": filepath.Join(dir, "server.pem"), "node_ca_file": filepath.Join(dir, "node.pem"), "ticket_file": filepath.Join(dir, "ticket"), "state_directory": cp.state})
	files["node.json"] = cfg
	for name, b := range files {
		if e := os.WriteFile(filepath.Join(dir, name), b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	cp.config = filepath.Join(dir, "node.json")
	return cp
}

func (cp *agentCP) answer(status int, body string) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	cp.status, cp.body = status, body
}

func TestRunStopsOnVerifiedRevocationAndStaysStopped(t *testing.T) {
	cp := newAgentCP(t)
	cp.answer(403, `{"error":"node_revoked","node_id":"`+agentTestNode+`"}`)
	args := []string{"run", "--ensure-enrolled", "--config", cp.config}
	var out bytes.Buffer
	if code := exitStatus(args, run(args), &out); code != nodeclient.RevokedExitStatus || out.String() != nodeclient.RevokedMessage+"\n" {
		t.Fatalf("first start: %d %q", code, out.String())
	}
	if cp.redeemed.Load() != 1 || cp.heartbeats.Load() != 1 {
		t.Fatal("unexpected requests", cp.redeemed.Load(), cp.heartbeats.Load())
	}
	if _, e := os.Stat(filepath.Join(cp.state, "revoked.json")); e != nil {
		t.Fatal("no durable marker", e)
	}
	// systemd would not restart it; a manual start, or a boot with the unit
	// enabled, stops at once: no enrollment and no heartbeat.
	cp.answer(200, `{}`)
	for i := 0; i < 2; i++ {
		out.Reset()
		if code := exitStatus(args, run(args), &out); code != nodeclient.RevokedExitStatus || out.String() != nodeclient.RevokedMessage+"\n" {
			t.Fatalf("restart: %d %q", code, out.String())
		}
	}
	if cp.redeemed.Load() != 1 || cp.heartbeats.Load() != 1 {
		t.Fatal("restart with marker reached the control plane", cp.redeemed.Load(), cp.heartbeats.Load())
	}
	// A one-shot command on the revoked host (as the lab's oneshot copies of
	// the node unit run it) is refused locally and fails with status 1.
	for _, command := range []string{"heartbeat", "qualification-recover", "receive-command"} {
		out.Reset()
		oneShot := []string{command, "--config", cp.config}
		if code := exitStatus(oneShot, run(oneShot), &out); code != 1 || out.String() != "node agent failed: node revoked by control plane\n" {
			t.Fatalf("%s on a revoked host: %d %q", command, code, out.String())
		}
	}
	if cp.redeemed.Load() != 1 || cp.heartbeats.Load() != 1 {
		t.Fatal("one-shot command with marker reached the control plane", cp.redeemed.Load(), cp.heartbeats.Load())
	}
}

// Transient unavailability keeps the bounded-backoff loop and never stops the
// agent as revoked, even with the revocation body on a 503.
func TestRunRetriesTransientUnavailability(t *testing.T) {
	cp := newAgentCP(t)
	cp.answer(503, `{"error":"node_revoked","node_id":"`+agentTestNode+`"}`)
	reader, writer, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	stderr := os.Stderr
	os.Stderr = writer
	captured := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(reader)
		captured <- string(b)
	}()
	done := make(chan error, 1)
	go func() { done <- run([]string{"run", "--ensure-enrolled", "--config", cp.config}) }()
	deadline := time.Now().Add(20 * time.Second)
	// The control plane counts a heartbeat when the request arrives, before
	// the agent has read the refusal and logged its retry, so a stop at the
	// second heartbeat could beat the second retry line. The agent sends the
	// next heartbeat only after logging and waiting out its backoff, so the
	// third one proves two complete retries.
	for cp.heartbeats.Load() < 3 {
		select {
		case e := <-done:
			os.Stderr = stderr
			writer.Close()
			t.Fatalf("run returned during transient unavailability: %v\n%s", e, <-captured)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("no retry")
		}
		time.Sleep(20 * time.Millisecond)
	}
	// run holds signal.NotifyContext for SIGTERM while it loops; this is the
	// service manager's stop.
	if e = syscall.Kill(os.Getpid(), syscall.SIGTERM); e != nil {
		t.Fatal(e)
	}
	var runErr error
	select {
	case runErr = <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("run did not stop on SIGTERM")
	}
	os.Stderr = stderr
	writer.Close()
	log := <-captured
	if runErr != nil || exitStatus([]string{"run"}, runErr, io.Discard) != 0 {
		t.Fatal("transient run result", runErr)
	}
	if strings.Count(log, "Control plane unavailable; retrying") < 2 || strings.Contains(log, nodeclient.RevokedMessage) {
		t.Fatalf("transient log:\n%s", log)
	}
	if _, e := os.Stat(filepath.Join(cp.state, "revoked.json")); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("transient unavailability wrote the marker", e)
	}
}
