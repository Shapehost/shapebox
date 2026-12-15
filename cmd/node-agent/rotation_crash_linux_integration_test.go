//go:build linux && integration

package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/nodeclient"
)

// Interrupt only the first acknowledgement, after the new certificate was
// installed and presented over TLS but before the control plane can retire
// the old one. The restarted executable must finish that exact rotation.
func TestNodeAgentRotationCrashAndRevocation(t *testing.T) {
	pending := make(chan [32]byte, 1)
	release := make(chan struct{})
	var requests, rotations, acknowledgements atomic.Int32
	var lastHeartbeat atomic.Pointer[time.Time]
	f := newRotationAgent(t, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			switch r.URL.Path {
			case "/v1/nodes/heartbeat":
				received := time.Now()
				lastHeartbeat.Store(&received)
			case "/v1/nodes/rotate":
				rotations.Add(1)
			case "/v1/nodes/rotate/ack":
				if acknowledgements.Add(1) == 1 {
					if r.Method != http.MethodPost || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
						http.Error(w, "missing client certificate", http.StatusForbidden)
						return
					}
					pending <- sha256.Sum256(r.TLS.PeerCertificates[0].Raw)
					select {
					case <-release:
					case <-r.Context().Done():
					}
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	})
	defer close(release)
	node := f.cfg.ExpectedNodeID
	run := func(verb string, want int, args ...string) {
		t.Helper()
		cmd := f.command(t, verb, args...)
		var stderr bytes.Buffer
		if want == nodeclient.RevokedExitStatus {
			cmd.Stderr = &stderr
		}
		err := cmd.Run()
		if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != want || (err == nil) != (want == 0) {
			t.Fatalf("%s did not exit with status %d", verb, want)
		}
		if want == nodeclient.RevokedExitStatus && bytes.Count(stderr.Bytes(), []byte(nodeclient.RevokedMessage+"\n")) != 1 {
			t.Fatal("expected exactly one revocation message")
		}
	}
	sequence := func(want int, revoked bool) {
		t.Helper()
		var ok bool
		if err := f.db.QueryRowContext(f.ctx, `SELECT last_sequence=$2 AND (revoked_at IS NOT NULL)=$3 FROM nodes WHERE id=$1`, node, want, revoked).Scan(&ok); err != nil || !ok {
			t.Fatalf("unexpected control-plane state at sequence %d", want)
		}
	}
	run("enroll", 0)
	run("heartbeat", 0)
	sequence(1, false)
	rotate := f.command(t, "rotate")
	if err := rotate.Start(); err != nil {
		t.Fatal("could not start rotation")
	}
	done := make(chan error, 1)
	go func() { done <- rotate.Wait() }()
	var fingerprint [32]byte
	select {
	case fingerprint = <-pending:
	case <-done:
		t.Fatal("rotation exited before acknowledgement")
	case <-time.After(20 * time.Second):
		_ = rotate.Process.Kill()
		<-done
		t.Fatal("rotation never reached acknowledgement")
	}
	if err := rotate.Process.Kill(); err != nil {
		<-done
		t.Fatal("could not interrupt pending rotation")
	}
	if err := <-done; err == nil || rotate.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatal("rotation was not killed while awaiting acknowledgement")
	}

	checkRotation := func(acked bool) {
		t.Helper()
		var ok bool
		if err := f.db.QueryRowContext(f.ctx, `SELECT
 (SELECT count(*) FROM node_certificates WHERE node_id=$1)=2 AND
 (SELECT count(*) FROM node_rotation_receipts WHERE node_id=$1)=1 AND
 (SELECT count(*) FROM audit_events WHERE action='certificate.rotate' AND target_id=$1)=1 AND
 EXISTS(SELECT FROM node_rotation_receipts r
 JOIN node_certificates old ON old.node_id=r.node_id AND old.fingerprint=r.old_fingerprint
 JOIN node_certificates fresh ON fresh.node_id=r.node_id AND fresh.fingerprint=r.new_fingerprint
 WHERE r.node_id=$1 AND r.new_fingerprint=$2 AND r.superseded_at IS NULL
 AND (r.acknowledged_at IS NOT NULL)=$3 AND fresh.status='active'
 AND old.status=CASE WHEN $3 THEN 'retired' ELSE 'overlap' END)`, node, fingerprint[:], acked).Scan(&ok); err != nil || !ok {
			t.Fatalf("unexpected rotation history with acknowledged=%t", acked)
		}
		// Only inspect non-secret fields. Never include the state or child output
		// in a test failure.
		var state struct {
			Sequence int64 `json:"sequence"`
			Pending  *struct {
				Installed bool `json:"installed"`
			} `json:"pending_rotation"`
		}
		raw, err := os.ReadFile(filepath.Join(f.cfg.StateDirectory, "identity.json"))
		if err != nil || json.Unmarshal(raw, &state) != nil || state.Sequence != 1 || (state.Pending == nil) != acked || (!acked && !state.Pending.Installed) {
			t.Fatalf("unexpected durable rotation state with acknowledged=%t", acked)
		}
	}
	checkRotation(false)
	run("rotate", 0)
	checkRotation(true)
	if rotations.Load() != 1 || acknowledgements.Load() != 2 {
		t.Fatal("restart did not retry only the acknowledgement")
	}
	run("heartbeat", 0)
	sequence(2, false)

	// Use the installed command flags and the production heartbeat interval.
	// Wait for this process to accept a heartbeat before revoking its identity.
	agent := f.command(t, "run", "--ensure-enrolled")
	var stderr bytes.Buffer
	agent.Stderr = &stderr
	stdout, err := agent.StdoutPipe()
	if err != nil || agent.Start() != nil {
		t.Fatal("could not start the running agent")
	}
	defer func() {
		if agent.ProcessState == nil {
			_ = agent.Process.Kill()
			_ = agent.Wait()
		}
	}()
	output := bufio.NewScanner(stdout)
	if !output.Scan() || output.Text() != "Heartbeat accepted" {
		t.Fatal("running agent did not accept a heartbeat")
	}
	sequence(3, false)
	before := requests.Load()
	started := time.Now()
	if err := f.nodes.Revoke(f.ctx, f.adminID, node); err != nil {
		t.Fatal("revocation failed")
	}
	returned := time.Now()
	if output.Scan() || output.Err() != nil {
		t.Fatal("unexpected output after revocation")
	}
	err = agent.Wait()
	waited := time.Now()
	if err == nil || agent.ProcessState == nil || agent.ProcessState.ExitCode() != nodeclient.RevokedExitStatus ||
		bytes.Count(stderr.Bytes(), []byte(nodeclient.RevokedMessage+"\n")) != 1 {
		t.Fatal("running agent did not exit 77 with one revocation message")
	}
	// Commit falls inside Revoke. The agent must still be alive when its
	// refused heartbeat reaches the handler and must have exited by Wait.
	// All four timestamps use this test process's monotonic clock.
	received := lastHeartbeat.Load()
	if received == nil || received.Before(started) || received.After(waited) || requests.Load() != before+1 {
		t.Fatal("expected one heartbeat during revocation")
	}
	t.Logf("isolated revocation commit to process exit: lower=%s upper=%s",
		max(0, received.Sub(returned)), waited.Sub(started))
	var previous []byte
	for i := range 3 {
		if i > 0 {
			run("run", nodeclient.RevokedExitStatus, "--ensure-enrolled")
		}
		sequence(3, true)
		if requests.Load() != before+1 {
			t.Fatal("expected one refusal and no further network requests")
		}
		entries, err := os.ReadDir(f.cfg.StateDirectory)
		if err != nil {
			t.Fatal("cannot read node state directory")
		}
		count := 0
		for _, entry := range entries {
			if strings.Contains(entry.Name(), "revoked") {
				count++
			}
		}
		path := filepath.Join(f.cfg.StateDirectory, "revoked.json")
		info, err := os.Lstat(path)
		if err != nil || count != 1 || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			t.Fatal("expected a single protected revocation marker")
		}
		var marker struct {
			Version     int       `json:"version"`
			Node        string    `json:"node_id"`
			Certificate string    `json:"certificate_sha256"`
			Path        string    `json:"path"`
			ObservedAt  time.Time `json:"observed_at"`
		}
		raw, err := os.ReadFile(path)
		if err != nil || json.Unmarshal(raw, &marker) != nil || marker.Version != 1 || marker.Node != node || marker.Certificate != hex.EncodeToString(fingerprint[:]) || marker.Path != "/v1/nodes/heartbeat" || marker.ObservedAt.IsZero() || i > 0 && !bytes.Equal(previous, raw) {
			t.Fatal("revocation marker missing, changed, or bound to the wrong certificate")
		}
		previous = raw
	}
}
