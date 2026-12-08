package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/nodeclient"
)

// runStart runs one whole `node-agent run` until until() holds, then calls
// stop (SIGTERM or a revocation) and returns run's result and its log.
func runStart(t *testing.T, cp *renewalAgentCP, until func() bool, stop func()) (error, string) {
	t.Helper()
	args := []string{"run", "--ensure-enrolled", "--config", cp.config}
	capture := captureStderr(t)
	done := make(chan error, 1)
	go func() { done <- run(args) }()
	deadline := time.Now().Add(20 * time.Second)
	for !until() {
		select {
		case e := <-done:
			t.Fatalf("run returned: %v\n%s", e, capture())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("condition not reached\n%s", capture())
		}
		time.Sleep(5 * time.Millisecond)
	}
	stop()
	select {
	case e := <-done:
		return e, capture()
	case <-time.After(20 * time.Second):
		capture()
		t.Fatal("run did not stop")
	}
	return nil, ""
}

// editQualification rewrites .qualification in identity.json, leaving every
// other field byte-for-byte unchanged.
func editQualification(t *testing.T, cp *renewalAgentCP, edit func(map[string]json.RawMessage)) map[string]json.RawMessage {
	t.Helper()
	path := filepath.Join(cp.state, "identity.json")
	raw, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var state, q map[string]json.RawMessage
	if e = json.Unmarshal(raw, &state); e != nil {
		t.Fatal(e)
	}
	if e = json.Unmarshal(state["qualification"], &q); e != nil {
		t.Fatal(e)
	}
	if edit != nil {
		edit(q)
		if state["qualification"], e = json.Marshal(q); e != nil {
			t.Fatal(e)
		}
		if raw, e = json.Marshal(state); e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(path, raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	return q
}

// The #606 trap through whole `node-agent run` starts, as systemd and an
// operator meet it. The control plane refuses the challenge before any row
// exists (409). A node carrying the retirement marker an earlier release's
// qualification-recover left behind used to report a bare "recovery pending"
// at every start and never ask for the challenge again. Now:
//   - the marked start keeps heartbeating and names the retained condition,
//     and asks for no challenge;
//   - `node-agent qualification-recover` exits 1 with the typed unknown-key
//     result, retires and archives nothing, and keeps the request key;
//   - the next start reports the original refusal again, repeats the same
//     key's challenge, and runs the smoke once the control plane issues it;
//   - a revocation still stops it with exit 77 and revoked.json.
func TestRunRecoversUnknownQualificationKeyAcrossRestart(t *testing.T) {
	g := renewalTestGeneration()
	cp := newRenewalAgentCP(t, g.SHA256)
	cp.refuseChallenge = 409
	smokes := setRenewalHelpers(t, g, func(id string) hostruntime.Receipt { return validRenewalReceipt(g, id) })
	sigterm := func() {
		if e := syscall.Kill(os.Getpid(), syscall.SIGTERM); e != nil {
			t.Fatal(e)
		}
	}
	refused := "Qualification refused by control plane; not Ready, repeating the same request at the next heartbeat: qualification challenge refused by control plane (HTTP 409)"
	pending := "Qualification awaiting explicit recovery (node-agent qualification-recover): qualification recovery pending; explicit recovery required (no challenge retained for the request key)"

	// Start 1: the refused challenge.
	base, challenges0 := cp.heartbeats.Load(), cp.challenges.Load()
	e, log := runStart(t, cp, func() bool { return cp.heartbeats.Load() >= base+3 }, sigterm)
	if e != nil || !strings.Contains(log, refused) || strings.Contains(log, "node agent failed") {
		t.Fatalf("start 1: %v\n%s", e, log)
	}
	// Every start-1 heartbeat is followed by its challenge request, and the
	// last one can reach the control plane after run returned (its bytes
	// were already sent). Let it land before start 2 counts challenges, or
	// start 2 is blamed for it. A heartbeat whose challenge was never sent
	// (stopped in between) ends the wait at the deadline.
	for deadline := time.Now().Add(2 * time.Second); cp.challenges.Load()-challenges0 < cp.heartbeats.Load()-base && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	key := string(editQualification(t, cp, nil)["key"])
	// The state an earlier release's unknown-key recovery left behind.
	editQualification(t, cp, func(q map[string]json.RawMessage) {
		q["retirement_key"] = json.RawMessage(`"` + strings.Repeat("7", 32) + `"`)
	})

	// Start 2: the marker no longer hides the condition; nothing is asked.
	base, challenges := cp.heartbeats.Load(), cp.challenges.Load()
	e, log = runStart(t, cp, func() bool { return cp.heartbeats.Load() >= base+3 }, sigterm)
	if e != nil || !strings.Contains(log, pending) || strings.Contains(log, refused) || strings.Contains(log, "node agent failed") {
		t.Fatalf("start 2: %v\n%s", e, log)
	}
	if cp.challenges.Load() != challenges {
		t.Fatal("challenge requested behind the marker")
	}

	// The operator's recovery: typed, exit 1, nothing retired or archived.
	recoverArgs := []string{"qualification-recover", "--config", cp.config}
	capture := captureStderr(t)
	e = run(recoverArgs)
	var out bytes.Buffer
	code := exitStatus(recoverArgs, e, &out)
	capture()
	if !nodeclient.QualificationKeyUnknown(e) || code != 1 || !strings.Contains(out.String(), "node agent failed: qualification recovery: control plane has no qualification for the request key; nothing retired, recovery marker cleared") {
		t.Fatalf("recovery: %v %d\n%s", e, code, out.String())
	}
	if cp.statuses.Load() != 1 || cp.retires.Load() != 0 {
		t.Fatal("unknown key retired", cp.statuses.Load(), cp.retires.Load())
	}
	if _, err := os.Stat(filepath.Join(cp.state, "qualification-history")); !os.IsNotExist(err) {
		t.Fatal("unknown key archived", err)
	}
	q := editQualification(t, cp, nil)
	if _, marked := q["retirement_key"]; marked || string(q["key"]) != key {
		t.Fatal("marker kept or key replaced")
	}

	// Start 3: the original refusal again, then the same key qualifies as
	// far as this control plane allows (its result answer is 409), and a
	// revocation stops it.
	base, challenges = cp.heartbeats.Load(), cp.challenges.Load()
	issued := false
	e, log = runStart(t, cp, func() bool {
		if !issued && cp.heartbeats.Load() >= base+2 && cp.challenges.Load() >= challenges+2 {
			cp.mu.Lock()
			cp.refuseChallenge = 0
			cp.mu.Unlock()
			issued = true
		}
		return issued && cp.results.Load() >= 1
	}, func() {
		cp.mu.Lock()
		cp.revoked = true
		cp.mu.Unlock()
	})
	if !errors.Is(e, nodeclient.ErrNodeRevoked) || exitStatus([]string{"run"}, e, &out) != nodeclient.RevokedExitStatus {
		t.Fatalf("revocation: %v\n%s", e, log)
	}
	if !strings.Contains(log, refused) || strings.Contains(log, "recovery pending") || strings.Contains(log, "node agent failed") {
		t.Fatalf("start 3 log:\n%s", log)
	}
	if smokes.Load() != 1 || string(editQualification(t, cp, nil)["key"]) != key || cp.retires.Load() != 0 {
		t.Fatal("same key did not proceed", smokes.Load())
	}
	if _, err := os.Stat(filepath.Join(cp.state, "revoked.json")); err != nil {
		t.Fatal("no revocation marker", err)
	}
}
