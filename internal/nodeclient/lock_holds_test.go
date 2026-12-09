package nodeclient

import (
	"context"
	"crypto/sha256"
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
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestpty"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/terminalrelay"
)

// These tests pin the lock hierarchy documented on Client: c.mu is held only
// for local state. On lab02 one heartbeat iteration held c.mu for 40.6 s
// (likely the 15-minute qualification renewal, which runs a smoke microVM) and
// the generation-2 terminal request got no reply within the gateway's 8 s
// relay call.

const lockHoldNode = "0123456789abcdef0123456789abcdef"

// simulatedRenewal is how long a held step waits if the test never releases
// it: the lab02 observation, rounded down.
const simulatedRenewal = 40 * time.Second

// lockProbe bounds work that needs c.mu only briefly. It is far below the
// gateway's 8 s relay call.
const lockProbe = 2 * time.Second

type lockHarness struct {
	t      *testing.T
	c      *Client
	broker *terminalrelay.Broker
	g      hostruntime.GenerationObservation

	// hold names the one step that blocks (see holdAt); entered is signaled
	// when it is reached and release ends it.
	hold     string
	entered  chan struct{}
	release  chan struct{}
	released sync.Once

	mu          sync.Mutex
	challenge   qualificationChallenge
	resultCalls int
	relayConns  []*websocket.Conn
	relayCerts  [][32]byte
}

// holdAt blocks while step is the held step, up to simulatedRenewal.
func (h *lockHarness) holdAt(ctx context.Context, step string) {
	if step != h.hold {
		return
	}
	select {
	case h.entered <- struct{}{}:
	default:
	}
	select {
	case <-h.release:
	case <-ctx.Done():
	case <-time.After(simulatedRenewal):
	}
}

func (h *lockHarness) unblock() { h.released.Do(func() { close(h.release) }) }

func newLockHarness(t *testing.T, hold string, autoQualification bool) *lockHarness {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	h := &lockHarness{t: t, hold: hold, entered: make(chan struct{}, 1), release: make(chan struct{}), g: testQualificationObservation(), broker: terminalrelay.New(ctx)}
	t.Cleanup(h.unblock)
	t.Cleanup(h.broker.Close)
	ca, caKey, e := nodepki.GenerateCA()
	if e != nil {
		t.Fatal(e)
	}
	issuer, e := nodepki.LoadIssuer(ca, caKey)
	if e != nil {
		t.Fatal(e)
	}
	issue := func(csrPEM string) []byte {
		csr, e := nodepki.ParseCSR([]byte(csrPEM))
		if e != nil {
			t.Error(e)
			return nil
		}
		cert, _, e := issuer.Issue(csr, lockHoldNode, "lab")
		if e != nil {
			t.Error(e)
		}
		return cert
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/node-enrollments/redeem" && len(r.TLS.VerifiedChains) == 0 {
			http.Error(w, "unauthorized", 401)
			return
		}
		switch r.URL.Path {
		case "/v1/node-enrollments/redeem":
			var input map[string]string
			json.NewDecoder(r.Body).Decode(&input)
			json.NewEncoder(w).Encode(map[string]string{"node_id": lockHoldNode, "certificate_pem": string(issue(input["csr_pem"])), "ca_pem": string(ca)})
		case "/v1/nodes/heartbeat":
			var input struct {
				Sequence int64 `json:"sequence"`
			}
			json.NewDecoder(r.Body).Decode(&input)
			h.holdAt(r.Context(), "control_plane")
			json.NewEncoder(w).Encode(map[string]any{"id": lockHoldNode, "sequence": input.Sequence, "state": "Validating", "linux_smoke_current": false})
		case "/v1/nodes/qualification/challenge":
			now := time.Now().UTC()
			h.mu.Lock()
			h.challenge = qualificationChallenge{ID: strings.Repeat("1", 32), NodeID: lockHoldNode, Epoch: 1, GenerationSHA256: h.g.SHA256, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
			q := h.challenge
			h.mu.Unlock()
			json.NewEncoder(w).Encode(q)
		case "/v1/nodes/qualification/result":
			var receipt hostruntime.Receipt
			json.NewDecoder(r.Body).Decode(&receipt)
			now := time.Now().UTC()
			h.mu.Lock()
			h.resultCalls++
			q := h.challenge
			h.mu.Unlock()
			json.NewEncoder(w).Encode(qualificationAccepted{ChallengeID: q.ID, Epoch: q.Epoch, GenerationSHA256: h.g.SHA256, ReceiptSHA256: receiptDigest(receipt), AcceptedAt: now, ValidUntil: now.Add(15 * time.Minute), Scope: "linux_smoke_only"})
		case "/v1/nodes/rotate":
			var input map[string]string
			json.NewDecoder(r.Body).Decode(&input)
			h.holdAt(r.Context(), "rotate")
			json.NewEncoder(w).Encode(issuedIdentity{NodeID: lockHoldNode, CertificatePEM: string(issue(input["csr_pem"])), CAPEM: string(ca)})
		case "/v1/nodes/rotate/ack":
			h.holdAt(r.Context(), "rotate_ack")
			json.NewEncoder(w).Encode(map[string]bool{"acknowledged": true})
		case "/v1/nodes/terminal-relay":
			sum := sha256.Sum256(r.TLS.PeerCertificates[0].Raw)
			conn, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{terminalrelay.Subprotocol}})
			if e != nil {
				return
			}
			h.mu.Lock()
			h.relayConns = append(h.relayConns, conn)
			h.relayCerts = append(h.relayCerts, sum)
			h.mu.Unlock()
			h.broker.ServeNode(r.Context(), lockHoldNode, conn, func(context.Context) error { return nil })
		default:
			http.NotFound(w, r)
		}
	}))
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca)
	server.TLS = &tls.Config{ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: roots, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	t.Cleanup(server.Close)
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if e := os.WriteFile(p, b, 0600); e != nil {
			t.Fatal(e)
		}
		return p
	}
	cfg := Config{ServerURL: server.URL, ServerCAFile: write("server.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})), NodeCAFile: write("node.pem", ca), TicketFile: write("ticket", []byte("ticket")), StateDirectory: filepath.Join(dir, "state"), AutoQualification: autoQualification, TerminalRelay: true, HelperSocket: "/run/test/helper.sock"}
	c, e := Open(cfg)
	if e != nil {
		t.Fatal(e)
	}
	// Cleanups run last-in first-out: release held steps before Close waits
	// for the operations holding them.
	t.Cleanup(c.Close)
	t.Cleanup(h.unblock)
	h.c = c
	c.relays.wait = 300 * time.Millisecond
	c.relays.grace = 200 * time.Millisecond
	c.SetHelperProbe(func(ctx context.Context, _ string) (string, error) {
		h.holdAt(ctx, "helper_probe")
		return "PreflightPassed", nil
	})
	c.SetQualificationHelpers(func(ctx context.Context, _ string) (hostruntime.GenerationObservation, error) {
		h.holdAt(ctx, "generation_probe")
		return h.g, nil
	}, func(ctx context.Context, _, id string) (hostruntime.Receipt, error) {
		h.holdAt(ctx, "qualification_smoke")
		h.mu.Lock()
		q := h.challenge
		h.mu.Unlock()
		if id != q.ID {
			t.Error("smoke for an unknown challenge")
		}
		return testQualificationReceipt(q, h.g), nil
	})
	c.SetRuntimePTYDiscovery(func(_ context.Context, _ string, d guestpty.Discovery, _ executiongrant.Grant) (guestpty.DiscoveryResult, error) {
		return relayResult(d), nil
	})
	c.SetRuntimePTY(func(context.Context, string, guestpty.Request, executiongrant.Grant) (guestpty.Result, error) {
		return guestpty.Result{}, errors.New("unused")
	})
	if e = c.EnsureEnrolled(context.Background()); e != nil {
		t.Fatal(e)
	}
	return h
}

// waitHeld waits until the held step is reached.
func (h *lockHarness) waitHeld() {
	h.t.Helper()
	select {
	case <-h.entered:
	case <-time.After(10 * time.Second):
		h.t.Fatal("held step", h.hold, "never reached")
	}
}

// startRelay runs the deployed terminal relay supervisor until cleanup.
func (h *lockHarness) startRelay() {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); h.c.RunTerminalRelay(ctx, func() {}) }()
	h.t.Cleanup(func() { cancel(); <-done })
}

func (h *lockHarness) relayConnections() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.relayConns)
}

// dropRelay closes the newest relay connection from the gateway side, so the
// node reconnects.
func (h *lockHarness) dropRelay() {
	h.mu.Lock()
	conn := h.relayConns[len(h.relayConns)-1]
	h.mu.Unlock()
	conn.CloseNow()
}

// relayCall sends one terminal discovery through the broker, as the gateway's
// bounded relay call does.
func (h *lockHarness) relayCall(what string) {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), lockProbe)
	defer cancel()
	if _, e := h.broker.Call(ctx, lockHoldNode, lockRelayDiscovery(h.t, lockHoldNode)); e != nil {
		h.t.Fatal(what, "got no relay reply within", lockProbe, e)
	}
}

func lockRelayDiscovery(t *testing.T, node string) terminalrelay.Request {
	t.Helper()
	q := relayRequest(t, strings.Repeat("a", 32))
	d := *q.Discovery
	d.NodeID = node
	sum, _ := d.SHA256()
	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	grant, e := signer.SignPTYDiscovery(sum, d.NodeID, d.NodeGenerationSHA256, d.StartOperationID, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	return terminalrelay.Request{Discovery: &d, Grant: grant}
}

// within fails the test if f does not return within limit. A goroutine left
// blocked on c.mu finishes once the held step is released at cleanup.
func within(t *testing.T, limit time.Duration, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(limit):
		t.Fatalf("%s did not finish within %v: c.mu is held across slow work", what, limit)
	}
}

// clientLockFree proves c.mu is acquirable through two public short-lock
// readers.
func clientLockFree(t *testing.T, c *Client, what string) {
	t.Helper()
	within(t, lockProbe, what+": CertificateNotAfter", func() { c.CertificateNotAfter() })
	within(t, lockProbe, what+": RotationDue", func() { c.RotationDue() })
}

func (h *lockHarness) pending() *pendingRotation {
	h.c.mu.Lock()
	defer h.c.mu.Unlock()
	return h.c.state.Pending
}

// TestSlowHeartbeatWorkDoesNotHoldClientLock holds each slow heartbeat step in
// turn (the qualification smoke microVM, helper artifact validation, the
// helper probe and the control-plane call) and proves that while it is held:
// c.mu is free; the terminal relay reconnects and answers within the gateway's
// relay call bound; and a certificate rotation completes, which needs the
// relay identity watcher to notice the new certificate and the successor
// connection to dial. Re-holding c.mu across any held step fails the matching
// subtest.
func TestSlowHeartbeatWorkDoesNotHoldClientLock(t *testing.T) {
	for _, step := range []string{"qualification_smoke", "generation_probe", "helper_probe", "control_plane"} {
		t.Run(step, func(t *testing.T) {
			h := newLockHarness(t, step, true)
			h.startRelay()
			waitFor(t, 5*time.Second, "first relay connection", func() bool { live, _ := h.broker.Live(lockHoldNode); return live })
			heartbeat := make(chan error, 1)
			go func() { heartbeat <- h.c.Heartbeat(context.Background()) }()
			h.waitHeld()

			clientLockFree(t, h.c, step)

			// Reconnect: the gateway drops the connection; the node dials again
			// (terminalRelayOnce takes a c.mu snapshot) and serves.
			h.dropRelay()
			waitFor(t, 5*time.Second, "relay reconnect during "+step, func() bool {
				live, _ := h.broker.Live(lockHoldNode)
				return live && h.relayConnections() == 2
			})
			h.relayCall("reconnected relay during " + step)

			// Rotation: install (identityMu, short c.mu), the watcher sees the
			// new certificate, the successor dials, the old connection drains,
			// and the acknowledgement clears the pending rotation.
			deadline := time.Now().Add(15 * time.Second)
			for h.pending() != nil || h.relayConnections() < 3 {
				if time.Now().After(deadline) {
					t.Fatal("rotation did not complete during", step)
				}
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				if e := h.c.Rotate(ctx); e != nil {
					cancel()
					t.Fatal("rotation during", step, e)
				}
				cancel()
			}
			h.c.mu.Lock()
			block, _ := pem.Decode(h.c.state.CertificatePEM)
			h.c.mu.Unlock()
			h.mu.Lock()
			last := h.relayCerts[len(h.relayCerts)-1]
			h.mu.Unlock()
			if last != sha256.Sum256(block.Bytes) {
				t.Fatal("successor relay did not use the rotated certificate")
			}
			h.relayCall("rotated relay during " + step)

			select {
			case e := <-heartbeat:
				t.Fatal("held step ended before the probes finished", e)
			default:
			}
			h.unblock()
			select {
			case e := <-heartbeat:
				if e != nil {
					t.Fatal("heartbeat after release", e)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("heartbeat did not finish after release")
			}
			h.c.mu.Lock()
			accepted := h.c.state.Qualification != nil && h.c.state.Qualification.Accepted != nil
			h.c.mu.Unlock()
			if !accepted {
				t.Fatal("qualification not accepted after", step)
			}
		})
	}
}

// Work done without c.mu commits only if the progress it started from is
// still installed: a concurrent change during the smoke microVM discards the
// receipt instead of overwriting the newer progress.
func TestQualificationCommitDiscardsChangedProgress(t *testing.T) {
	for _, change := range []string{"replaced", "advanced_in_place"} {
		t.Run(change, func(t *testing.T) {
			h := newLockHarness(t, "qualification_smoke", true)
			heartbeat := make(chan error, 1)
			go func() { heartbeat <- h.c.Heartbeat(context.Background()) }()
			h.waitHeld()
			c := h.c
			c.mu.Lock()
			current := c.state.Qualification
			if !current.Started || current.Receipt != nil {
				c.mu.Unlock()
				t.Fatal("smoke ran before Started was durable")
			}
			switch change {
			case "replaced":
				replacement := *current
				c.state.Qualification = &replacement
			case "advanced_in_place":
				current.RetirementKey = strings.Repeat("9", 32)
			}
			c.qualificationEpoch++
			if e := c.save(); e != nil {
				c.mu.Unlock()
				t.Fatal(e)
			}
			installed := c.state.Qualification
			c.mu.Unlock()
			h.unblock()
			var e error
			select {
			case e = <-heartbeat:
			case <-time.After(10 * time.Second):
				t.Fatal("heartbeat did not finish")
			}
			if !HeartbeatAccepted(e) || !errors.Is(e, errStateChanged) || !Retryable(e) {
				t.Fatal("stale smoke result was not discarded as retryable", e)
			}
			c.mu.Lock()
			stale := c.state.Qualification != installed || c.state.Qualification.Receipt != nil || c.state.Qualification.Accepted != nil
			c.mu.Unlock()
			if stale {
				t.Fatal("stale smoke result committed")
			}
			raw, err := os.ReadFile(filepath.Join(c.cfg.StateDirectory, "identity.json"))
			if err != nil {
				t.Fatal(err)
			}
			var persisted state
			if json.Unmarshal(raw, &persisted) != nil || persisted.Qualification == nil || persisted.Qualification.Receipt != nil {
				t.Fatal("stale smoke result persisted")
			}
			h.mu.Lock()
			defer h.mu.Unlock()
			if h.resultCalls != 0 {
				t.Fatal("stale receipt submitted", h.resultCalls)
			}
		})
	}
}

// The rotation request runs without c.mu, and its certificate is installed
// only if the same pending rotation is still staged.
func TestRotationIssuanceDoesNotHoldClientLockAndDiscardsChangedPending(t *testing.T) {
	h := newLockHarness(t, "rotate", false)
	c := h.c
	c.mu.Lock()
	before := append([]byte(nil), c.state.CertificatePEM...)
	c.mu.Unlock()
	installed := make(chan error, 1)
	go func() { _, e := c.installRotation(context.Background()); installed <- e }()
	h.waitHeld()
	clientLockFree(t, c, "rotation issuance")
	key, csr, e := nodepki.GenerateKeyCSR()
	if e != nil {
		t.Fatal(e)
	}
	c.mu.Lock()
	replacement := &pendingRotation{Key: strings.Repeat("7", 32), KeyPEM: key, CSRPEM: csr, OldFingerprint: c.state.Pending.OldFingerprint}
	c.state.Pending = replacement
	c.mu.Unlock()
	h.unblock()
	select {
	case e = <-installed:
	case <-time.After(10 * time.Second):
		t.Fatal("rotation did not finish")
	}
	if !errors.Is(e, errStateChanged) || !Retryable(e) {
		t.Fatal("stale issuance not discarded", e)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if string(c.state.CertificatePEM) != string(before) || c.state.Pending != replacement || replacement.Installed {
		t.Fatal("stale issuance installed")
	}
}

// Heartbeats no longer hold c.mu across the control-plane call; heartbeatMu
// still delivers sequence numbers one at a time and in order.
func TestHeartbeatSequenceOrderedWithoutClientLock(t *testing.T) {
	h := newLockHarness(t, "none", false)
	var inflight, overlaps atomic.Int32
	var mu sync.Mutex
	var seen []int64
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Sequence int64 `json:"sequence"`
		}
		json.NewDecoder(r.Body).Decode(&input)
		if inflight.Add(1) > 1 {
			overlaps.Add(1)
		}
		mu.Lock()
		seen = append(seen, input.Sequence)
		mu.Unlock()
		time.Sleep(20 * time.Millisecond)
		inflight.Add(-1)
		json.NewEncoder(w).Encode(map[string]any{"id": lockHoldNode, "sequence": input.Sequence, "state": "Validating"})
	}))
	server.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	c := h.c
	c.mu.Lock()
	c.cfg.ServerURL = server.URL
	c.rootPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	start := c.state.Sequence
	c.mu.Unlock()
	const n = 6
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if e := c.Heartbeat(context.Background()); e != nil {
				t.Error(e)
			}
		}()
	}
	wg.Wait()
	if overlaps.Load() != 0 {
		t.Fatal("heartbeats overlapped at the control plane", overlaps.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != n {
		t.Fatal("heartbeats", seen)
	}
	for i, s := range seen {
		if s != start+int64(i)+1 {
			t.Fatal("sequence out of order", seen)
		}
	}
}

// A lifecycle command holds lifecycleMu, not c.mu, across its helper calls (a
// runtime start may take 140 s): c.mu stays free, and a second lifecycle
// command still waits for the first.
func TestLifecycleCommandsSerializeWithoutClientLock(t *testing.T) {
	open, _ := commandClientFixture(t, http.NotFoundHandler())
	c := open()
	defer c.Close()
	c.mu.Lock()
	c.cfg.HelperSocket = "/run/test/helper.sock"
	c.mu.Unlock()
	first, second := testAssignedCommand(), testAssignedCommand()
	second.OperationID = strings.Repeat("6", 32)
	if !second.Valid() {
		t.Fatal("invalid second assignment")
	}
	seedPublicationRestore(t, c, first)
	seedPublicationRestore(t, c, second)
	entered, release := make(chan string, 2), make(chan struct{})
	var firstLeaving atomic.Bool
	var released sync.Once
	unblock := func() { released.Do(func() { close(release) }) }
	defer unblock()
	c.SetRuntimeLookup(func(ctx context.Context, _ string, operation string) (*hostruntime.PersistentStatus, error) {
		entered <- operation
		if operation == first.OperationID {
			select {
			case <-release:
			case <-time.After(simulatedRenewal):
			}
			firstLeaving.Store(true)
		} else if !firstLeaving.Load() {
			t.Error("second lifecycle command overlapped the first")
		}
		return nil, errors.New("helper unavailable")
	})
	results := make(chan error, 2)
	go func() { _, e := c.RuntimeCommand(context.Background(), first.OperationID, "start"); results <- e }()
	select {
	case op := <-entered:
		if op != first.OperationID {
			t.Fatal("unexpected first operation", op)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("first runtime start never reached the helper")
	}
	clientLockFree(t, c, "runtime start")
	go func() { _, e := c.RuntimeCommand(context.Background(), second.OperationID, "start"); results <- e }()
	select {
	case op := <-entered:
		t.Fatal("second lifecycle command ran while the first held the helper", op)
	case <-time.After(300 * time.Millisecond):
	}
	unblock()
	select {
	case op := <-entered:
		if op != second.OperationID {
			t.Fatal("unexpected second operation", op)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("second lifecycle command never ran")
	}
	for i := 0; i < 2; i++ {
		if e := <-results; e == nil {
			t.Fatal("helper failure not reported")
		}
	}
}

// A gateway-side disconnect ends the terminal relay session and the supervisor
// dials again within its one-second retry. Before the fix the session's drain
// watcher waited on the connection context, not the session's, so the ended
// session blocked in drained() until a certificate change dialed a successor.
func TestTerminalRelayReconnectsAfterGatewayDrop(t *testing.T) {
	h := newLockHarness(t, "none", false)
	h.startRelay()
	waitFor(t, 5*time.Second, "first relay connection", func() bool { live, _ := h.broker.Live(lockHoldNode); return live })
	for i := 2; i <= 3; i++ {
		h.dropRelay()
		waitFor(t, 5*time.Second, "relay reconnect after gateway drop", func() bool {
			live, _ := h.broker.Live(lockHoldNode)
			return live && h.relayConnections() == i
		})
		h.relayCall("reconnected relay")
	}
}
