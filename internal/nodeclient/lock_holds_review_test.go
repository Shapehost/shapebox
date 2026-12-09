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
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/nodepki"
)

// Review tests for the lock hierarchy (PR #451): the claims that the first
// round of tests did not pin.

// notReturned fails if done closes within the window: the operation should
// still be waiting for a lock held by the work in flight.
func notReturned(t *testing.T, done <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-done:
		t.Fatal(what, "did not wait for the work in flight")
	case <-time.After(300 * time.Millisecond):
	}
}

func returned(t *testing.T, done <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal(what, "did not finish after the held work ended")
	}
}

// Close must not release the state-directory lock under a running
// operation. It now waits on lifecycleMu, identityMu, heartbeatMu and
// qualificationMu in turn; each subtest holds work under exactly one of them.
func TestCloseWaitsForEveryLongLock(t *testing.T) {
	closeAfter := func(t *testing.T, c *Client, release func(), work <-chan struct{}) {
		t.Helper()
		closed := make(chan struct{})
		go func() { defer close(closed); c.Close() }()
		notReturned(t, closed, "Close")
		// Close waits on a long lock, not on mu: short readers still run.
		clientLockFree(t, c, "Close waiting")
		c.mu.Lock()
		held := c.lock != nil
		c.mu.Unlock()
		if !held {
			t.Fatal("state lock released under running work")
		}
		release()
		returned(t, work, "held work")
		returned(t, closed, "Close")
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.lock != nil {
			t.Fatal("Close kept the state lock")
		}
	}
	t.Run("lifecycle", func(t *testing.T) {
		open, _ := commandClientFixture(t, http.NotFoundHandler())
		c := open()
		defer c.Close()
		c.mu.Lock()
		c.cfg.HelperSocket = "/run/test/helper.sock"
		c.mu.Unlock()
		command := testAssignedCommand()
		seedPublicationRestore(t, c, command)
		entered, release := make(chan struct{}, 1), make(chan struct{})
		var once sync.Once
		defer once.Do(func() { close(release) })
		c.SetRuntimeLookup(func(context.Context, string, string) (*hostruntime.PersistentStatus, error) {
			entered <- struct{}{}
			select {
			case <-release:
			case <-time.After(simulatedRenewal):
			}
			return nil, errors.New("helper unavailable")
		})
		work := make(chan struct{})
		go func() { defer close(work); c.RuntimeCommand(context.Background(), command.OperationID, "start") }()
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("runtime start never reached the helper")
		}
		closeAfter(t, c, func() { once.Do(func() { close(release) }) }, work)
	})
	t.Run("identity", func(t *testing.T) {
		h := newLockHarness(t, "rotate", false)
		work := make(chan struct{})
		go func() { defer close(work); h.c.installRotation(context.Background()) }()
		h.waitHeld()
		closeAfter(t, h.c, h.unblock, work)
	})
	t.Run("heartbeat", func(t *testing.T) {
		// The heartbeat request itself, before qualification: only heartbeatMu.
		h := newLockHarness(t, "control_plane", true)
		work := make(chan struct{})
		go func() { defer close(work); h.c.Heartbeat(context.Background()) }()
		h.waitHeld()
		closeAfter(t, h.c, h.unblock, work)
	})
	t.Run("qualification", func(t *testing.T) {
		// Qualification without a heartbeat: only qualificationMu.
		h := newLockHarness(t, "qualification_smoke", true)
		work := make(chan struct{})
		go func() { defer close(work); h.c.qualify(context.Background(), h.g.SHA256, false) }()
		h.waitHeld()
		closeAfter(t, h.c, h.unblock, work)
	})
}

// Explicit recovery and renewal share qualificationMu: recovery started during
// a renewal's smoke microVM waits for the renewal instead of retiring the
// progress under it.
func TestQualificationRecoveryWaitsForRenewal(t *testing.T) {
	h := newLockHarness(t, "qualification_smoke", true)
	heartbeat := make(chan error, 1)
	go func() { heartbeat <- h.c.Heartbeat(context.Background()) }()
	h.waitHeld()
	recovered := make(chan struct{})
	go func() { defer close(recovered); h.c.RecoverQualification(context.Background()) }()
	notReturned(t, recovered, "RecoverQualification")
	h.c.mu.Lock()
	key := h.c.state.Qualification.RetirementKey
	h.c.mu.Unlock()
	if key != "" {
		t.Fatal("recovery marked the renewal's progress for retirement")
	}
	h.unblock()
	select {
	case e := <-heartbeat:
		if e != nil {
			t.Fatal("renewal did not complete ahead of recovery", e)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("heartbeat did not finish")
	}
	// The harness has no status endpoint, so recovery then fails closed.
	returned(t, recovered, "RecoverQualification")
}

// The acknowledgement request runs without mu and clears only the pending
// rotation it acknowledged.
func TestRotationAcknowledgementKeepsReplacedPending(t *testing.T) {
	h := newLockHarness(t, "rotate_ack", false)
	c := h.c
	if _, e := c.installRotation(context.Background()); e != nil {
		t.Fatal(e)
	}
	acked := make(chan error, 1)
	go func() { acked <- c.acknowledgeRotation(context.Background()) }()
	h.waitHeld()
	clientLockFree(t, c, "rotation acknowledgement")
	key, csr, e := nodepki.GenerateKeyCSR()
	if e != nil {
		t.Fatal(e)
	}
	c.mu.Lock()
	replacement := &pendingRotation{Key: strings.Repeat("8", 32), KeyPEM: key, CSRPEM: csr, OldFingerprint: c.state.Pending.OldFingerprint}
	c.state.Pending = replacement
	c.mu.Unlock()
	h.unblock()
	select {
	case e = <-acked:
	case <-time.After(10 * time.Second):
		t.Fatal("acknowledgement did not finish")
	}
	if !errors.Is(e, errStateChanged) || !Retryable(e) {
		t.Fatal("acknowledgement of a replaced rotation not discarded", e)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state.Pending != replacement {
		t.Fatal("acknowledgement cleared a rotation it did not acknowledge")
	}
}

// RecoverQualification decodes the retire reply into copies. Decoding into the
// status it had committed wrote through the Challenge and Accepted pointers
// shared with installed progress, so the reply's challenge and acceptance were
// compared with themselves and silently adopted. A reply naming a different
// challenge or acceptance must be refused and leave progress untouched.
func TestQualificationRetirementRefusesChangedChallengeOrAcceptance(t *testing.T) {
	for _, change := range []string{"challenge", "acceptance"} {
		t.Run(change, func(t *testing.T) {
			ca, caKey, e := nodepki.GenerateCA()
			if e != nil {
				t.Fatal(e)
			}
			issuer, e := nodepki.LoadIssuer(ca, caKey)
			if e != nil {
				t.Fatal(e)
			}
			const node = "0123456789abcdef0123456789abcdef"
			g := testQualificationObservation()
			issued := time.Now().UTC().Add(-10 * time.Minute).Truncate(time.Second)
			q := qualificationChallenge{ID: strings.Repeat("1", 32), NodeID: node, Epoch: 1, GenerationSHA256: g.SHA256, IssuedAt: issued, ExpiresAt: issued.Add(5 * time.Minute)}
			receipt := testQualificationReceipt(q, g)
			accepted := qualificationAccepted{ChallengeID: q.ID, Epoch: q.Epoch, GenerationSHA256: g.SHA256, ReceiptSHA256: receiptDigest(receipt), AcceptedAt: issued.Add(time.Second), ValidUntil: issued.Add(15 * time.Minute), Scope: "linux_smoke_only"}
			var retireCalls atomic.Int32
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
					challenge, acceptance := q, accepted
					json.NewEncoder(w).Encode(qualificationStatus{Found: true, Challenge: &challenge, Accepted: &acceptance})
				case "/v1/nodes/qualification/retire":
					var in map[string]any
					json.NewDecoder(r.Body).Decode(&in)
					retireCalls.Add(1)
					at := time.Now().UTC()
					challenge, acceptance := q, accepted
					// Both changes stay internally valid, so only the
					// comparison with committed progress can refuse them.
					if change == "challenge" {
						challenge.ExpiresAt = challenge.ExpiresAt.Add(30 * time.Second)
					} else {
						acceptance.ValidUntil = acceptance.ValidUntil.Add(-time.Minute)
					}
					key, _ := in["retirement_key"].(string)
					json.NewEncoder(w).Encode(qualificationStatus{Found: true, Challenge: &challenge, Accepted: &acceptance, RetiredAt: &at, RetirementKey: key})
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
			c, e := Open(cfg)
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			// The helper lookup must run without mu (nothing else holds it here).
			c.SetQualificationLookup(func(context.Context, string, string) (hostruntime.Receipt, bool, error) {
				if !c.mu.TryLock() {
					t.Error("qualification history lookup ran under mu")
				} else {
					c.mu.Unlock()
				}
				return receipt, true, nil
			})
			if e = c.EnsureEnrolled(context.Background()); e != nil {
				t.Fatal(e)
			}
			installed := q
			c.mu.Lock()
			c.state.Qualification = &qualificationProgress{Key: strings.Repeat("2", 32), Generation: g.SHA256, Challenge: &installed, Started: true}
			e = c.save()
			c.mu.Unlock()
			if e != nil {
				t.Fatal(e)
			}
			if e = c.RecoverQualification(context.Background()); e == nil {
				t.Fatal("retirement reply naming a changed", change, "was adopted")
			}
			if retireCalls.Load() != 1 {
				t.Fatal("retire calls", retireCalls.Load())
			}
			check := func(where string, p *qualificationProgress) {
				t.Helper()
				if p == nil || p.Retirement != nil || p.Challenge == nil || !sameQualificationChallenge(*p.Challenge, q) || p.Accepted == nil || !p.Accepted.ValidUntil.Equal(accepted.ValidUntil) || p.Accepted.ChallengeID != accepted.ChallengeID {
					t.Fatal(where, "progress took the changed retirement reply", p)
				}
			}
			c.mu.Lock()
			check("installed", c.state.Qualification)
			c.mu.Unlock()
			raw, e := os.ReadFile(filepath.Join(cfg.StateDirectory, "identity.json"))
			if e != nil {
				t.Fatal(e)
			}
			var persisted state
			if e = json.Unmarshal(raw, &persisted); e != nil {
				t.Fatal(e)
			}
			check("persisted", persisted.Qualification)
			if _, e = os.Stat(filepath.Join(cfg.StateDirectory, "qualification-history", strings.Repeat("2", 32)+".json")); !os.IsNotExist(e) {
				t.Fatal("refused retirement archived progress", e)
			}
		})
	}
}
