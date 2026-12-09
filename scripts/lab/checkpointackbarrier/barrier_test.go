package checkpointackbarrier

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func resultFixture(t *testing.T) hostruntime.ResumeResult {
	_, _, c := checkpointCommandFixture()
	s := observationFixture()
	s.RuntimeProfile = &c.Manifest.Resources
	s.RuntimeProfileSHA256 = c.Manifest.Resources.SHA256()
	s.OperationID = c.Identity.OperationID
	s.CommandSHA256 = c.SHA256()
	s.ProfileSHA256 = c.ProfileSHA256
	s.StartedAt = c.IssuedAt.Add(time.Second)
	r := hostruntime.ResumeResult{Version: 1, Command: c, Status: s, Runtime: checkpointRuntimeFixture(c.Identity.OperationID, c.SHA256(), c.CurrentCompatibility.HostBootID), CompletedAt: s.StartedAt.Add(time.Second)}
	if !r.ValidFor(c) {
		t.Fatal("invalid receipt fixture")
	}
	return r
}
func privateTestDir(t *testing.T) string {
	t.Helper()
	parent := os.Getenv("AGENTS_CHECKPOINT_TEST_PARENT")
	var e error
	if parent == "" {
		parent, e = os.UserHomeDir()
		if e != nil {
			t.Fatal(e)
		}
	}
	parent, e = filepath.EvalSymlinks(parent)
	if e != nil {
		t.Fatal(e)
	}
	d, e := os.MkdirTemp(parent, ".checkpoint-ack-test-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}
func writeJSON(t *testing.T, d, n string, v any) {
	t.Helper()
	raw, _ := json.Marshal(v)
	if e := os.WriteFile(filepath.Join(d, n), raw, 0600); e != nil {
		t.Fatal(e)
	}
}
func request(r hostruntime.ResumeResult) *http.Request {
	raw, _ := json.Marshal(r)
	q := httptest.NewRequest("POST", route, bytes.NewReader(raw))
	u, _ := url.Parse("spiffe://agents-cloud/nodes/" + r.Command.Manifest.Source.NodeID)
	cert := &x509.Certificate{URIs: []*url.URL{u}}
	q.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
	return q
}
func invoke(b *Barrier, w *httptest.ResponseRecorder, q *http.Request) (aborted bool) {
	defer func() {
		if v := recover(); v != nil {
			if v != http.ErrAbortHandler {
				panic(v)
			}
			aborted = true
		}
	}()
	b.ServeHTTP(w, q)
	return
}
func waitProof(t *testing.T, d, n string) {
	t.Helper()
	end := time.Now().Add(3 * time.Second)
	for time.Now().Before(end) {
		if _, e := os.Stat(filepath.Join(d, n)); e == nil {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("proof timeout", n)
}
func setup(t *testing.T, code int) (*Barrier, string, hostruntime.ResumeResult, Arm) {
	r := resultFixture(t)
	d := privateTestDir(t)
	h := http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("X-Real-Handler", "yes")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(map[string]any{"checkpoint": machines.CheckpointOperation{ID: r.Command.Manifest.CheckpointID, NodeID: r.Command.Manifest.Source.NodeID, State: "running", ResumeReceipt: &r}})
	})
	b, e := New(h, d)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { b.Close() })
	a := Arm{Version: 1, Nonce: strings.Repeat("1", 32), NodeID: r.Command.Manifest.Source.NodeID, CheckpointID: r.Command.Manifest.CheckpointID, ManifestSHA256: r.Command.ManifestSHA256, ExpiresAt: time.Now().UTC().Add(time.Minute)}
	writeJSON(t, d, "arm.json", a)
	return b, d, r, a
}
func TestCommittedResponseAndRetriesWithheldUntilRelease(t *testing.T) {
	b, d, r, a := setup(t, 200)
	w := httptest.NewRecorder()
	done := make(chan bool, 1)
	go func() { done <- invoke(b, w, request(r)) }()
	waitProof(t, d, "reached.json")
	var p Proof
	raw, _ := os.ReadFile(filepath.Join(d, "reached.json"))
	if json.Unmarshal(raw, &p) != nil || !p.Committed || p.CommandSHA256 != r.Command.SHA256() || p.ResumeReceipt == nil || !p.ResumeReceipt.ValidFor(r.Command) {
		t.Fatal("wrong committed proof")
	}
	retry := httptest.NewRecorder()
	second := make(chan bool, 1)
	go func() { second <- invoke(b, retry, request(r)) }()
	select {
	case <-done:
		t.Fatal("response escaped")
	case <-second:
		t.Fatal("retry escaped")
	case <-time.After(40 * time.Millisecond):
	}
	writeJSON(t, d, "release.json", release{1, a.Nonce})
	for _, ch := range []chan bool{done, second} {
		select {
		case aborted := <-ch:
			if !aborted {
				t.Fatal("ACK delivered")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("release failed")
		}
	}
	if w.Body.Len() != 0 || retry.Body.Len() != 0 {
		t.Fatal("ACK bytes leaked")
	}
	after := httptest.NewRecorder()
	if invoke(b, after, request(r)) || after.Code != 200 || after.Body.Len() == 0 {
		t.Fatal("post-release retry blocked")
	}
}
func TestTimeoutNeverAllowsLaterACK(t *testing.T) {
	b, d, r, _ := setup(t, 200)
	b.hold = 20 * time.Millisecond
	if !invoke(b, httptest.NewRecorder(), request(r)) {
		t.Fatal("ACK escaped")
	}
	waitProof(t, d, "dropped.json")
	if !invoke(b, httptest.NewRecorder(), request(r)) {
		t.Fatal("retry escaped after timeout")
	}
}
func TestWrongRoutesNodesAndFailedHandlersPassThrough(t *testing.T) {
	for _, kind := range []string{"route", "node", "failed"} {
		t.Run(kind, func(t *testing.T) {
			code := 200
			if kind == "failed" {
				code = 409
			}
			b, d, r, _ := setup(t, code)
			q := request(r)
			if kind == "route" {
				q.URL.Path = "/v1/nodes/checkpoints/suspend-complete"
			}
			if kind == "node" {
				q.TLS.VerifiedChains = nil
			}
			w := httptest.NewRecorder()
			if invoke(b, w, q) || w.Code != code || w.Header().Get("X-Real-Handler") != "yes" {
				t.Fatal("real handler behavior changed")
			}
			if _, e := os.Stat(filepath.Join(d, "reached.json")); !os.IsNotExist(e) {
				t.Fatal("false committed proof")
			}
		})
	}
}
func TestPrivateControlsRejectSymlinkAndReusedBarrier(t *testing.T) {
	b, d, r, _ := setup(t, 200)
	os.Remove(filepath.Join(d, "arm.json"))
	target := filepath.Join(d, "other")
	os.WriteFile(target, []byte("{}"), 0600)
	os.Symlink(target, filepath.Join(d, "arm.json"))
	if !invoke(b, httptest.NewRecorder(), request(r)) {
		t.Fatal("symlink arm accepted")
	}
	writeJSON(t, d, "reached.json", map[string]int{"version": 1})
	if v, e := New(http.NotFoundHandler(), d); e == nil {
		v.Close()
		t.Fatal("reused barrier accepted")
	}
}

func TestWrongNonceCannotReleaseAndRequestCancellationDoesNotOpenGate(t *testing.T) {
	b, d, r, a := setup(t, 200)
	q := request(r)
	ctx, cancel := context.WithCancel(q.Context())
	q = q.WithContext(ctx)
	first := make(chan bool, 1)
	go func() { first <- invoke(b, httptest.NewRecorder(), q) }()
	waitProof(t, d, "reached.json")
	cancel()
	if !<-first {
		t.Fatal("canceled request got ACK")
	}
	writeJSON(t, d, "release.json", release{1, strings.Repeat("2", 32)})
	retry := make(chan bool, 1)
	go func() { retry <- invoke(b, httptest.NewRecorder(), request(r)) }()
	select {
	case <-retry:
		t.Fatal("wrong nonce opened gate")
	case <-time.After(100 * time.Millisecond):
	}
	// Atomic replacement mirrors the private harness's control publication.
	os.Remove(filepath.Join(d, "release.json"))
	writeJSON(t, d, "release.json", release{1, a.Nonce})
	select {
	case v := <-retry:
		if !v {
			t.Fatal("retry got withheld ACK")
		}
	case <-time.After(time.Second):
		t.Fatal("release timeout")
	}
}
func TestInvalidSuccessfulReceiptNeverEscapes(t *testing.T) {
	b, d, r, _ := setup(t, 200)
	b.next = http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) { w.WriteHeader(200); w.Write([]byte("{}")) })
	w := httptest.NewRecorder()
	if !invoke(b, w, request(r)) || w.Body.Len() != 0 {
		t.Fatal("invalid successful ACK escaped")
	}
	if _, e := os.Stat(filepath.Join(d, "reached.json")); !os.IsNotExist(e) {
		t.Fatal("invalid receipt credited")
	}
}
