package httpapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

// countingBody reports how many bytes a handler read.
type countingBody struct {
	r    io.Reader
	read atomic.Int64
}

func (b *countingBody) Read(p []byte) (int, error) {
	n, e := b.r.Read(p)
	b.read.Add(int64(n))
	return n, e
}
func (b *countingBody) Close() error { return nil }

// padded returns value followed by JSON whitespace to exactly size bytes.
func padded(t *testing.T, value string, size int) []byte {
	t.Helper()
	if len(value) > size {
		t.Fatal("value longer than its padded size", len(value), size)
	}
	return append([]byte(value), bytes.Repeat([]byte{' '}, size-len(value))...)
}

// maximalRegistrationBody generates a registration request whose graph has
// exactly hostruntime.MaxRebootGraphNodes nodes and encodes to exactly
// hostruntime.MaxRebootContractBytes, the largest inventory the contract
// admits. It is structurally maximal, not a valid contract: the hostruntime
// generator (TestRebootWireBoundsCoverMaximalContracts) proves a valid graph of
// this size exists; here only the ingress is under test.
func maximalRegistrationBody(t *testing.T) []byte {
	t.Helper()
	owner := strings.Repeat("a", 32)
	g := hostruntime.RecoveryGraph{Version: 1, Owners: []hostruntime.RecoveryOwnerProfile{{OwnerOperationID: owner}}, Edges: []hostruntime.RecoveryGraphEdge{}}
	for i := 0; i < hostruntime.MaxRebootGraphNodes; i++ {
		g.Nodes = append(g.Nodes, hostruntime.RecoveryGraphNode{Kind: "ownership", OwnerOperationID: owner, Path: fmt.Sprintf("fleet/%s/ownership/%05d", owner, i), Identity: hostruntime.ObjectIdentity{Device: 1, Inode: uint64(100_000 + i)}, Mode: 0600, Links: 1, Size: 20, ContentSHA256: strings.Repeat("a", 64)})
	}
	size := func() int {
		raw, e := json.Marshal(g)
		if e != nil {
			t.Fatal(e)
		}
		return len(raw)
	}
	remaining := hostruntime.MaxRebootContractBytes - size()
	for i := range g.Nodes {
		grow := min(4096-len(g.Nodes[i].Path), remaining)
		g.Nodes[i].Path += strings.Repeat("x", grow)
		remaining -= grow
	}
	if size() != hostruntime.MaxRebootContractBytes {
		t.Fatal("generated graph not at the contract bound", size())
	}
	raw, e := json.Marshal(machines.RebootRegistration{Graph: g})
	if e != nil {
		t.Fatal(e)
	}
	return raw
}

func decodeRegistrationOf(t *testing.T, body []byte, declared bool) (*httptest.ResponseRecorder, bool, int64) {
	t.Helper()
	counted := &countingBody{r: bytes.NewReader(body)}
	r := httptest.NewRequest("POST", "/v1/recovery/roots", nil)
	r.Body, r.ContentLength = counted, -1
	if declared {
		r.ContentLength = int64(len(body))
	}
	w := httptest.NewRecorder()
	var in machines.RebootRegistration
	ok := decodeRebootRegistration(w, r, &in)
	return w, ok, counted.read.Load()
}

func checkTooLarge(t *testing.T, step string, w *httptest.ResponseRecorder, limit int64) {
	t.Helper()
	var out struct {
		Error string `json:"error"`
		Limit int64  `json:"limit_bytes"`
	}
	if w.Code != http.StatusRequestEntityTooLarge || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Error != "request_too_large" || out.Limit != limit {
		t.Fatalf("%s: want typed 413 request_too_large with limit %d, got %d %s", step, limit, w.Code, w.Body)
	}
}

// CKP-19: the registration ingress admits a body of exactly its bound and
// refuses one byte more with a typed 413, both when the length is declared
// (refused before any read) and when it is streamed (refused at the bound).
func TestRebootRegistrationIngressBoundary(t *testing.T) {
	const limit = rebootRegistrationBodyLimit
	at := padded(t, `{"registration":{"version":1}}`, limit)
	for _, declared := range []bool{false, true} {
		if w, ok, read := decodeRegistrationOf(t, at, declared); !ok || read != limit {
			t.Fatalf("body of exactly the bound (declared %v) refused: %d %s, read %d", declared, w.Code, w.Body, read)
		}
	}
	over := padded(t, `{"registration":{"version":1}}`, limit+1)
	w, ok, read := decodeRegistrationOf(t, over, true)
	if ok || read != 0 {
		t.Fatal("declared over-bound body was read", read)
	}
	checkTooLarge(t, "declared bound+1", w, limit)
	w, ok, read = decodeRegistrationOf(t, over, false)
	if ok || read > limit+1 {
		t.Fatal("streamed over-bound body read past the bound", read)
	}
	checkTooLarge(t, "streamed bound+1", w, limit)
	// A complete value followed by more than the bound is also typed.
	w, _, _ = decodeRegistrationOf(t, append([]byte(`{}`), bytes.Repeat([]byte{' '}, limit)...), false)
	checkTooLarge(t, "trailing bytes", w, limit)
	// Malformed JSON within the bound stays the ordinary refusal.
	if w, ok, _ = decodeRegistrationOf(t, []byte(`{"unknown":1}`), true); ok || w.Code != 400 {
		t.Fatal("unknown field not refused 400", w.Code)
	}
}

// CKP-19: the generated worst-case registration (16,384 nodes, graph exactly
// at the 8 MiB contract bound) is over the former 8 MiB ingress and decodes
// under the new one.
func TestRebootRegistrationIngressAdmitsMaximalInventory(t *testing.T) {
	body := maximalRegistrationBody(t)
	if len(body) <= 8<<20 || len(body) > hostruntime.MaxRebootRegistrationBytes {
		t.Fatal("generated registration outside (8 MiB, MaxRebootRegistrationBytes]", len(body))
	}
	w, ok, read := decodeRegistrationOf(t, body, true)
	if !ok || read != int64(len(body)) {
		t.Fatalf("maximal registration refused at ingress: %d %s", w.Code, w.Body)
	}
	t.Logf("maximal registration %d bytes admitted (bound %d)", len(body), rebootRegistrationBodyLimit)
}

// CKP-19: the registration is buffered up to rebootRegistrationBodyLimit only
// for a platform administrator. Any other session is refused 403 before a
// single byte is read; an administrator's declared over-bound body is refused
// 413 without reading; an administrator's maximal body reaches the store,
// which refuses this structurally maximal (invalid) contract as 400.
func TestRebootRegistrationAuthorizesBeforeReading(t *testing.T) {
	h := &Handler{machines: &machines.Store{}}
	body := maximalRegistrationBody(t)
	send := func(admin bool, payload []byte, declared int64) (*httptest.ResponseRecorder, int64) {
		counted := &countingBody{r: bytes.NewReader(payload)}
		r := httptest.NewRequest("POST", "/v1/recovery/roots", nil)
		r.Body, r.ContentLength = counted, declared
		w := httptest.NewRecorder()
		if !h.rebootRequest(w, r, strings.Repeat("u", 32), admin) {
			t.Fatal("registration route not handled")
		}
		return w, counted.read.Load()
	}
	w, read := send(false, body, int64(len(body)))
	if w.Code != 403 || read != 0 || !strings.Contains(w.Body.String(), `"unauthorized"`) {
		t.Fatalf("non-administrator: %d %s, read %d", w.Code, w.Body, read)
	}
	w, read = send(false, body, -1)
	if w.Code != 403 || read != 0 {
		t.Fatalf("streamed non-administrator: %d, read %d", w.Code, read)
	}
	w, read = send(true, padded(t, `{}`, rebootRegistrationBodyLimit+1), rebootRegistrationBodyLimit+1)
	if read != 0 {
		t.Fatal("declared over-bound administrator body read", read)
	}
	checkTooLarge(t, "administrator bound+1", w, rebootRegistrationBodyLimit)
	w, read = send(true, body, int64(len(body)))
	if w.Code != 400 || read != int64(len(body)) || !strings.Contains(w.Body.String(), `"invalid_request"`) {
		t.Fatalf("administrator maximal body: %d %s, read %d", w.Code, w.Body, read)
	}
}

// The node reboot routes and the identifier-only project admissions keep
// their tight bounds, refused typed at bound+1.
func TestRebootSmallIngressBoundaries(t *testing.T) {
	for _, c := range []struct {
		name   string
		limit  int64
		decode func(http.ResponseWriter, *http.Request, any) bool
	}{{"node", rebootBodyLimit, decodeReboot}, {"identifier", rebootCollectionBodyLimit, decodeRebootCollection}} {
		for _, size := range []int64{c.limit, c.limit + 1} {
			for _, declared := range []bool{false, true} {
				payload := padded(t, `{}`, int(size))
				counted := &countingBody{r: bytes.NewReader(payload)}
				r := httptest.NewRequest("POST", "/", nil)
				r.Body, r.ContentLength = counted, -1
				if declared {
					r.ContentLength = size
				}
				w := httptest.NewRecorder()
				var in struct{}
				ok := c.decode(w, r, &in)
				if size == c.limit && !ok {
					t.Fatalf("%s: body of exactly the bound refused (declared %v): %d", c.name, declared, w.Code)
				}
				if size > c.limit {
					if ok || counted.read.Load() > c.limit+1 || (declared && counted.read.Load() != 0) {
						t.Fatalf("%s: bound+1 accepted or over-read (declared %v): %v %d", c.name, declared, ok, counted.read.Load())
					}
					checkTooLarge(t, c.name+" bound+1", w, c.limit)
				}
			}
		}
	}
	// The project retirement admission carries identifiers only.
	h := &Handler{machines: &machines.Store{}}
	path := "/v1/projects/" + strings.Repeat("p", 32) + "/machines/" + strings.Repeat("m", 32) + "/reboot-retire"
	r := httptest.NewRequest("POST", path, nil)
	r.Body, r.ContentLength = &countingBody{r: bytes.NewReader(padded(t, `{}`, rebootCollectionBodyLimit+1))}, -1
	w := httptest.NewRecorder()
	if !h.rebootRequest(w, r, strings.Repeat("u", 32), false) {
		t.Fatal("retirement route not handled")
	}
	checkTooLarge(t, "retirement admission bound+1", w, rebootCollectionBodyLimit)
}
