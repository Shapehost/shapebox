package previewgateway

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestpreview"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/previewrelay"
	"github.com/shapehost/shapebox/internal/streamlimit"
)

// Tenant project identifiers (the open binding requires hex identifiers).
var (
	sec60ProjectA = strings.Repeat("a", 32)
	sec60ProjectB = strings.Repeat("9", 32)
)

// sec60Attachment is a valid attachment of tenant (user, project) on node.
func sec60Attachment(user, project, node, attachment string) machines.PreviewAttachment {
	return machines.PreviewAttachment{Identity: guestpreview.Identity{Runtime: guestpreview.Runtime{ProjectID: project, MachineID: strings.Repeat("b", 32), AssignmentID: strings.Repeat("c", 32), StartOperationID: strings.Repeat("d", 32), StartCommandSHA256: strings.Repeat("e", 64), NodeID: node, NodeGenerationSHA256: strings.Repeat("f", 64), MachineGeneration: 1, AssignmentEpoch: 1}, Target: guestpreview.Target{Port: 8080, Protocol: guestpreview.ProtocolHTTP}, Epochs: guestpreview.Epochs{GuestBootID: "11111111-1111-1111-1111-111111111111", AgentEpoch: strings.Repeat("a", 32)}, RouteID: strings.Repeat("b", 32), AttachmentID: attachment}, ExpiresAt: time.Now().UTC().Add(30 * time.Second), UserID: user, OpenGrant: executiongrant.Grant{Signature: "open-grant-" + attachment}}
}

func wantCapacity(t *testing.T, w *httptest.ResponseRecorder, scope streamlimit.Scope) {
	t.Helper()
	var body struct{ Error, Scope string }
	if w.Code != 429 || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Error != "preview_capacity" || body.Scope != string(scope) {
		t.Fatal("capacity refusal", w.Code, w.Body.String())
	}
}

// SEC-60: a full pending-pairing share is refused inside admit, before the
// attachment row exists: retries past the route's retained bound create no
// attachment, and the stream slot is returned.
func TestGatewayPairingShareRefusalCreatesNoAttachment(t *testing.T) {
	g, f, host := testGateway(t)
	f.a = sec60Attachment("user-a", sec60ProjectA, "node-a", strings.Repeat("c", 32))
	var held []*previewrelay.Pairing
	for i := 0; i < 2; i++ {
		p, scope, ok := g.broker.Reserve(fmt.Sprint("node-", i), "user-a", fmt.Sprint("project-", i))
		if !ok {
			t.Fatal("setup", i, scope)
		}
		held = append(held, p)
	}
	for i := 0; i < sec10Refusals; i++ {
		w := httptest.NewRecorder()
		g.ServeHTTP(w, poolRequest(host))
		wantCapacity(t, w, streamlimit.ScopeUser)
	}
	if f.attached != sec10Refusals || f.created != 0 || f.released != 0 || f.discarded != 0 {
		t.Fatal("pairing refusals consumed attachments", f.attached, f.created, f.released, f.discarded)
	}
	if slots, _, _ := g.slots.InUse(); slots != 0 || g.broker.Pending() != 2 {
		t.Fatal("refusal held capacity", slots, g.broker.Pending())
	}
	for _, p := range held {
		p.Release()
	}
	// Capacity freed: the route is usable (one attachment, discarded because
	// no node is connected).
	w := httptest.NewRecorder()
	g.ServeHTTP(w, poolRequest(host))
	if w.Code != 409 || f.created != 1 || f.discarded != 1 || g.broker.Pending() != 0 {
		t.Fatal("route unusable after refusals", w.Code, f.created, f.discarded, g.broker.Pending())
	}
}

// SEC-60: one project's pending opens on a node are refused at its share of
// the node's in-flight calls, before the row; another project on the same
// node still attaches.
func TestGatewayNodeShareRefusalCreatesNoAttachment(t *testing.T) {
	g, f, host := testGateway(t)
	var held []*previewrelay.Pairing
	for i := 0; i < 2; i++ {
		p, _, ok := g.broker.Reserve("node-a", fmt.Sprint("user-", i), sec60ProjectA)
		if !ok {
			t.Fatal("setup", i)
		}
		held = append(held, p)
	}
	f.a = sec60Attachment("user-a", sec60ProjectA, "node-a", strings.Repeat("c", 32))
	w := httptest.NewRecorder()
	g.ServeHTTP(w, poolRequest(host))
	wantCapacity(t, w, streamlimit.ScopeProject)
	if f.created != 0 || g.broker.Pending() != 2 {
		t.Fatal("node share refusal", f.created, g.broker.Pending())
	}
	f.a = sec60Attachment("user-b", sec60ProjectB, "node-a", strings.Repeat("c", 32))
	w = httptest.NewRecorder()
	g.ServeHTTP(w, poolRequest(host))
	if w.Code != 409 || f.created != 1 || f.discarded != 1 {
		t.Fatal("other project starved on a shared node", w.Code, f.created, f.discarded)
	}
	for _, p := range held {
		p.Release()
	}
	if g.broker.Pending() != 0 {
		t.Fatal("pairing leaked", g.broker.Pending())
	}
}

// fakeNode serves node-a's control connection on broker; answer decides each
// open's answer (false: refuse; nil channel: never answer until done).
type fakeNode struct {
	mu    sync.Mutex
	opens []previewrelay.Request
}

func startFakeNode(t *testing.T, ctx context.Context, broker *previewrelay.Broker, answer func(previewrelay.Request) (bool, <-chan struct{})) *fakeNode {
	t.Helper()
	control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{previewrelay.ControlProtocol}})
		if e == nil {
			broker.ServeNode(ctx, "node-a", &x509.Certificate{}, c, func(context.Context) error { return nil })
		}
	}))
	t.Cleanup(control.Close)
	node, _, e := websocket.Dial(ctx, control.URL, &websocket.DialOptions{Subprotocols: []string{previewrelay.ControlProtocol}})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { node.CloseNow() })
	n := &fakeNode{}
	var write sync.Mutex
	go func() {
		for {
			var q previewrelay.Request
			if previewrelay.ReadJSON(ctx, node, &q) != nil {
				return
			}
			_, hash, e := q.Binding()
			if e != nil {
				return
			}
			ok, wait := true, (<-chan struct{})(nil)
			if q.Open != nil {
				n.mu.Lock()
				n.opens = append(n.opens, q)
				n.mu.Unlock()
				ok, wait = answer(q)
			}
			go func() {
				if wait != nil {
					select {
					case <-wait:
					case <-ctx.Done():
						return
					}
				}
				write.Lock()
				defer write.Unlock()
				previewrelay.WriteJSON(ctx, node, previewrelay.Response{ID: q.ID, RequestSHA256: hash, OK: ok})
			}()
		}
	}()
	if e = node.Ping(ctx); e != nil {
		t.Fatal(e)
	}
	return n
}

func (n *fakeNode) received() []previewrelay.Request {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]previewrelay.Request(nil), n.opens...)
}

// SEC-60: the open carries the grant signed inside the attach transaction;
// no separate authorization runs after the row exists. An open the node
// received and refused keeps its row live (released by lease expiry, bounded
// by the machine's live bound); an open refused before any write is
// discarded.
func TestGatewayOpenUsesAttachGrantAndDiscardsOnlyUnsent(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	g, f, host := testGateway(t)
	g.ctx = ctx
	f.a = sec60Attachment("user-a", sec60ProjectA, "node-a", strings.Repeat("c", 32))
	// No node connected: unsent, discarded.
	w := httptest.NewRecorder()
	g.ServeHTTP(w, poolRequest(host))
	if w.Code != 409 || f.created != 1 || f.discarded != 1 || f.released != 0 || f.authorized != 0 {
		t.Fatal("unsent open", w.Code, f.created, f.discarded, f.released, f.authorized)
	}
	// Received and refused by the node: kept, not discarded.
	broker := previewrelay.New(ctx)
	g.broker = broker
	node := startFakeNode(t, ctx, broker, func(previewrelay.Request) (bool, <-chan struct{}) { return false, nil })
	w = httptest.NewRecorder()
	g.ServeHTTP(w, poolRequest(host))
	if w.Code != 409 || f.created != 2 || f.discarded != 1 || f.released != 0 || f.authorized != 0 {
		t.Fatal("refused open", w.Code, f.created, f.discarded, f.released, f.authorized)
	}
	opens := node.received()
	if len(opens) != 1 || opens[0].Grant != f.a.OpenGrant || opens[0].Open.Identity != f.a.Identity || !opens[0].Open.ExpiresAt.Equal(f.a.ExpiresAt) {
		t.Fatal("open did not carry the attach grant", opens)
	}
	if slots, _, _ := g.slots.InUse(); slots != 0 || broker.Pending() != 0 {
		t.Fatal("capacity leaked", slots, broker.Pending())
	}
}

// tenantAuthority answers each session token with its own tenant's
// attachment (a fresh attachment id per request).
type tenantAuthority struct {
	*fakeAuthority
	mu      sync.Mutex
	tenants map[string][2]string
	next    int
	created map[string]int
}

func (a *tenantAuthority) AttachPreviewAdmitted(_ context.Context, token, _ string, admit machines.PreviewAdmit) (machines.PreviewAttachment, error) {
	a.mu.Lock()
	owner, ok := a.tenants[token]
	a.next++
	id := fmt.Sprintf("%032x", a.next)
	a.mu.Unlock()
	if !ok {
		return machines.PreviewAttachment{}, machines.ErrUnauthorized
	}
	release, e := admit(owner[0], owner[1], "node-a")
	if e != nil {
		return machines.PreviewAttachment{}, e
	}
	_ = release
	a.mu.Lock()
	a.created[owner[1]]++
	a.mu.Unlock()
	return sec60Attachment(owner[0], owner[1], "node-a", id), nil
}

// SEC-60 starvation: a tenant whose guest never accepts the opened port keeps
// its opens pending on a shared node. Its share is bounded (2 of the node's 4
// in-flight calls), its excess attaches are refused before any row, and
// another tenant's opens on the same node still reach the node.
func TestGatewayPendingOpensDoNotStarveOtherTenant(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	g, f, host := testGateway(t)
	g.ctx = ctx
	broker := previewrelay.New(ctx)
	g.broker = broker
	stall := make(chan struct{})
	node := startFakeNode(t, ctx, broker, func(q previewrelay.Request) (bool, <-chan struct{}) {
		if q.Open.Identity.ProjectID == sec60ProjectA {
			return false, stall // never accepted; answered only at the end
		}
		return false, nil // tenant B: answered at once (no data path here)
	})
	auth := &tenantAuthority{fakeAuthority: f, tenants: map[string][2]string{}, created: map[string]int{}}
	g.store = auth
	request := func(cookie string) *http.Request {
		r := poolRequest(host)
		r.Header.Del("Cookie")
		r.AddCookie(&http.Cookie{Name: CookieName, Value: cookie})
		return r.WithContext(ctx)
	}
	var wg sync.WaitGroup
	codes := make(chan int, 8)
	for i := 0; i < 8; i++ {
		auth.tenants[fmt.Sprint("tenant-a-", i)] = [2]string{fmt.Sprint("user-a", i%2), sec60ProjectA}
	}
	for i := 0; i < 8; i++ {
		cookie := fmt.Sprint("tenant-a-", i)
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := httptest.NewRecorder()
			g.ServeHTTP(w, request(cookie))
			codes <- w.Code
		}()
	}
	// Tenant A's flood settles: its share is pending at the node, the rest
	// was refused with 429 before any row.
	deadline := time.Now().Add(10 * time.Second)
	refused := 0
	for (refused < 6 || len(node.received()) < 2) && time.Now().Before(deadline) {
		select {
		case code := <-codes:
			if code != 429 {
				t.Fatal("tenant A excess attach", code)
			}
			refused++
		case <-time.After(10 * time.Millisecond):
		}
	}
	if refused != 6 || len(node.received()) != 2 || auth.created[sec60ProjectA] != 2 {
		t.Fatal("tenant A exceeded its node share", refused, len(node.received()), auth.created[sec60ProjectA])
	}
	// Tenant B's opens still reach the node, one after another.
	auth.mu.Lock()
	auth.tenants["tenant-b"] = [2]string{"user-b", sec60ProjectB}
	auth.mu.Unlock()
	for i := 0; i < 20; i++ {
		w := httptest.NewRecorder()
		g.ServeHTTP(w, request("tenant-b"))
		if w.Code != 409 {
			t.Fatal("tenant B refused before its open", i, w.Code, w.Body.String())
		}
	}
	if got := len(node.received()) - 2; got != 20 || f.discarded != 0 {
		t.Fatal("tenant B starved", got, f.discarded)
	}
	close(stall)
	wg.Wait()
	if slots, _, _ := g.slots.InUse(); slots != 0 || broker.Pending() != 0 {
		t.Fatal("capacity leaked", slots, broker.Pending())
	}
}
