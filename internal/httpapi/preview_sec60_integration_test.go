//go:build integration

package httpapi

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/guestpreview"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/previewgateway"
	"github.com/shapehost/shapebox/internal/previeworigin"
	"github.com/shapehost/shapebox/internal/previewrelay"
	"github.com/shapehost/shapebox/internal/streamlimit"
)

// sec60Route makes a ready preview route on machine and returns its browser
// session token and host.
func sec60Route(t *testing.T, ctx context.Context, s *machines.Store, cert *x509.Certificate, policy previeworigin.Policy, p auth.Principal, project, machine, key string) (string, string, string) {
	t.Helper()
	host, e := policy.RouteHost(project, machine, key)
	if e != nil {
		t.Fatal(e)
	}
	r, _, e := s.CreatePreview(ctx, p, project, machine, key, 8080, host)
	if e != nil {
		t.Fatal("create preview", e)
	}
	d, _, e := s.PreviewDiscovery(ctx, p, project, machine, r.ID)
	if e != nil {
		t.Fatal("discovery", e)
	}
	hash, _ := d.SHA256()
	if _, e = s.CompletePreviewDiscovery(ctx, cert, guestpreview.DiscoveryResult{Version: 1, Discovery: d, RequestSHA256: hash, Epochs: guestpreview.Epochs{GuestBootID: "01234567-89ab-cdef-0123-456789abcdef", AgentEpoch: strings.Repeat("a", 32)}}); e != nil {
		t.Fatal("complete discovery", e)
	}
	ticket, e := s.IssuePreviewTicket(ctx, p, project, machine, r.ID)
	if e != nil {
		t.Fatal(e)
	}
	session, e := s.ConsumePreviewTicket(ctx, ticket.Token, host)
	if e != nil {
		t.Fatal(e)
	}
	return session.Token, host, r.ID
}

// SEC-60 starvation (lab PostgreSQL, real store, broker and gateway): tenant
// A's guest never accepts the opened port, so the node holds A's opens until
// its own timer. Tenant B runs on the same node. Before the fix A's four live
// attachments held all four in-flight calls of the node's relay connection
// and every attach of B was refused after its row was committed (409); A
// could likewise fill the process's pending-pairing table. Now A's pending
// opens are capped at its project share (its excess attaches answer 429
// before any row) and every attach of B is served.
func TestPreviewPendingOpensDoNotStarveOtherTenant(t *testing.T) {
	f, machineA, _ := terminalRunningFixture(t)
	ctx, cancel := context.WithTimeout(f.ctx, 60*time.Second)
	defer cancel()
	s := f.handler.machines
	admin, e := f.service.Authenticate(ctx, f.token)
	if e != nil {
		t.Fatal(e)
	}
	// Tenant B: its own user, project and running machine on node-a.
	userB, e := f.service.Provision(ctx, f.token, strings.Repeat("1", 32), "user.create", auth.ProvisionSpec{Email: "sec60-b@example.test"}, "long SEC-60 tenant password")
	if e != nil {
		t.Fatal(e)
	}
	projectB, e := f.service.Provision(ctx, f.token, strings.Repeat("2", 32), "project.create", auth.ProvisionSpec{Name: "SEC-60 B", OwnerID: userB.UserID}, "")
	if e != nil {
		t.Fatal(e)
	}
	loginB, e := f.service.Login(ctx, "sec60-b@example.test", "long SEC-60 tenant password")
	if e != nil {
		t.Fatal(e)
	}
	principalB, e := f.service.Authenticate(ctx, loginB.SessionToken)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.ConfigureCapacity(ctx, admin.User.ID, "node-a", machines.Capacity{VCPUs: 8, MemoryMiB: 8192, DiskMiB: 8192}); e != nil {
		t.Fatal(e)
	}
	if e = s.ConfigureQuota(ctx, admin.User.ID, projectB.ProjectID, machines.Quota{Pool: "lab", Machines: 4, VCPUs: 10, MemoryMiB: 10000, DiskMiB: 10000}); e != nil {
		t.Fatal(e)
	}
	template, _, e := s.RegisterTemplate(ctx, admin.User.ID, "sec60-template", machines.TemplateSpec{Name: "sec60", Pool: "lab", ArtifactPolicyID: strings.Repeat("c", 32), VCPUs: 1, MemoryMiB: 256, OverheadMiB: 512, DiskMiB: 256, SnapshotMiB: 512})
	if e != nil {
		t.Fatal(e)
	}
	var der []byte
	if e = f.db.QueryRowContext(ctx, `SELECT certificate_pem FROM node_certificates WHERE node_id='node-a' AND status='active'`).Scan(&der); e != nil {
		t.Fatal(e)
	}
	cert, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	mB, _, e := s.Create(ctx, userB.UserID, projectB.ProjectID, "sec60-b", template.ID)
	if e != nil {
		t.Fatal(e)
	}
	command, e := s.NextCommand(ctx, cert)
	if e != nil || command == nil || command.MachineID != mB.ID {
		t.Fatal("start B", command, e)
	}
	if _, e = s.AckCommand(ctx, cert, command.OperationID, command.SHA256()); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.ObserveRuntime(ctx, cert, terminalRuntimeReport(*command, "running", true)); e != nil {
		t.Fatal(e)
	}
	policy, e := previeworigin.New("https://console.control.test", "https://apps.preview.test")
	if e != nil {
		t.Fatal(e)
	}
	tokenA, hostA, routeA := sec60Route(t, ctx, s, cert, policy, admin, f.project, machineA, "sec60-a")
	tokenB, hostB, routeB := sec60Route(t, ctx, s, cert, policy, principalB, projectB.ProjectID, mB.ID, "sec60-b")

	// The node: A's opens are never accepted (answered refused only at the
	// end); B's are paired with a guest that answers "guest-b".
	guestClosed := make(chan struct{})
	wsGuestClosed := make(chan struct{})
	stopGuest := make(chan struct{})
	guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ws" {
			c, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer c.CloseNow()
			kind, data, err := c.Read(ctx)
			if err != nil || c.Write(ctx, kind, data) != nil {
				return
			}
			// Leave the guest idle until the gateway closes its upstream.
			if _, _, err := c.Read(ctx); err != nil && ctx.Err() == nil {
				close(wsGuestClosed)
			}
			return
		}
		io.WriteString(w, "guest-b")
		if r.URL.Path == "/stream" {
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
				close(guestClosed)
			case <-stopGuest:
				// Test teardown must also finish if the upstream leaked.
			}
		}
	}))
	defer guest.Close()
	broker := previewrelay.New(ctx)
	control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{previewrelay.ControlProtocol}})
		if e == nil {
			broker.ServeNode(ctx, "node-a", cert, c, func(context.Context) error { return nil })
		}
	}))
	defer control.Close()
	node, _, e := websocket.Dial(ctx, control.URL, &websocket.DialOptions{Subprotocols: []string{previewrelay.ControlProtocol}})
	if e != nil {
		t.Fatal(e)
	}
	defer node.CloseNow()
	stall := make(chan struct{})
	var mu, write sync.Mutex
	opensA, opensB := 0, 0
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
			go func() {
				ok := true
				if q.Open != nil && q.Open.Identity.ProjectID == f.project {
					mu.Lock()
					opensA++
					mu.Unlock()
					select {
					case <-stall:
					case <-ctx.Done():
						return
					}
					ok = false
				} else if q.Open != nil {
					mu.Lock()
					opensB++
					mu.Unlock()
					d, e := broker.Consume("node-a", previewrelay.DataHello{Nonce: q.Nonce, AttachmentID: q.Open.Identity.AttachmentID, RequestSHA256: hash})
					var c net.Conn
					if e == nil {
						c, e = net.Dial("tcp", strings.TrimPrefix(guest.URL, "http://"))
					}
					if e == nil {
						e = d.Deliver(c)
					}
					ok = e == nil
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
	g, e := previewgateway.New(ctx, policy, s, broker, streamlimit.DefaultShares(), config.DefaultRequestLimits().Preview)
	if e != nil {
		t.Fatal(e)
	}
	serve := func(token, host string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "https://"+host+"/", nil).WithContext(ctx)
		r.URL.Scheme, r.URL.Host, r.RequestURI = "", "", "/"
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.AddCookie(&http.Cookie{Name: previewgateway.CookieName, Value: token})
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		return w
	}
	// Tenant A fills its machine's live bound with attaches that never pair.
	codesA := make(chan int, 4)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); codesA <- serve(tokenA, hostA).Code }()
	}
	settled, refusedA := 0, 0
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); {
		select {
		case code := <-codesA:
			settled++
			if code == 429 {
				refusedA++
			}
		case <-time.After(10 * time.Millisecond):
		}
		mu.Lock()
		pending := opensA
		mu.Unlock()
		if pending > 0 && pending+settled == 4 {
			break
		}
	}
	mu.Lock()
	pendingA := opensA
	mu.Unlock()
	if pendingA == 0 || pendingA+settled != 4 {
		t.Fatal("tenant A did not settle", pendingA, settled)
	}
	// Tenant B on the same node is served while A's opens stay pending.
	served := 0
	for i := 0; i < 6; i++ {
		w := serve(tokenB, hostB)
		if w.Code == 200 && w.Body.String() == "guest-b" {
			served++
		}
	}
	retainedB, liveB := sec60Count(t, f, routeB)
	close(stall)
	wg.Wait()
	retainedA, _ := sec60Count(t, f, routeA)
	t.Logf("tenant A: %d pending opens, %d refused before a row, %d rows; tenant B: %d of 6 served, %d rows (%d live)", pendingA, refusedA, retainedA, served, retainedB, liveB)
	if served != 6 {
		t.Errorf("tenant B starved by tenant A's pending opens: %d of 6 served, %d rows retained", served, retainedB)
	}
	if retainedA != pendingA || refusedA != 4-pendingA {
		t.Error("tenant A refusals kept rows", retainedA, pendingA, refusedA)
	}
	// Free B's live bound (refused attaches may still hold live rows) so the
	// fence case below starts from an attachable machine.
	if _, e = f.db.ExecContext(ctx, `UPDATE preview_attachments SET revoked_at=clock_timestamp() WHERE preview_id=$1 AND revoked_at IS NULL`, routeB); e != nil {
		t.Fatal(e)
	}

	// Reuse the healthy B relay before installing the reboot fence. The
	// removed member's cookie must fail before any new node open.
	t.Run("membership-removal", func(t *testing.T) {
		token, remove := gatewayMember(t, f, projectB.ProjectID, "operator")
		principal, err := f.service.Authenticate(ctx, token)
		if err != nil {
			t.Fatal(err)
		}
		cookie, host, route := sec60Route(t, ctx, s, cert, policy, principal, projectB.ProjectID, mB.ID, "membership")
		if w := serve(cookie, host); w.Code != 200 || w.Body.String() != "guest-b" {
			t.Fatal("member preview before removal", w.Code)
		}
		// Exercise a real streaming HTTP response on loopback. Only the TLS
		// metadata is synthetic, as for the recorder requests above.
		wsFinished := make(chan struct{})
		listener := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/ws" {
				defer close(wsFinished)
			}
			r.TLS = &tls.ConnectionState{ServerName: host}
			g.ServeHTTP(w, r)
		}))
		defer listener.Close()
		defer close(stopGuest)
		streamCtx, stop := context.WithTimeout(ctx, 15*time.Second)
		defer stop()
		req, err := http.NewRequestWithContext(streamCtx, http.MethodGet, listener.URL+"/stream", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.AddCookie(&http.Cookie{Name: previewgateway.CookieName, Value: cookie})
		resp, err := listener.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		first := make([]byte, len("guest-b"))
		if _, err := io.ReadFull(resp.Body, first); err != nil || resp.StatusCode != 200 || string(first) != "guest-b" {
			t.Fatal("expected live member preview", resp.StatusCode, err)
		}
		// Upgrade a second connection with the same cookie. Exchange a frame
		// in both directions before removing membership, then leave it idle.
		ws, _, err := websocket.Dial(streamCtx, listener.URL+"/ws", &websocket.DialOptions{
			Host: host, HTTPClient: listener.Client(),
			HTTPHeader: http.Header{"Origin": {"https://" + host}, "Cookie": {previewgateway.CookieName + "=" + cookie}},
		})
		if err != nil {
			t.Fatal("upgrade member preview", err)
		}
		defer ws.CloseNow()
		if err := ws.Write(streamCtx, websocket.MessageText, []byte("member")); err != nil {
			t.Fatal(err)
		}
		if kind, data, err := ws.Read(streamCtx); err != nil || kind != websocket.MessageText || string(data) != "member" {
			t.Fatal("expected live preview WebSocket echo", err)
		}
		mu.Lock()
		opened := opensB
		mu.Unlock()
		rows, live := sec60Count(t, f, route)
		if live != 2 {
			t.Fatal("expected live HTTP and WebSocket preview attachments", live)
		}
		start := time.Now()
		remove()
		w := serve(cookie, host)
		elapsed := time.Since(start)
		if w.Code != 409 || w.Body.String() != "preview unavailable\n" {
			t.Fatalf("expected generic preview denial after removal, got %d", w.Code)
		}
		if _, err = f.service.Authenticate(ctx, token); err != nil {
			t.Fatal("login revoked alongside membership", err)
		}
		// No client cancellation or guest EOF. Rechecking membership must
		// interrupt the already-started response and close the upstream.
		n, err := resp.Body.Read(first)
		if n != 0 || !errors.Is(err, io.ErrUnexpectedEOF) || streamCtx.Err() != nil {
			t.Fatal("expected interrupted preview response", n, err, streamCtx.Err())
		}
		select {
		case <-guestClosed:
		case <-streamCtx.Done():
			t.Fatal("preview guest connection still open", streamCtx.Err())
		}
		t.Logf("membership removal to interrupted stream and guest disconnect in %s", time.Since(start))
		if _, _, err := ws.Read(streamCtx); err == nil || streamCtx.Err() != nil {
			t.Fatal("expected WebSocket disconnect before client timeout", err, streamCtx.Err())
		}
		// The hijacked client may see EOF before the handler releases the
		// attachment. Wait for both the guest and the handler to finish.
		for _, done := range []<-chan struct{}{wsGuestClosed, wsFinished} {
			select {
			case <-done:
			case <-streamCtx.Done():
				t.Fatal("preview WebSocket guest or gateway still open", streamCtx.Err())
			}
		}
		t.Logf("membership removal to WebSocket teardown in %s", time.Since(start))
		mu.Lock()
		delta := opensB - opened
		mu.Unlock()
		if after, live := sec60Count(t, f, route); after != rows || live != 0 || delta != 0 {
			t.Fatal("removed member kept or opened an attachment or reached node again", after-rows, live, delta)
		}
		if w = serve(tokenB, hostB); w.Code != 200 || w.Body.String() != "guest-b" {
			t.Fatal("owner preview unavailable", w.Code)
		}
		t.Logf("membership removal to preview HTTP 409 in %s, no new node open", elapsed)
	})

	// The reboot-fence authorization refusal: a fence committed right after
	// the attach (modelled by a trigger on the attachment insert, so it is
	// deterministic). Before the fix the separate open authorization then
	// refused, and the attachment was retained although no node ever saw
	// it. Now the open grant is signed with the attach, so every retained
	// attachment reached the node.
	if _, e = f.db.ExecContext(ctx, `INSERT INTO node_recovery_registrations(id,node_id,issuer_id,registration_sha256,registration,graph,ownership_closure) VALUES(repeat('5',32),'node-a',$1,repeat('a',64),'{}','{}','{}')`, admin.User.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = f.db.ExecContext(ctx, `CREATE FUNCTION sec60_fence() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN INSERT INTO machine_reboot_retirements(operation_id,registration_id,node_id,machine_id,project_id,issuer_id,request_key,fence_epoch,fence_sha256,fence,command) SELECT repeat('6',32),repeat('5',32),'node-a',m.id,m.project_id,'`+admin.User.ID+`','sec60-fence',1,repeat('a',64),'{}','{}' FROM machines m JOIN preview_routes r ON r.machine_id=m.id WHERE r.id=NEW.preview_id ON CONFLICT DO NOTHING; RETURN NULL; END $$`); e != nil {
		t.Fatal(e)
	}
	if _, e = f.db.ExecContext(ctx, `CREATE TRIGGER sec60_fence AFTER INSERT ON preview_attachments FOR EACH ROW EXECUTE FUNCTION sec60_fence()`); e != nil {
		t.Fatal(e)
	}
	mu.Lock()
	beforeB := opensB
	mu.Unlock()
	before, _ := sec60Count(t, f, routeB)
	w := serve(tokenB, hostB)
	after, _ := sec60Count(t, f, routeB)
	mu.Lock()
	reached := opensB - beforeB
	mu.Unlock()
	t.Logf("fence after attach: %d, %d new rows, %d opens reached the node", w.Code, after-before, reached)
	if w.Code == 200 || after-before != reached {
		t.Fatalf("fenced attach kept %d rows, %d reached the node (code %d)", after-before, reached, w.Code)
	}
	// While fenced, attaches are refused before any row.
	if w = serve(tokenB, hostB); w.Code != 409 {
		t.Fatal("fenced attach", w.Code)
	}
	if again, _ := sec60Count(t, f, routeB); again != after {
		t.Fatal("fenced attach kept a row", again-after)
	}
}

func sec60Count(t *testing.T, f *eventFixture, route string) (retained, live int) {
	t.Helper()
	if e := f.db.QueryRowContext(f.ctx, `SELECT count(*),count(*) FILTER(WHERE revoked_at IS NULL AND expires_at>clock_timestamp()) FROM preview_attachments WHERE preview_id=$1`, route).Scan(&retained, &live); e != nil {
		t.Fatal(e)
	}
	return retained, live
}
