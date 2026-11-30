package previewgateway

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/guestpreview"
	"github.com/ccycv/agents-cloud/internal/machines"
	"github.com/ccycv/agents-cloud/internal/previewrelay"
	"github.com/ccycv/agents-cloud/scripts/lab/previewhostile"
	"github.com/coder/websocket"
)

// TestV1HostileFixtureAnswersMatchTheGateway runs fault matrix V1's cases
// (scripts/lab/previewhostile, docs/runbooks/m3-fault-drivers-p1-s1-v1-n1.md)
// through this gateway, broker-backed as in testBrokerTransport, with the
// hostile fixture as the guest. Every case must get the answer its row names,
// so an installed V1 run that differs is a finding, not a wrong expectation.
// It also checks that the fixture is hostile: sent straight to the guest, every
// guarded case fails its check.
func TestV1HostileFixtureAnswersMatchTheGateway(t *testing.T) {
	if testing.Short() {
		t.Skip("the slow-headers case waits for the 10 s response header timeout")
	}
	previewhostile.SlowHeaders = 11 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	fixture, e := previewhostile.Handler("lw2-v1")
	if e != nil {
		t.Fatal(e)
	}
	guest := httptest.NewServer(fixture)
	defer guest.Close()
	broker := previewrelay.New(ctx)
	control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{previewrelay.ControlProtocol}})
		if e != nil {
			return
		}
		broker.ServeNode(ctx, "node-a", &x509.Certificate{}, c, func(context.Context) error { return nil })
	}))
	defer control.Close()
	node, _, e := websocket.Dial(ctx, control.URL, &websocket.DialOptions{Subprotocols: []string{previewrelay.ControlProtocol}})
	if e != nil {
		t.Fatal(e)
	}
	defer node.CloseNow()
	nodeDone := make(chan struct{})
	go func() {
		defer close(nodeDone)
		for {
			var q previewrelay.Request
			if previewrelay.ReadJSON(ctx, node, &q) != nil {
				return
			}
			_, hash, e := q.Binding()
			if e != nil {
				return
			}
			if q.Open != nil {
				d, e := broker.Consume("node-a", previewrelay.DataHello{Nonce: q.Nonce, AttachmentID: q.Open.Identity.AttachmentID, RequestSHA256: hash})
				if e != nil {
					return
				}
				c, e := net.Dial("tcp", strings.TrimPrefix(guest.URL, "http://"))
				if e != nil {
					return
				}
				if d.Deliver(c) != nil {
					return
				}
			}
			if previewrelay.WriteJSON(ctx, node, previewrelay.Response{ID: q.ID, RequestSHA256: hash, OK: true}) != nil {
				return
			}
		}
	}()
	if e = node.Ping(ctx); e != nil {
		t.Fatal(e)
	}
	defer func() { cancel(); node.CloseNow(); <-nodeDone }()
	g, f, host := testGateway(t)
	g.ctx = ctx
	g.broker = broker
	f.a = machines.PreviewAttachment{Identity: guestpreview.Identity{Runtime: guestpreview.Runtime{ProjectID: strings.Repeat("a", 32), MachineID: strings.Repeat("b", 32), AssignmentID: strings.Repeat("c", 32), StartOperationID: strings.Repeat("d", 32), StartCommandSHA256: strings.Repeat("e", 64), NodeID: "node-a", NodeGenerationSHA256: strings.Repeat("f", 64), MachineGeneration: 1, AssignmentEpoch: 1}, Target: guestpreview.Target{Port: 8080, Protocol: guestpreview.ProtocolHTTP}, Epochs: guestpreview.Epochs{GuestBootID: "11111111-1111-1111-1111-111111111111", AgentEpoch: strings.Repeat("a", 32)}, RouteID: strings.Repeat("b", 32), AttachmentID: strings.Repeat("c", 32)}, ExpiresAt: time.Now().UTC().Add(60 * time.Second)}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Host = host
		r.TLS.ServerName = host
		g.ServeHTTP(w, r)
	}))
	defer server.Close()
	client := server.Client()
	client.Timeout = 30 * time.Second
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	do := func(base string, c previewhostile.Case) (int, string) {
		r, e := c.NewRequest(base, "private")
		if e != nil {
			t.Fatal(e)
		}
		cl := client
		if strings.HasPrefix(base, "http://") {
			cl = &http.Client{Timeout: 30 * time.Second}
		}
		resp, e := cl.Do(r.WithContext(ctx))
		if e != nil {
			t.Fatal(c.Name, e)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 65536))
		problem := ""
		if c.Check != nil && resp.StatusCode == c.Status {
			problem = c.Check(resp, b)
		}
		return resp.StatusCode, problem
	}
	cases := previewhostile.Cases()
	statuses, problems := make([]int, len(cases)), make([]string, len(cases))
	for i, c := range cases {
		statuses[i], problems[i] = do(server.URL, c)
	}
	r, _ := previewhostile.Case{Path: "/hits"}.NewRequest(server.URL, "private")
	resp, e := client.Do(r)
	if e != nil {
		t.Fatal(e)
	}
	var hits map[string]int
	if e = json.NewDecoder(resp.Body).Decode(&hits); e != nil {
		t.Fatal(e)
	}
	resp.Body.Close()
	for i, c := range cases {
		if got := previewhostile.Judge(c, statuses[i], hits[c.HitsPath()], problems[i]); !got.OK {
			t.Errorf("%s: %+v", c.Name, got)
		}
	}
	// Straight to the guest (no gateway), every guarded case must fail.
	direct := map[string]bool{"allowed_cookie": true, "early_hints_cookie": true, "slow_response_headers": true}
	for _, c := range cases {
		if direct[c.Name] || !c.Reached {
			continue
		}
		status, problem := do(guest.URL, c)
		if previewhostile.Judge(c, status, 1, problem).OK {
			t.Errorf("%s passes without the gateway: the fixture is not hostile", c.Name)
		}
	}
}
