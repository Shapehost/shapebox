//go:build integration

package httpapi

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"github.com/ccycv/agents-cloud/internal/filestreamrelay"
	"github.com/ccycv/agents-cloud/internal/guestfile"
	fs "github.com/ccycv/agents-cloud/internal/guestfilestream"
	"github.com/ccycv/agents-cloud/internal/machines"
	"github.com/ccycv/agents-cloud/internal/streamlimit"
	"github.com/coder/websocket"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestFileStreamHTTPRealAuthorityAndBinaryUploadCommit(t *testing.T) {
	f, machine, _ := terminalRunningFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	broker := filestreamrelay.New(ctx)
	f.handler.fileStreamBroker = broker
	f.handler.fileStreamContext = ctx
	f.handler.fileStreamSlots = streamlimit.New(fileStreamCapacity, streamlimit.DefaultShares())
	var der []byte
	if e := f.db.QueryRowContext(f.ctx, `SELECT certificate_pem FROM node_certificates WHERE node_id='node-a' AND status='active'`).Scan(&der); e != nil {
		t.Fatal(e)
	}
	cert, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	nodeServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{filestreamrelay.ControlProtocol}})
		if e == nil {
			broker.ServeNode(r.Context(), "node-a", cert, c, func(context.Context) error { return nil })
		}
	}))
	defer nodeServer.Close()
	node, _, e := websocket.Dial(ctx, "ws"+strings.TrimPrefix(nodeServer.URL, "http"), &websocket.DialOptions{Subprotocols: []string{filestreamrelay.ControlProtocol}})
	if e != nil {
		t.Fatal(e)
	}
	defer node.CloseNow()
	received := make(chan []byte, 1)
	go func() {
		for {
			var q filestreamrelay.Request
			if filestreamrelay.ReadJSON(ctx, node, &q) != nil {
				return
			}
			_, hash, _ := q.Binding()
			reply := filestreamrelay.Response{ID: q.ID, RequestSHA256: hash, OK: true}
			switch {
			case q.Discovery != nil:
				d := *q.Discovery
				h, _ := d.SHA256()
				reply.Discovery = &fs.DiscoveryResult{Version: 2, Discovery: d, RequestSHA256: h, GuestBootID: "01234567-89ab-cdef-0123-456789abcdef", AgentEpoch: strings.Repeat("a", 32)}
			case q.Operation != nil:
				o := q.Operation
				c := o.Command
				h, _ := c.SHA256()
				d := fs.Descriptor{Version: 2, TransferID: c.TransferID, CommandSHA256: h, Size: c.Size, ContentSHA256: c.ContentSHA256}
				status := fs.Status{Command: c, State: "reserved", Descriptor: &d}
				if o.Action == "commit" {
					dh, _ := d.SHA256()
					status.State = "committed"
					status.Receipt = &fs.Receipt{Version: 2, TransferID: c.TransferID, CommandSHA256: h, DescriptorSHA256: dh, State: "committed", CompletedAt: q.Grant.Payload.IssuedAt}
				}
				reply.Status = &status
			case q.Open != nil:
				o := q.Open
				entry, e := broker.Consume("node-a", filestreamrelay.DataHello{Nonce: q.Nonce, AttachmentID: o.Command.TransferID, RequestSHA256: hash})
				if e != nil {
					return
				}
				server, guest := net.Pipe()
				entry.Ready <- server
				go func() {
					defer guest.Close()
					var b bytes.Buffer
					if fs.ReceivePayload(&b, guest, *o.Descriptor) != nil {
						return
					}
					received <- b.Bytes()
					fs.WriteMetadata(guest, fs.Status{Command: o.Command, State: "prepared", Descriptor: o.Descriptor})
				}()
			}
			if filestreamrelay.WriteJSON(ctx, node, reply) != nil {
				return
			}
		}
	}()
	path := "/v1/projects/" + f.project + "/machines/" + machine + "/file-transfers"
	data := bytes.Repeat([]byte("stream"), 1<<16)
	input := map[string]any{"key": "upload", "action": "put", "name": "large.bin", "size": len(data), "content_sha256": guestfile.ContentHash(data)}
	body, _ := json.Marshal(input)
	req, _ := http.NewRequest("POST", f.server.URL+path, bytes.NewReader(body))
	req.Header.Set("Origin", f.server.URL)
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: "agents-cloud-dev", Value: f.token})
	resp, e := http.DefaultClient.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatal("missingCSRF", resp.StatusCode)
	}
	var created struct {
		Transfer machines.FileTransfer `json:"transfer"`
	}
	terminalPOST(t, f, path, f.token, string(body), 202, &created)
	path += "/" + created.Transfer.ID
	var r machines.FileTransfer
	terminalPOST(t, f, path+"/prepare", f.token, `{}`, 200, &r)
	if r.Phase != "allocated" || r.Command == nil || r.Descriptor == nil {
		t.Fatal("prepare", r.Phase)
	}
	terminalPOST(t, f, path+"/commit", f.token, `{}`, 409, nil)
	var ticket machines.FileTransferTicket
	terminalPOST(t, f, path+"/tickets", f.token, `{}`, 201, &ticket)
	browser, _, e := websocket.Dial(ctx, "ws"+strings.TrimPrefix(f.server.URL, "http")+path+"/stream", &websocket.DialOptions{HTTPHeader: http.Header{"Origin": []string{f.server.URL}, "Cookie": []string{"agents-cloud-dev=" + f.token}}, Subprotocols: []string{filestreamrelay.BrowserProtocol}})
	if e != nil {
		t.Fatal(e)
	}
	defer browser.CloseNow()
	if e = filestreamrelay.WriteJSON(ctx, browser, map[string]string{"ticket": ticket.Ticket}); e != nil {
		t.Fatal(e)
	}
	stream := filestreamrelay.Stream(ctx, browser)
	stream.SetDeadline(time.Now().Add(10 * time.Second))
	if e = fs.SendPayload(stream, bytes.NewReader(data), *r.Descriptor); e != nil {
		t.Fatal(e)
	}
	var status fs.Status
	if e = fs.ReadMetadata(stream, &status); e != nil || status.State != "prepared" {
		t.Fatal("binary reply", e, status.State)
	}
	select {
	case got := <-received:
		if !bytes.Equal(got, data) {
			t.Fatal("bytes changed")
		}
	case <-ctx.Done():
		t.Fatal("no payload")
	}
	terminalPOST(t, f, path+"/commit", f.token, `{}`, 200, &r)
	if r.Phase != "committed" || r.Receipt == nil {
		t.Fatal("commit", r.Phase)
	}
	// The full HTTP server rejected a missing CSRF before metadata admission.
}
