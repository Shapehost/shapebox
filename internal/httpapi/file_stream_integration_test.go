//go:build integration

package httpapi

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/filestreamrelay"
	"github.com/shapehost/shapebox/internal/guestfile"
	fs "github.com/shapehost/shapebox/internal/guestfilestream"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/streamlimit"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestFileStreamHTTPRealAuthorityAndBinaryUploadCommit(t *testing.T) {
	fileStreamHTTPTransfer(t, "commit")
}

// BRW-83: the guest refuses publication because the target exists. The
// tenant gets 409 target_exists and the released transfer. A repeated
// commit gets the same answer without another guest call.
func TestFileStreamHTTPCommitRefusedTargetExists(t *testing.T) {
	fileStreamHTTPTransfer(t, "target_exists")
}

func TestFileStreamHTTPMembershipRemoval(t *testing.T) {
	fileStreamHTTPTransfer(t, "membership")
}

func TestFileStreamHTTPMembershipRemovalBeforeTicket(t *testing.T) {
	t.Run("upload", func(t *testing.T) { fileStreamHTTPTransfer(t, "upload_before_ticket") })
	t.Run("download", func(t *testing.T) { fileStreamHTTPTransfer(t, "download_before_ticket") })
}

func TestFileStreamHTTPUploadOperatorDemotion(t *testing.T) {
	fileStreamHTTPTransfer(t, "demotion")
}

func TestFileStreamHTTPDownloadMembershipRemoval(t *testing.T) {
	fileStreamHTTPTransfer(t, "download_membership")
}

type stagedChunk struct {
	bytes.Buffer
	first chan struct{}
}

func (b *stagedChunk) Write(p []byte) (int, error) {
	n, err := b.Buffer.Write(p)
	if b.Len() == fs.MaxChunkBytes {
		close(b.first)
	}
	return n, err
}

func fileStreamHTTPTransfer(t *testing.T, scenario string) {
	refuse := scenario == "target_exists"
	download := scenario == "download_membership" || scenario == "download_before_ticket"
	beforeTicket := scenario == "upload_before_ticket" || scenario == "download_before_ticket"
	data := bytes.Repeat([]byte("stream"), 1<<16)
	guestDone := make(chan error, 1)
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
	first := make(chan struct{})
	interrupted := make(chan int, 1)
	received := make(chan []byte, 1)
	commits := make(chan struct{}, 8)
	var exchanges atomic.Int64
	go func() {
		for {
			var q filestreamrelay.Request
			if filestreamrelay.ReadJSON(ctx, node, &q) != nil {
				return
			}
			exchanges.Add(1)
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
				if download {
					d.Size = int64(len(data))
					d.ContentSHA256 = guestfile.ContentHash(data)
					status.State = "prepared"
				}
				if o.Action == "commit" {
					commits <- struct{}{}
					dh, _ := d.SHA256()
					status.State = "committed"
					status.Receipt = &fs.Receipt{Version: 2, TransferID: c.TransferID, CommandSHA256: h, DescriptorSHA256: dh, State: "committed", CompletedAt: q.Grant.Payload.IssuedAt}
					if refuse {
						status.State = "released"
						status.Receipt.State = "released"
						status.Receipt.Failure = fs.FailureTargetExists
					}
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
					if download {
						// Forward one complete chunk then stall before the terminal frame.
						if err := fs.SendPayload(guest, bytes.NewReader(data[:fs.MaxChunkBytes]), *o.Descriptor); err != io.ErrUnexpectedEOF {
							guestDone <- err
							return
						}
						var b [1]byte
						_, err := guest.Read(b[:])
						guestDone <- err
						return
					}
					b := stagedChunk{first: first}
					if fs.ReceivePayload(&b, guest, *o.Descriptor) != nil {
						interrupted <- b.Len()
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
	token := f.token
	var revoke func()
	if scenario == "demotion" {
		token, revoke = gatewayOperatorForDemotion(t, f)
	} else if scenario == "membership" || download || beforeTicket {
		token, revoke = gatewayMember(t, f, f.project, "operator")
	}
	path := "/v1/projects/" + f.project + "/machines/" + machine + "/file-transfers"
	input := map[string]any{"key": "upload", "action": "put", "name": "large.bin", "size": len(data), "content_sha256": guestfile.ContentHash(data)}
	if download {
		input = map[string]any{"key": "download", "action": "get", "name": "large.bin", "max_bytes": len(data)}
	}
	body, _ := json.Marshal(input)
	req, _ := http.NewRequest("POST", f.server.URL+path, bytes.NewReader(body))
	req.Header.Set("Origin", f.server.URL)
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: "shapebox-dev", Value: token})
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
	terminalPOST(t, f, path, token, string(body), 202, &created)
	path += "/" + created.Transfer.ID
	var r machines.FileTransfer
	terminalPOST(t, f, path+"/prepare", token, `{}`, 200, &r)
	expected := "allocated"
	if download {
		expected = "prepared"
	}
	if r.Phase != expected || r.Command == nil || r.Descriptor == nil {
		t.Fatal("prepare", r.Phase)
	}
	if !download {
		terminalPOST(t, f, path+"/commit", token, `{}`, 409, nil)
	}
	if revoke != nil {
		checkForeignGateway(t, f, path, "{}", "/stream", filestreamrelay.BrowserProtocol, "file_transfer_denied")
	}
	var ticket machines.FileTransferTicket
	terminalPOST(t, f, path+"/tickets", token, `{}`, 201, &ticket)
	browser, _, e := websocket.Dial(ctx, "ws"+strings.TrimPrefix(f.server.URL, "http")+path+"/stream", &websocket.DialOptions{HTTPHeader: http.Header{"Origin": []string{f.server.URL}, "Cookie": []string{"shapebox-dev=" + token}}, Subprotocols: []string{filestreamrelay.BrowserProtocol}})
	if e != nil {
		t.Fatal(e)
	}
	defer browser.CloseNow()
	if beforeTicket {
		if ticket.Ticket == "" {
			t.Fatal("expected an issued file transfer ticket")
		}
		before := exchanges.Load()
		// The socket upgrade succeeded while the operator still had access.
		// Present the issued ticket only after membership removal commits.
		checkIdleRevocation(t, f, browser, func() {
			revoke()
			if err := filestreamrelay.WriteJSON(ctx, browser, map[string]string{"ticket": ticket.Ticket}); err != nil {
				t.Fatal(err)
			}
		}, path, token, "{}")
		var untouched bool
		if err := f.db.QueryRowContext(ctx, `SELECT ticket_hash IS NOT NULL AND ticket_expires_at > clock_timestamp()
 AND attachment_id IS NULL AND attachment_expires_at IS NULL
 FROM file_transfers WHERE id=$1`, created.Transfer.ID).Scan(&untouched); err != nil || !untouched {
			t.Fatal("expected an unconsumed file transfer ticket without an attachment lease", err)
		}
		if exchanges.Load() != before {
			t.Fatal("revoked file transfer ticket dispatched a node request")
		}
		return
	}
	if e = filestreamrelay.WriteJSON(ctx, browser, map[string]string{"ticket": ticket.Ticket}); e != nil {
		t.Fatal(e)
	}
	stream := filestreamrelay.Stream(ctx, browser)
	stream.SetDeadline(time.Now().Add(10 * time.Second))
	if download {
		var expected bytes.Buffer
		if err := fs.SendPayload(&expected, bytes.NewReader(data[:fs.MaxChunkBytes]), *r.Descriptor); err != io.ErrUnexpectedEOF {
			t.Fatal("encode first chunk", err)
		}
		got := make([]byte, expected.Len())
		if _, err := io.ReadFull(stream, got); err != nil || !bytes.Equal(got, expected.Bytes()) {
			t.Fatal("download prefix", err)
		}
		checkIdleRevocation(t, f, browser, revoke, path, token, "{}")
		select {
		case err := <-guestDone:
			if err != io.EOF {
				t.Fatal("guest stream still active", err)
			}
		case <-ctx.Done():
			t.Fatal("guest stream did not close")
		}
		terminalPOST(t, f, path+"/release", token, "{}", 403, nil)
		// Guest EOF precedes the handler's deferred EndFileTransferAttachment.
		// Wait for its subsequent slot release so cleanup's SKIP LOCKED query
		// cannot race that final update of the transfer row.
		for {
			if slots, _, _ := f.handler.fileStreamSlots.InUse(); slots == 0 {
				break
			}
			select {
			case <-ctx.Done():
				t.Fatal("download handler did not release its stream slot")
			case <-time.After(10 * time.Millisecond):
			}
		}
		cleanup, _, err := f.handler.machines.FileTransferCleanup(ctx)
		if err != nil || cleanup.ID != r.ID || cleanup.Phase != "releasing" || cleanup.Receipt != nil {
			t.Fatal("system cleanup", err)
		}
		return
	}
	if revoke != nil {
		// Send one complete frame without sending the payload terminator.
		if err := fs.SendPayload(stream, bytes.NewReader(data[:fs.MaxChunkBytes]), *r.Descriptor); err != io.ErrUnexpectedEOF {
			t.Fatalf("expected short input after first chunk, got %v", err)
		}
		select {
		case <-first:
		case <-ctx.Done():
			t.Fatal("no chunk reached guest staging")
		}
		checkIdleRevocation(t, f, browser, revoke, path, token, "{}")
		select {
		case n := <-interrupted:
			if n != fs.MaxChunkBytes {
				t.Fatal("unexpected staging length", n)
			}
		case <-ctx.Done():
			t.Fatal("guest staging remained active")
		}
		terminalPOST(t, f, path+"/commit", token, "{}", 403, nil)
		if scenario == "demotion" {
			projects, err := f.service.Projects(f.ctx, token)
			if err != nil || len(projects) != 1 || projects[0].ID != f.project || projects[0].Role != "viewer" {
				t.Fatal("demoted uploader did not retain viewer access", err)
			}
		}
		if len(received) != 0 || len(commits) != 0 {
			t.Fatal("revoked upload completed or dispatched commit")
		}
		return
	}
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
	if refuse {
		for i := 0; i < 2; i++ {
			var refused struct {
				Error    string                `json:"error"`
				Reason   string                `json:"reason"`
				Transfer machines.FileTransfer `json:"transfer"`
			}
			terminalPOST(t, f, path+"/commit", token, `{}`, 409, &refused)
			x := refused.Transfer
			if refused.Error != "conflict" || refused.Reason != "target_exists" || x.Phase != "released" || x.Receipt == nil || x.Receipt.Failure != fs.FailureTargetExists || x.Descriptor == nil || *x.Descriptor != *r.Descriptor {
				t.Fatal("refused commit", i, refused.Error, refused.Reason, x.Phase)
			}
		}
		if len(commits) != 1 {
			t.Fatal("guest commit calls", len(commits))
		}
		var ended bool
		if e = f.db.QueryRowContext(f.ctx, `SELECT ended_at IS NOT NULL FROM file_transfers WHERE id=$1`, r.ID).Scan(&ended); e != nil || !ended {
			t.Fatal("refused transfer not ended", e)
		}
		return
	}
	terminalPOST(t, f, path+"/commit", token, `{}`, 200, &r)
	if r.Phase != "committed" || r.Receipt == nil {
		t.Fatal("commit", r.Phase)
	}
	// The full HTTP server rejected a missing CSRF before metadata admission.
}
