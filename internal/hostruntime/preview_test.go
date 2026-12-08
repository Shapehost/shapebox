package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestpreview"
	"github.com/shapehost/shapebox/internal/guestpreviewbridge"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

func TestPreviewPolicyCanonicalAndLegacyHash(t *testing.T) {
	for _, ports := range [][]uint16{nil, {80}, {80, 8080, 65535}} {
		if !validPreviewPorts(ports) {
			t.Fatal(ports)
		}
	}
	for _, ports := range [][]uint16{{0}, {8080, 80}, {80, 80}, {1, 2, 3, 4, 5, 6, 7, 8, 9}} {
		if validPreviewPorts(ports) {
			t.Fatal(ports)
		}
	}
	p := Profile{Version: 1, Workspace: "/owned", UID: 1, GID: 2}
	// Remove only the new omitted field from the serialized legacy projection.
	raw, _ := json.Marshal(p)
	const legacy = `{"version":1,"workspace":"/owned","uid":1,"gid":2,"firecracker":{"path":"","sha256":""},"jailer":{"path":"","sha256":""},"kernel":{"path":"","sha256":""},"rootfs":{"path":"","sha256":""},"data_disk":{"path":"","sha256":""}}`
	if string(raw) != legacy {
		t.Fatalf("legacy bytes changed: %s", raw)
	}
	h := sha256.Sum256([]byte(legacy))
	if profileHash(p) != hex.EncodeToString(h[:]) {
		t.Fatal("legacy hash")
	}
	p.PreviewPorts = []uint16{8080}
	copied := copyPreviewPolicy(p)
	hash := profileHash(copied)
	p.PreviewPorts[0] = 80
	if copied.PreviewPorts[0] != 8080 || profileHash(copied) != hash || profileHash(p) == hash {
		t.Fatal("mutable policy or unbound hash")
	}
	if previewPortAllowed(nil, 8080) || previewPortAllowed(copied.PreviewPorts, 80) || !previewPortAllowed(copied.PreviewPorts, 8080) {
		t.Fatal("policy gate")
	}
}
func TestPreviewLifecycleJoinsAllStreamsIndependentOfExec(t *testing.T) {
	m := &PersistentManager{previews: map[string]*previewConn{}}
	for _, id := range []string{"a", "b", "c", "d"} {
		a, b := net.Pipe()
		defer b.Close()
		c := &previewConn{desktopConn: &desktopConn{Conn: a, done: make(chan struct{}), wake: make(chan struct{}, 1), expiry: time.Now().Add(time.Minute)}}
		m.previews[id] = c
		go c.Read(make([]byte, 1))
	}
	saved := m.previews
	if err := m.cancelGuestExec(); err != nil {
		t.Fatal(err)
	}
	if m.previews != nil {
		t.Fatal("streams retained")
	}
	for _, c := range saved {
		select {
		case <-c.Done():
		default:
			t.Fatal("not joined")
		}
		if _, e := c.Write([]byte{1}); e == nil {
			t.Fatal("write after drain")
		}
	}
}

type previewDialOnly struct{ c net.Conn }

func (b previewDialOnly) PreviewDial(context.Context) (net.Conn, error) { return b.c, nil }

func TestPreviewExchangeCancellationJoinsBlockedHandshake(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	seen := make(chan struct{})
	go func() { var q guestpreviewbridge.WireRequest; guestpreviewbridge.ReadFrame(server, &q); close(seen) }()
	done := make(chan error, 1)
	go func() {
		_, _, err := previewExchange(ctx, previewDialOnly{client}, guestpreviewbridge.WireRequest{Version: 1}, "expected")
		done <- err
	}()
	<-seen
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("accepted canceled handshake")
		}
	case <-time.After(time.Second):
		t.Fatal("handshake not joined")
	}
}

type previewRuntimeFake struct{ identity guestpreview.Identity }

func (f *previewRuntimeFake) Inspect(context.Context) (Evidence, error) {
	return Evidence{GuestBootID: f.identity.GuestBootID}, nil
}
func (f *previewRuntimeFake) Stop() error { return nil }
func (f *previewRuntimeFake) PreviewDial(context.Context) (net.Conn, error) {
	a, b := net.Pipe()
	go func() {
		defer b.Close()
		var q guestpreviewbridge.WireRequest
		if guestpreviewbridge.ReadFrame(b, &q) != nil {
			return
		}
		var hash string
		out := guestpreviewbridge.WireResponse{Version: 1, Accepted: true}
		if q.Discovery != nil {
			hash, _ = q.Discovery.SHA256()
			out.Discovery = &guestpreview.DiscoveryResult{Version: 1, Discovery: *q.Discovery, RequestSHA256: hash, Epochs: f.identity.Epochs}
		} else {
			hash, _ = q.Request.SHA256()
		}
		out.RequestSHA256 = hash
		if guestpreviewbridge.WriteFrame(b, out) != nil {
			return
		}
		if q.Request != nil && q.Request.Action == "open" {
			var data [1]byte
			b.Read(data[:])
		}
	}()
	return a, nil
}
func TestPreviewSignedRuntimePolicyOwnershipAndFourAttachments(t *testing.T) {
	i := guestpreview.Identity{Runtime: guestpreview.Runtime{ProjectID: strings.Repeat("1", 32), MachineID: strings.Repeat("2", 32), AssignmentID: strings.Repeat("3", 32), StartOperationID: strings.Repeat("4", 32), StartCommandSHA256: strings.Repeat("5", 64), NodeID: "node-a", NodeGenerationSHA256: strings.Repeat("6", 64), MachineGeneration: 1, AssignmentEpoch: 1}, Target: guestpreview.Target{Port: 8080, Protocol: guestpreview.ProtocolHTTP}, Epochs: guestpreview.Epochs{GuestBootID: "11111111-1111-1111-1111-111111111111", AgentEpoch: strings.Repeat("7", 32)}, RouteID: strings.Repeat("8", 32), AttachmentID: strings.Repeat("9", 32)}
	key, _ := executiongrant.GenerateKey()
	signer, _ := executiongrant.NewSigner(key)
	lock, err := os.CreateTemp(t.TempDir(), "lock")
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	m := &PersistentManager{ctx: context.Background(), p: Profile{PreviewPorts: []uint16{8080}}, session: &previewRuntimeFake{i}, lock: lock, active: PersistentStatus{State: "running", OperationID: i.StartOperationID, CommandSHA256: i.StartCommandSHA256, GuestBootID: i.GuestBootID}}
	d := guestpreview.Discovery{Version: 1, Runtime: i.Runtime, Target: i.Target, RouteID: i.RouteID, ChallengeID: strings.Repeat("a", 32)}
	g, _ := signer.SignPreviewDiscovery(d, time.Now().UTC())
	if _, err = m.PreviewDiscover(context.Background(), d, g, signer.PublicKey()); err != nil {
		t.Fatal(err)
	}
	for n := 0; n < 4; n++ {
		q := guestpreview.Open{Version: 1, Identity: i, ExpiresAt: time.Now().UTC().Add(5 * time.Second)}
		q.Identity.AttachmentID = strings.Repeat(string(rune('a'+n)), 32)
		grant, _ := signer.SignPreviewOpen(q, time.Now().UTC())
		conn, e := m.PreviewOpen(context.Background(), q, grant, signer.PublicKey())
		if e != nil {
			t.Fatal(e)
		}
		defer conn.Close()
	}
	q := guestpreview.Open{Version: 1, Identity: i, ExpiresAt: time.Now().UTC().Add(5 * time.Second)}
	grant, _ := signer.SignPreviewOpen(q, time.Now().UTC())
	if _, err = m.PreviewOpen(context.Background(), q, grant, signer.PublicKey()); err != ErrBusy {
		t.Fatal("fifth stream", err)
	}
	if err = m.cancelGuestExec(); err != nil {
		t.Fatal(err)
	}
	q.Identity.Port = 80
	grant, _ = signer.SignPreviewOpen(q, time.Now().UTC())
	if _, err = m.PreviewOpen(context.Background(), q, grant, signer.PublicKey()); err != ErrInvalid {
		t.Fatal("undeclared port", err)
	}
	q.Identity = i
	q.Identity.GuestBootID = "22222222-2222-2222-2222-222222222222"
	grant, _ = signer.SignPreviewOpen(q, time.Now().UTC())
	if _, err = m.PreviewOpen(context.Background(), q, grant, signer.PublicKey()); err != ErrProfileConflict {
		t.Fatal("stale boot", err)
	}
}
