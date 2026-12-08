package httpapi

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/desktoprelay"
	"github.com/shapehost/shapebox/internal/filestreamrelay"
	"github.com/shapehost/shapebox/internal/previewrelay"
	"github.com/shapehost/shapebox/internal/terminalrelay"
)

func TestNodeRevocationSnapshotRefreshSemantics(t *testing.T) {
	a, b := &x509.Certificate{Raw: []byte("certificate-a")}, &x509.Certificate{Raw: []byte("certificate-b")}
	var list [][32]byte
	complete := true
	var failure error
	n := &nodeRevocations{load: func(context.Context) ([][32]byte, bool, error) { return list, complete, failure }}
	var nilSnapshot *nodeRevocations
	if nilSnapshot.contains(a) || n.contains(a) || n.contains(nil) {
		t.Fatal("empty snapshot refused a certificate")
	}
	list = [][32]byte{sha256.Sum256(a.Raw)}
	if n.refresh(context.Background()) != nil || !n.contains(a) || n.contains(b) {
		t.Fatal("refresh")
	}
	// A failed load keeps the previous snapshot: entries are terminal.
	failure = errors.New("database unavailable")
	list = nil
	if n.refresh(context.Background()) == nil || !n.contains(a) {
		t.Fatal("failed refresh dropped refusals")
	}
	// An incomplete snapshot is merged, never used to forget refusals.
	failure, complete, list = nil, false, [][32]byte{sha256.Sum256(b.Raw)}
	if n.refresh(context.Background()) != nil || !n.contains(a) || !n.contains(b) {
		t.Fatal("incomplete refresh dropped refusals")
	}
	// A complete snapshot replaces: expired certificates leave the set.
	complete, list = true, [][32]byte{sha256.Sum256(b.Raw)}
	if n.refresh(context.Background()) != nil || n.contains(a) || !n.contains(b) {
		t.Fatal("complete refresh did not replace")
	}
}

// M7-03 §5 item 14: a revoked but unexpired node certificate (valid TLS chain)
// must not take a relay control or data slot or reach the database identity
// check. The handler has no machine store here: any path past the refusal
// would panic, and every slot channel must stay empty.
func TestRevokedNodeCertificateRefusedBeforeRelaySlots(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	revoked := &x509.Certificate{Raw: []byte("revoked-node-certificate")}
	h := &Handler{secure: true, host: "control.example", origin: "https://control.example",
		desktopBroker: desktoprelay.New(ctx), desktopContext: ctx, desktopControlSlots: make(chan struct{}, 1), desktopDataSlots: make(chan struct{}, 1),
		fileStreamBroker: filestreamrelay.New(ctx), fileStreamContext: ctx, fileStreamControlSlots: make(chan struct{}, 1), fileStreamDataSlots: make(chan struct{}, 1),
		previewBroker: previewrelay.New(ctx), previewContext: ctx, previewControlSlots: make(chan struct{}, 1), previewDataSlots: make(chan struct{}, 1),
		terminalBroker: terminalrelay.New(ctx), terminalContext: ctx,
		revocations: &nodeRevocations{load: func(context.Context) ([][32]byte, bool, error) {
			return [][32]byte{sha256.Sum256(revoked.Raw)}, true, nil
		}},
	}
	if e := h.revocations.refresh(ctx); e != nil {
		t.Fatal(e)
	}
	for _, c := range []struct {
		path, protocol string
		serve          func(http.ResponseWriter, *http.Request) bool
	}{
		{"/v1/nodes/desktop-relay", desktoprelay.ControlProtocol, h.desktopSocket},
		{"/v1/nodes/desktop-data", desktoprelay.DataProtocol, h.desktopSocket},
		{"/v1/nodes/file-stream-relay", filestreamrelay.ControlProtocol, h.fileStreamSocket},
		{"/v1/nodes/file-stream-data", filestreamrelay.DataProtocol, h.fileStreamSocket},
		{"/v1/nodes/preview-relay", previewrelay.ControlProtocol, h.previewSocket},
		{"/v1/nodes/preview-data", previewrelay.DataProtocol, h.previewSocket},
		{"/v1/nodes/terminal-relay", "agents-cloud-node-terminal-v1", h.terminalSocket},
	} {
		t.Run(c.path, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "https://control.example"+c.path, nil)
			r.Header.Set("Sec-WebSocket-Protocol", c.protocol)
			r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{revoked}, VerifiedChains: [][]*x509.Certificate{{revoked}}}
			w := httptest.NewRecorder()
			if !c.serve(w, r) || w.Code != 401 {
				t.Fatal("revoked certificate not refused", w.Code, w.Body.String())
			}
			for _, slots := range []chan struct{}{h.desktopControlSlots, h.desktopDataSlots, h.fileStreamControlSlots, h.fileStreamDataSlots, h.previewControlSlots, h.previewDataSlots} {
				if len(slots) != 0 {
					t.Fatal("revoked certificate took a relay slot")
				}
			}
		})
	}
}

// A periodic refresh whose load started before a revocation committed must not
// overwrite the snapshot taken by the refresh that follows the revocation.
func TestNodeRevocationRefreshesNeverApplyStaleLoads(t *testing.T) {
	revoked := &x509.Certificate{Raw: []byte("revoked-during-periodic-load")}
	staleStarted, releaseStale := make(chan struct{}), make(chan struct{})
	calls := 0
	var callsMu sync.Mutex
	n := &nodeRevocations{load: func(context.Context) ([][32]byte, bool, error) {
		callsMu.Lock()
		calls++
		first := calls == 1
		callsMu.Unlock()
		if first {
			close(staleStarted)
			<-releaseStale
			return nil, true, nil // read before the revocation committed
		}
		return [][32]byte{sha256.Sum256(revoked.Raw)}, true, nil
	}}
	periodic := make(chan error, 1)
	go func() { periodic <- n.refresh(context.Background()) }()
	<-staleStarted
	afterRevoke := make(chan error, 1)
	go func() { afterRevoke <- n.refresh(context.Background()) }()
	select {
	case e := <-afterRevoke:
		// Unserialized refreshes finish here, before the stale load returns.
		if e != nil {
			t.Fatal(e)
		}
		afterRevoke <- nil
	case <-time.After(200 * time.Millisecond):
	}
	close(releaseStale)
	if e := <-periodic; e != nil {
		t.Fatal(e)
	}
	if e := <-afterRevoke; e != nil {
		t.Fatal(e)
	}
	if !n.contains(revoked) {
		t.Fatal("stale periodic load overwrote the post-revocation snapshot")
	}
}
