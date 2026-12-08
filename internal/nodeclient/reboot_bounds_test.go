package nodeclient

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// CKP-19: every node reboot route has its bounds here. Each request bound is
// within the control plane's node reboot ingress (8 MiB, httpapi
// rebootBodyLimit, which TestRebootCompletionIngressMatchesCollectionReceiptBound
// pins to MaxRebootCompletionBytes); a reply that carries a command and its
// graph is admitted up to MaxRebootAuthorityBytes, so a maximal contract is
// never refused as an oversized reply.
func TestRebootClientBoundsMatchWireContract(t *testing.T) {
	type bound struct{ request, reply int }
	want := map[string]bound{
		"/v1/nodes/recovery/confirm":              {16384, 65536},
		"/v1/nodes/recovery/authorize":            {16384, hostruntime.MaxRebootAuthorityBytes},
		"/v1/nodes/recovery/prepare-authorize":    {16384, hostruntime.MaxRebootAuthorityBytes},
		"/v1/nodes/recovery/prepared-authorize":   {16384, hostruntime.MaxRebootAuthorityBytes},
		"/v1/nodes/recovery/receipt":              {16384, hostruntime.MaxRebootAuthorityBytes},
		"/v1/nodes/recovery/complete":             {hostruntime.MaxRebootCompletionBytes, 65536},
		"/v1/nodes/recovery/collection/authorize": {65536, hostruntime.MaxRebootAuthorityBytes},
		"/v1/nodes/recovery/collection/complete":  {hostruntime.MaxRebootCompletionBytes, 65536},
		"/v1/nodes/recovery/collection/receipt":   {16384, hostruntime.MaxRebootCollectionResultBytes},
	}
	if len(rebootBounds) != len(want) {
		t.Fatal("reboot route set changed", len(rebootBounds))
	}
	for path, w := range want {
		got, ok := rebootBounds[path]
		if !ok || got.request != w.request || got.reply != w.reply {
			t.Errorf("%s: bounds %+v, want %+v", path, got, w)
		}
		if got.request > hostruntime.MaxRebootCompletionBytes {
			t.Errorf("%s: request bound %d is over the control-plane ingress", path, got.request)
		}
	}
	if hostruntime.MaxRebootAuthorityBytes <= 2*hostruntime.MaxRebootContractBytes || hostruntime.MaxRebootCompletionBytes != 8<<20 {
		t.Fatal("wire bounds no longer cover two contract artifacts and the 8 MiB ingress")
	}
	if e := (&Client{}).postReboot(context.Background(), "/v1/nodes/recovery/unknown", struct{}{}, &struct{}{}); e == nil {
		t.Fatal("unknown recovery route posted")
	}
}

// exactJSON is a JSON string value that encodes to exactly size bytes.
func exactJSON(size int) json.RawMessage {
	return json.RawMessage(`"` + strings.Repeat("x", size-2) + `"`)
}

// CKP-19: a completion of exactly its bound is sent; one byte more is refused
// with the typed, non-retryable RequestTooLargeError before anything is sent,
// rather than reaching the control plane and being refused 413. A reply of
// exactly the authority bound is read; one byte more is the oversize error.
func TestRebootBoundsAtTheBoundary(t *testing.T) {
	var hits, received atomic.Int64
	var reply atomic.Int64
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		n, _ := io.Copy(io.Discard, r.Body)
		received.Store(n)
		w.Header().Set("Content-Type", "application/json")
		if size := int(reply.Load()); size > 0 {
			w.Write(exactJSON(size))
			return
		}
		w.Write([]byte(`{"state":"ok"}`))
	}))
	defer server.Close()
	c := &Client{cfg: Config{ServerURL: server.URL}, rootPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})}
	ctx := context.Background()
	for _, path := range []string{"/v1/nodes/recovery/complete", "/v1/nodes/recovery/collection/complete"} {
		b := rebootBounds[path]
		var out json.RawMessage
		// Exactly at the bound: sent in full (identity is not under test).
		if e := c.postBounded(ctx, path, exactJSON(b.request), &out, false, b.request, b.reply); e != nil || received.Load() != int64(b.request) {
			t.Fatal(path, "body of exactly the bound not sent", e, received.Load())
		}
		before := hits.Load()
		e := c.postReboot(ctx, path, exactJSON(b.request+1), &out)
		var tooLarge *RequestTooLargeError
		if !errors.As(e, &tooLarge) || tooLarge.Path != path || tooLarge.Size != b.request+1 || tooLarge.Limit != b.request || Retryable(e) || errors.Is(e, ErrNodeRevoked) {
			t.Fatal(path, "bound+1 not refused typed", e)
		}
		if hits.Load() != before {
			t.Fatal(path, "bound+1 body reached the control plane")
		}
	}
	path := "/v1/nodes/recovery/authorize"
	b := rebootBounds[path]
	var out json.RawMessage
	reply.Store(int64(b.reply))
	if e := c.postBounded(ctx, path, map[string]string{}, &out, false, b.request, b.reply); e != nil || len(out) != b.reply {
		t.Fatal("reply of exactly the authority bound refused", e, len(out))
	}
	reply.Store(int64(b.reply + 1))
	if e := c.postBounded(ctx, path, map[string]string{}, &out, false, b.request, b.reply); !errors.Is(e, errOversizedControlPlaneResponse) {
		t.Fatal("reply one byte over the authority bound accepted", e)
	}
}
