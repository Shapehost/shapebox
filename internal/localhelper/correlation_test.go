package localhelper

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/telemetry"
)

func TestHelperRequestContextContinuesOnlyValidTraceparent(t *testing.T) {
	op := "0123456789abcdef0123456789abcdef"
	trace, parent := "4bf92f3577b34da6a3ce929d0e0e4736", "00f067aa0ba902b7"
	r := httptest.NewRequest(http.MethodPost, "/v1/linux-runtime/stop", nil)
	r.Header.Set(telemetry.OperationHeader, op)
	r.Header.Set(telemetry.TraceparentHeader, "00-"+trace+"-"+parent+"-00")
	ctx := helperRequestContext(r)
	s := telemetry.SpanFrom(ctx)
	if telemetry.Operation(ctx) != op || s.Trace != trace || s.Parent != parent || s.ID == parent {
		t.Fatalf("continued span %+v op %q", s, telemetry.Operation(ctx))
	}
	if got := telemetry.LogSuffix(ctx); got != " operation_id="+op+" trace_id="+trace+" span_id="+s.ID+" parent_span_id="+parent {
		t.Fatalf("runtime failure suffix %q", got)
	}
	// A REV_S3 node agent sends only the operation header: same operation,
	// fresh root span.
	old := httptest.NewRequest(http.MethodPost, "/v1/linux-runtime/stop", nil)
	old.Header.Set(telemetry.OperationHeader, op)
	ctx = helperRequestContext(old)
	if s := telemetry.SpanFrom(ctx); telemetry.Operation(ctx) != op || s.Trace == "" || s.Parent != "" {
		t.Fatalf("REV_S3 caller span %+v op %q", s, telemetry.Operation(ctx))
	}
	// Oversize, duplicated or injected values are ignored and never logged.
	for _, values := range [][]string{
		{"00-" + trace + "-" + parent + "-00" + strings.Repeat("a", 64)},
		{"00-" + trace + "-" + parent + "-00", "00-" + trace + "-" + parent + "-00"},
		{"00-" + trace[:16] + "\nINJECT" + "-" + parent + "-00"},
	} {
		bad := httptest.NewRequest(http.MethodPost, "/v1/linux-runtime/stop", nil)
		bad.Header[telemetry.TraceparentHeader] = values
		ctx := helperRequestContext(bad)
		if s := telemetry.SpanFrom(ctx); s.Trace == trace || s.Parent != "" || strings.Contains(telemetry.LogSuffix(ctx), "INJECT") {
			t.Fatalf("accepted %q: %+v", values, s)
		}
	}
}
