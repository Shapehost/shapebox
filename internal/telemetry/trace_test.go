package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"
)

const (
	inTrace  = "4bf92f3577b34da6a3ce929d0e0e4736"
	inParent = "00f067aa0ba902b7"
	inHeader = "00-" + inTrace + "-" + inParent + "-01"
)

var (
	hex32 = regexp.MustCompile(`^[0-9a-f]{32}$`)
	hex16 = regexp.MustCompile(`^[0-9a-f]{16}$`)
)

func TestParseTraceparentRefusesMalformedAndOversize(t *testing.T) {
	if trace, parent, ok := ParseTraceparent(inHeader); !ok || trace != inTrace || parent != inParent {
		t.Fatalf("valid header refused: %q %q %v", trace, parent, ok)
	}
	if _, _, ok := ParseTraceparent("00-" + inTrace + "-" + inParent + "-00"); !ok {
		t.Fatal("unsampled header refused")
	}
	bad := map[string]string{
		"empty":           "",
		"oversize":        inHeader + "-extra",
		"one byte long":   inHeader + "0",
		"huge":            strings.Repeat("0", 4096),
		"one byte short":  inHeader[:54],
		"version 01":      "01" + inHeader[2:],
		"version ff":      "ff" + inHeader[2:],
		"uppercase trace": "00-" + strings.ToUpper(inTrace) + "-" + inParent + "-01",
		"zero trace":      "00-" + zeroTrace + "-" + inParent + "-01",
		"zero parent":     "00-" + inTrace + "-" + zeroSpan + "-01",
		"bad flags":       "00-" + inTrace + "-" + inParent + "-0g",
		"wrong separator": "00_" + inTrace + "-" + inParent + "-01",
		"short trace":     "00-" + inTrace[1:] + "0-" + inParent[:15] + "-01",
		"crlf injection":  "00-" + inTrace[:30] + "\r\n-" + inParent + "-01",
		"spaces":          " 0-" + inTrace + "-" + inParent + "-01",
		"tracestate-like": "congo=t61rcWkgMzE,rojo=00f067aa0ba902b7-1234",
	}
	for name, v := range bad {
		if _, _, ok := ParseTraceparent(v); ok {
			t.Errorf("%s: accepted %q", name, v)
		}
	}
}

func TestStartSpanRootAndChild(t *testing.T) {
	root := SpanFrom(StartSpan(context.Background(), op))
	if root.Trace != op || !hex16.MatchString(root.ID) || root.Parent != "" {
		t.Fatalf("operation root span: %+v", root)
	}
	for _, invalid := range []string{"", "NOT-HEX", zeroTrace, strings.ToUpper(op)} {
		s := SpanFrom(StartSpan(context.Background(), invalid))
		if !hex32.MatchString(s.Trace) || s.Trace == invalid || s.Trace == zeroTrace || s.Parent != "" {
			t.Fatalf("root for %q: %+v", invalid, s)
		}
	}
	ctx := StartSpan(context.Background(), op)
	parent := SpanFrom(ctx)
	// A child keeps the trace even when a different operation is named.
	child := SpanFrom(StartSpan(ctx, "ffffffffffffffffffffffffffffffff"))
	if child.Trace != parent.Trace || child.Parent != parent.ID || child.ID == parent.ID || !hex16.MatchString(child.ID) {
		t.Fatalf("child %+v of %+v", child, parent)
	}
	if SpanFrom(context.Background()) != (Span{}) || SpanFrom(nil) != (Span{}) { //nolint:staticcheck // nil context is a documented input
		t.Fatal("span without one started")
	}
}

func TestContinueTraceTrustAndValidation(t *testing.T) {
	h := http.Header{}
	h.Set(TraceparentHeader, inHeader)
	s := SpanFrom(ContinueTrace(context.Background(), h, true))
	if s.Trace != inTrace || s.Parent != inParent || s.ID == inParent || !hex16.MatchString(s.ID) {
		t.Fatalf("trusted continuation: %+v", s)
	}
	// An untrusted caller (tenant, browser, guest) never sets the trace.
	if s := SpanFrom(ContinueTrace(context.Background(), h, false)); s.Trace == inTrace || s.Parent != "" || !hex32.MatchString(s.Trace) {
		t.Fatalf("untrusted header continued: %+v", s)
	}
	for name, values := range map[string][]string{
		"absent":    nil,
		"twice":     {inHeader, inHeader},
		"oversize":  {inHeader + strings.Repeat("0", 200)},
		"malformed": {"00-" + inTrace + "-" + inParent},
		"zero":      {"00-" + zeroTrace + "-" + inParent + "-01"},
	} {
		h := http.Header{}
		for _, v := range values {
			h.Add(TraceparentHeader, v)
		}
		s := SpanFrom(ContinueTrace(context.Background(), h, true))
		if s.Trace == inTrace || s.Parent != "" || !hex32.MatchString(s.Trace) || !hex16.MatchString(s.ID) {
			t.Errorf("%s: %+v", name, s)
		}
	}
}

func TestHeaderPropagationAcrossHops(t *testing.T) {
	// node: assignment root span, then the helper call's own span.
	node := StartSpan(StartSpan(WithOperation(context.Background(), op), op), "")
	h := http.Header{}
	SetHeader(node, h)
	sent := SpanFrom(node)
	if h.Get(OperationHeader) != op || h.Get(TraceparentHeader) != "00-"+op+"-"+sent.ID+"-00" || len(h.Get(TraceparentHeader)) != traceparentBytes {
		t.Fatalf("outgoing headers: %v", h)
	}
	// helper: continues the trace as a child of the node's span.
	r := httptest.NewRequest(http.MethodPost, "/", nil)
	r.Header = h
	helper := ContinueTrace(FromRequest(r), r.Header, true)
	got := SpanFrom(helper)
	if Operation(helper) != op || got.Trace != op || got.Parent != sent.ID {
		t.Fatalf("helper span %+v from %+v", got, sent)
	}
	want := " operation_id=" + op + " trace_id=" + op + " span_id=" + got.ID + " parent_span_id=" + sent.ID
	if LogSuffix(helper) != want {
		t.Fatalf("log suffix %q, want %q", LogSuffix(helper), want)
	}
	// No span, no traceparent; a span alone still sends it.
	h = http.Header{}
	SetHeader(WithOperation(context.Background(), op), h)
	if _, ok := h[TraceparentHeader]; ok || h.Get(OperationHeader) != op {
		t.Fatalf("traceparent without a span: %v", h)
	}
	h = http.Header{}
	SetHeader(StartSpan(context.Background(), ""), h)
	if h.Get(OperationHeader) != "" || h.Get(TraceparentHeader) == "" {
		t.Fatalf("span-only headers: %v", h)
	}
	if LogSuffix(StartSpan(context.Background(), op)) == "" || strings.Contains(LogSuffix(StartSpan(context.Background(), op)), "parent_span_id") {
		t.Fatal("root log suffix")
	}
}

func TestMiddlewareTraceTrustAndNoEcho(t *testing.T) {
	var b bytes.Buffer
	prior := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&b, nil)))
	defer slog.SetDefault(prior)
	trusted := false
	h := Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		Event(r.Context(), "inner")
	}), func(*http.Request) bool { return trusted }, nil)
	run := func() (map[string]any, http.Header) {
		b.Reset()
		r := httptest.NewRequest(http.MethodPost, "/", nil)
		r.Header.Set(TraceparentHeader, inHeader)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		var ev map[string]any
		if err := json.Unmarshal(b.Bytes(), &ev); err != nil {
			t.Fatal(err)
		}
		return ev, rec.Header()
	}
	ev, hdr := run()
	if ev["trace_id"] == inTrace || ev["parent_span_id"] != nil || !hex32.MatchString(ev["trace_id"].(string)) {
		t.Fatalf("untrusted caller set the trace: %v", ev)
	}
	trusted = true
	ev, hdr2 := run()
	if ev["trace_id"] != inTrace || ev["parent_span_id"] != inParent || !hex16.MatchString(ev["span_id"].(string)) {
		t.Fatalf("trusted caller not continued: %v", ev)
	}
	for _, hh := range []http.Header{hdr, hdr2} {
		if hh.Get(TraceparentHeader) != "" || len(hh) != 1 || hh.Get(RequestHeader) == "" {
			t.Fatalf("response headers changed: %v", hh)
		}
	}
}

// revS3FromRequest is FromRequest at REV_S3 (3cadf7d1), the only inbound
// correlation reader of REV_S3 helpers and control planes.
func revS3FromRequest(r *http.Request) context.Context {
	ctx := r.Context()
	if v := r.Header.Values(OperationHeader); len(v) == 1 && ValidOperation(v[0]) {
		ctx = WithOperation(ctx, v[0])
	}
	return ctx
}

// TestREVS3PeersInteroperate pins both directions of a mixed-version hop: a
// REV_S3 receiver (strict 4096-byte header limit of the REV_S3 helper)
// answers a new caller exactly as before and ignores traceparent, and a new
// receiver serves a REV_S3 caller that sends no traceparent unchanged.
func TestREVS3PeersInteroperate(t *testing.T) {
	serve := func(read func(*http.Request) context.Context) (*httptest.Server, *[]context.Context) {
		var seen []context.Context
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seen = append(seen, read(r))
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"ok":true}`)
		}))
		srv.Config.MaxHeaderBytes = 4096
		srv.Start()
		t.Cleanup(srv.Close)
		return srv, &seen
	}
	call := func(url string, ctx context.Context) (int, string, http.Header) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		SetHeader(ctx, req.Header)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, _ := io.ReadAll(res.Body)
		res.Header.Del("Date")
		return res.StatusCode, string(body), res.Header
	}
	oldServer, oldSeen := serve(revS3FromRequest)
	withTrace := StartSpan(WithOperation(context.Background(), op), op)
	without := WithOperation(context.Background(), op)
	s1, b1, h1 := call(oldServer.URL, withTrace)
	s2, b2, h2 := call(oldServer.URL, without)
	if s1 != s2 || b1 != b2 || len(h1) != len(h2) || s1 != http.StatusOK {
		t.Fatalf("REV_S3 receiver answered differently: %d %q %v / %d %q %v", s1, b1, h1, s2, b2, h2)
	}
	for _, ctx := range *oldSeen {
		if Operation(ctx) != op || SpanFrom(ctx) != (Span{}) {
			t.Fatalf("REV_S3 receiver correlation: %q %+v", Operation(ctx), SpanFrom(ctx))
		}
	}
	// New receiver, REV_S3 caller (operation header only).
	newServer, newSeen := serve(func(r *http.Request) context.Context { return ContinueTrace(FromRequest(r), r.Header, true) })
	if s, _, _ := call(newServer.URL, without); s != http.StatusOK {
		t.Fatalf("new receiver refused a REV_S3 caller: %d", s)
	}
	got := (*newSeen)[0]
	if s := SpanFrom(got); Operation(got) != op || !hex32.MatchString(s.Trace) || s.Parent != "" {
		t.Fatalf("new receiver correlation for a REV_S3 caller: %q %+v", Operation(got), s)
	}
}

// The middleware keeps its REV_S3 answer for a caller without traceparent.
func TestMiddlewareWithoutTraceparentUnchanged(t *testing.T) {
	var gotOp string
	h := Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotOp = Operation(r.Context())
		w.WriteHeader(http.StatusNoContent)
	}), func(*http.Request) bool { return true }, func(*http.Request, *Request, int, time.Duration) {})
	r := httptest.NewRequest(http.MethodPost, "/", nil)
	r.Header.Set(OperationHeader, op)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != http.StatusNoContent || gotOp != op || len(rec.Header()) != 1 {
		t.Fatalf("status %d op %q headers %v", rec.Code, gotOp, rec.Header())
	}
}

// One operation, end to end: the CP request that admits it (a tenant
// request, so it started its own trace), the node assignment that runs it,
// the helper call and the helper's records all log the operation ID as
// trace_id, and the span chain links node → helper.
func TestAdmissionToAssignmentShareTrace(t *testing.T) {
	var b bytes.Buffer
	prior := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&b, nil)))
	defer slog.SetDefault(prior)
	cp := Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		Annotate(r.Context(), Correlation{Operation: op, Machine: "m-1"}, "machine.start")
		w.WriteHeader(http.StatusAccepted)
	}), func(*http.Request) bool { return false }, func(r *http.Request, _ *Request, _ int, _ time.Duration) {
		Event(r.Context(), "api_request")
	})
	tenant := httptest.NewRequest(http.MethodPost, "/v1/projects/p/machines/m-1/start", nil)
	tenant.Header.Set(TraceparentHeader, inHeader) // ignored: untrusted
	cp.ServeHTTP(httptest.NewRecorder(), tenant)
	var admission map[string]any
	if err := json.Unmarshal(b.Bytes(), &admission); err != nil {
		t.Fatal(err)
	}
	if admission["trace_id"] != op || admission["operation_id"] != op || admission["parent_span_id"] != nil {
		t.Fatalf("admission event %v", admission)
	}
	// The node agent's assignment (commandContext) and its helper call.
	assignment := StartSpan(WithOperation(context.Background(), op), op)
	call := StartSpan(assignment, op)
	h := http.Header{}
	SetHeader(call, h)
	r := httptest.NewRequest(http.MethodPost, "/v1/linux-runtime/start", nil)
	r.Header = h
	helper := SpanFrom(ContinueTrace(FromRequest(r), r.Header, true))
	if SpanFrom(assignment).Trace != op || SpanFrom(call).Trace != op || helper.Trace != op || helper.Parent != SpanFrom(call).ID {
		t.Fatalf("assignment %+v call %+v helper %+v", SpanFrom(assignment), SpanFrom(call), helper)
	}
	// A request that did not admit an operation keeps its random trace, and a
	// continued trace is never re-rooted.
	b.Reset()
	noop := Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), func(*http.Request) bool { return true }, func(r *http.Request, _ *Request, _ int, _ time.Duration) {
		Event(r.Context(), "api_request")
	})
	noop.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	var plain map[string]any
	if err := json.Unmarshal(b.Bytes(), &plain); err != nil || plain["trace_id"] == op {
		t.Fatalf("plain request %v %v", plain, err)
	}
	b.Reset()
	cpTrusted := Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		Annotate(r.Context(), Correlation{Operation: op}, "checkpoint.report")
	}), func(*http.Request) bool { return true }, func(r *http.Request, _ *Request, _ int, _ time.Duration) {
		Event(r.Context(), "api_request")
	})
	node := httptest.NewRequest(http.MethodPost, "/v1/nodes/x", nil)
	node.Header.Set(TraceparentHeader, inHeader)
	cpTrusted.ServeHTTP(httptest.NewRecorder(), node)
	var cont map[string]any
	if err := json.Unmarshal(b.Bytes(), &cont); err != nil || cont["trace_id"] != inTrace || cont["parent_span_id"] != inParent {
		t.Fatalf("continued trace re-rooted: %v %v", cont, err)
	}
}

// An untrusted caller cannot choose the trace_id of its own api_request event
// through OperationHeader: a handler that admits an operation type without
// naming an operation (the checkpoint routes) must not re-root the request's
// trace on the inbound header (OPS-04 trust boundary).
func TestAdmittedTraceIgnoresInboundOperationHeader(t *testing.T) {
	var b bytes.Buffer
	prior := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&b, nil)))
	defer slog.SetDefault(prior)
	cp := Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		Annotate(r.Context(), Correlation{Machine: "m-1", Node: "node-a"}, "checkpoint.create")
		w.WriteHeader(http.StatusAccepted)
	}), func(*http.Request) bool { return false }, func(r *http.Request, _ *Request, _ int, _ time.Duration) {
		Event(r.Context(), "api_request")
	})
	tenant := httptest.NewRequest(http.MethodPost, "/v1/projects/p/machines/m-1/checkpoints", nil)
	tenant.Header.Set(OperationHeader, op)
	cp.ServeHTTP(httptest.NewRecorder(), tenant)
	var ev map[string]any
	if err := json.Unmarshal(b.Bytes(), &ev); err != nil {
		t.Fatal(err)
	}
	if ev["trace_id"] == op || ev["trace_id"] == nil {
		t.Fatalf("tenant-chosen operation header became the trace: %v", ev)
	}
	if _, ok := ev["operation_id"]; ok || strings.Contains(b.String(), op) {
		t.Fatalf("tenant-chosen operation header reached a log field: %s", b.String())
	}
}

// Only a trusted caller's inbound OperationHeader reaches the request context
// and its log events; for an untrusted (or nil-trust) caller, operation_id is
// only what a handler records, in events, LogSuffix and the holder alike.
func TestMiddlewareAcceptsOperationHeaderOnlyFromTrustedCaller(t *testing.T) {
	var b bytes.Buffer
	prior := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&b, nil)))
	defer slog.SetDefault(prior)
	const recorded = "fedcba9876543210fedcba9876543210"
	for _, tc := range []struct {
		name   string
		trust  func(*http.Request) bool
		accept bool
		admit  bool
	}{
		{"nil trust", nil, false, false},
		{"untrusted", func(*http.Request) bool { return false }, false, false},
		{"untrusted, handler records an operation", func(*http.Request) bool { return false }, false, true},
		{"trusted", func(*http.Request) bool { return true }, true, false},
	} {
		b.Reset()
		var ctxOp, suffix string
		var held Correlation
		h := Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctxOp, suffix = Operation(r.Context()), LogSuffix(r.Context())
			if tc.admit {
				Annotate(r.Context(), Correlation{Operation: recorded}, "machine.start")
			}
			Event(r.Context(), "inner")
			w.WriteHeader(http.StatusConflict)
		}), tc.trust, func(r *http.Request, req *Request, _ int, _ time.Duration) {
			held, _ = req.Snapshot()
			Event(r.Context(), "api_request")
		})
		r := httptest.NewRequest(http.MethodPost, "/", nil)
		r.Header.Set(OperationHeader, op)
		h.ServeHTTP(httptest.NewRecorder(), r)
		if got := strings.Contains(b.String(), op); got != tc.accept || (ctxOp == op) != tc.accept || (held.Operation == op) != tc.accept || strings.Contains(suffix, op) != tc.accept {
			t.Fatalf("%s: ctx %q suffix %q holder %q logs %s", tc.name, ctxOp, suffix, held.Operation, b.String())
		}
		for _, line := range strings.Split(strings.TrimSpace(b.String()), "\n") {
			var ev map[string]any
			if err := json.Unmarshal([]byte(line), &ev); err != nil {
				t.Fatal(err)
			}
			want := ""
			switch {
			case tc.accept:
				want = op
			case tc.admit:
				want = recorded
			}
			if got, _ := ev["operation_id"].(string); got != want {
				t.Fatalf("%s: %s operation_id %q, want %q", tc.name, ev["msg"], got, want)
			}
		}
	}
}

// FuzzParseTraceparent checks that the parser never panics and accepts only
// exact, canonical version-00 values with non-zero lowercase-hex IDs.
func FuzzParseTraceparent(f *testing.F) {
	for _, s := range []string{inHeader, "", "00-" + zeroTrace + "-" + inParent + "-01", "ff-" + inTrace + "-" + inParent + "-01", strings.ToUpper(inHeader), inHeader + "-x", "00-" + inTrace + "-" + inParent + "-0\n"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, v string) {
		trace, parent, ok := ParseTraceparent(v)
		if !ok {
			if trace != "" || parent != "" {
				t.Fatalf("refused %q but returned %q %q", v, trace, parent)
			}
			return
		}
		if len(v) != 55 || v != "00-"+trace+"-"+parent+v[52:] || !validTrace(trace) || !validSpan(parent) || !opaqueSpan.MatchString(v[53:]+"00000000000000") {
			t.Fatalf("accepted non-canonical %q -> %q %q", v, trace, parent)
		}
	})
}

// Even a trusted caller's inbound OperationHeader cannot relabel an operation
// a handler recorded: once Annotate names one, every later event logs it, with
// the holder's machine and node, and the header is not logged (SEC-70). Before
// a handler records one, the trusted header is still logged.
func TestHandlerRecordedOperationWinsOverTrustedHeader(t *testing.T) {
	var b bytes.Buffer
	prior := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&b, nil)))
	defer slog.SetDefault(prior)
	const recorded = "fedcba9876543210fedcba9876543210"
	h := Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		Event(r.Context(), "before")
		Annotate(r.Context(), Correlation{Operation: recorded, Machine: "m-1", Node: "node-a"}, "exec_job.report")
		Event(r.Context(), "after")
		w.WriteHeader(http.StatusOK)
	}), func(*http.Request) bool { return true }, func(r *http.Request, _ *Request, _ int, _ time.Duration) {
		Event(r.Context(), "api_request")
	})
	r := httptest.NewRequest(http.MethodPost, "/v1/nodes/exec-jobs/report", nil)
	r.Header.Set(OperationHeader, op)
	h.ServeHTTP(httptest.NewRecorder(), r)
	lines := strings.Split(strings.TrimSpace(b.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("want 3 events: %s", b.String())
	}
	for i, line := range lines {
		var ev map[string]any
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			if ev["operation_id"] != op {
				t.Fatalf("trusted header not logged before admission: %v", ev)
			}
			continue
		}
		if ev["operation_id"] != recorded || ev["machine_id"] != "m-1" || ev["node_id"] != "node-a" {
			t.Fatalf("%v: header relabeled the recorded operation: %v", ev["msg"], ev)
		}
	}
}
