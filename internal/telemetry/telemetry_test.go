package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const op = "0123456789abcdef0123456789abcdef"

func TestWithMergesAndDropsInvalidIdentifiers(t *testing.T) {
	ctx := With(context.Background(), Correlation{Operation: op, Machine: "m-1", Generation: 4})
	ctx = With(ctx, Correlation{Node: "node.a:1", Machine: "bad machine\n", Operation: "NOT-HEX"})
	c := From(ctx)
	if c.Operation != op || c.Machine != "m-1" || c.Node != "node.a:1" || c.Generation != 4 {
		t.Fatalf("unexpected merge: %+v", c)
	}
	if From(With(context.Background(), Correlation{Generation: -1})) != (Correlation{}) {
		t.Fatal("negative generation kept")
	}
	if LogSuffix(ctx) != " operation_id="+op || LogSuffix(context.Background()) != "" {
		t.Fatal("log suffix")
	}
}

func TestHeaderRoundTripAcceptsOnlyOpaqueOperation(t *testing.T) {
	h := http.Header{}
	SetHeader(WithOperation(context.Background(), op), h)
	r := httptest.NewRequest(http.MethodPost, "/", nil)
	r.Header = h
	if Operation(FromRequest(r)) != op {
		t.Fatal("operation header not accepted")
	}
	for _, bad := range [][]string{{"x"}, {op, op}, {strings.ToUpper(op)}, {op + "\r\nX: y"}} {
		r := httptest.NewRequest(http.MethodPost, "/", nil)
		r.Header[OperationHeader] = bad
		if Operation(FromRequest(r)) != "" {
			t.Fatalf("accepted %q", bad)
		}
	}
	h = http.Header{}
	SetHeader(context.Background(), h)
	if len(h) != 0 {
		t.Fatal("header set without operation")
	}
}

func TestEventAndMiddlewareAnnotations(t *testing.T) {
	var b bytes.Buffer
	prior := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&b, nil)))
	defer slog.SetDefault(prior)
	var gotStatus int
	var gotType string
	var gotCorr Correlation
	h := Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		Annotate(r.Context(), Correlation{Operation: op, Machine: "m"}, "machine.create")
		Event(r.Context(), "inner", "k", "v")
		w.WriteHeader(http.StatusAccepted)
	}), nil, func(r *http.Request, req *Request, status int, _ time.Duration) {
		gotStatus = status
		gotCorr, gotType = req.Snapshot()
	})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/", nil))
	if gotStatus != 202 || gotType != "machine.create" || gotCorr.Operation != op || gotCorr.Machine != "m" {
		t.Fatalf("status=%d type=%q corr=%+v", gotStatus, gotType, gotCorr)
	}
	var ev map[string]any
	if err := json.Unmarshal(b.Bytes(), &ev); err != nil {
		t.Fatal(err)
	}
	if ev["msg"] != "inner" || ev["operation_id"] != op || ev["request_id"] != rec.Header().Get(RequestHeader) || ev["k"] != "v" {
		t.Fatalf("event %v", ev)
	}
	// Annotate outside a middleware is a no-op.
	Annotate(context.Background(), Correlation{Operation: op}, "x")
}

func TestMiddlewareKeepsHijackAndFlush(t *testing.T) {
	flushed := false
	h := Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := http.NewResponseController(w).Flush(); err == nil {
			flushed = true
		}
	}), nil, nil)
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	if !flushed {
		t.Fatal("flush not reachable through middleware")
	}
}

func TestConfigureLogging(t *testing.T) {
	prior := slog.Default()
	defer slog.SetDefault(prior)
	if err := configureLogging("", "x", &bytes.Buffer{}); err != nil || slog.Default() != prior {
		t.Fatal("default format must leave logging untouched")
	}
	if configureLogging("yaml", "x", &bytes.Buffer{}) == nil {
		t.Fatal("unknown format accepted")
	}
	var b bytes.Buffer
	if err := configureLogging("json", "node-agent", &b); err != nil {
		t.Fatal(err)
	}
	Event(WithOperation(context.Background(), op), "e")
	if !strings.Contains(b.String(), `"component":"node-agent"`) || !strings.Contains(b.String(), `"operation_id":"`+op+`"`) {
		t.Fatalf("json log: %s", b.String())
	}
}
