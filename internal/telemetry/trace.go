package telemetry

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"regexp"
)

// TraceparentHeader is the optional W3C Trace Context header (version 00)
// carried on CP, node and helper hops next to OperationHeader. It is the
// tracing minimum (OPS-04): every hop logs trace_id, its own span_id and the
// caller's parent_span_id, so one call tree can be rebuilt from logs without
// a tracing backend. Nothing records or exports spans, so the flags this
// package sends are always 00 (not sampled).
//
// A receiver that does not know the header (REV_S3 helpers and control
// planes) ignores it; a receiver that knows it continues the trace only when
// the caller is an authenticated agents-cloud component and the value is
// exactly one well-formed version-00 header, and otherwise starts a new trace.
// The value is never echoed in a response.
const TraceparentHeader = "traceparent"

// traceparentBytes is the exact length of a version-00 traceparent.
const traceparentBytes = 55

const (
	zeroTrace = "00000000000000000000000000000000"
	zeroSpan  = "0000000000000000"
)

var (
	traceparent = regexp.MustCompile(`^00-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$`)
	opaqueSpan  = regexp.MustCompile(`^[0-9a-f]{16}$`)
)

// Span is the trace position of the current unit of work. All fields are
// lowercase hex: Trace 32 digits, ID and Parent 16 digits; Parent is empty
// for a root span.
type Span struct {
	Trace  string
	ID     string
	Parent string
}

func validTrace(s string) bool { return ValidOperation(s) && s != zeroTrace }

func validSpan(s string) bool { return opaqueSpan.MatchString(s) && s != zeroSpan }

func (s Span) valid() bool {
	return validTrace(s.Trace) && validSpan(s.ID) && (s.Parent == "" || validSpan(s.Parent))
}

// ParseTraceparent validates one traceparent value: exactly 55 bytes, version
// 00, lowercase hex, and a trace ID and parent span ID that are not all
// zeros. Anything else, including a later version, is refused.
func ParseTraceparent(v string) (trace, parent string, ok bool) {
	if len(v) != traceparentBytes {
		return "", "", false
	}
	m := traceparent.FindStringSubmatch(v)
	if m == nil || !validTrace(m[1]) || !validSpan(m[2]) {
		return "", "", false
	}
	return m[1], m[2], true
}

func randomHex(n int, zero string) string {
	b := make([]byte, n)
	for {
		_, _ = rand.Read(b)
		if s := hex.EncodeToString(b); s != zero {
			return s
		}
	}
}

func newTraceID() string { return randomHex(16, zeroTrace) }

func newSpanID() string { return randomHex(8, zeroSpan) }

type spanKey struct{}

// SpanFrom returns the span carried by ctx (zero when absent).
func SpanFrom(ctx context.Context) Span {
	if ctx == nil {
		return Span{}
	}
	s, _ := ctx.Value(spanKey{}).(Span)
	return s
}

func withSpan(ctx context.Context, s Span) context.Context {
	if !s.valid() {
		return ctx
	}
	return context.WithValue(ctx, spanKey{}, s)
}

// StartSpan returns ctx carrying a new span: a child of the span already in
// ctx, or else a root span. A root span's trace ID is root when root is a
// valid opaque 32-hex ID (an operation ID, so the node and helper records of
// one assignment share the operation's ID as their trace ID), and random
// otherwise.
func StartSpan(ctx context.Context, root string) context.Context {
	if parent := SpanFrom(ctx); parent.valid() {
		return withSpan(ctx, Span{Trace: parent.Trace, ID: newSpanID(), Parent: parent.ID})
	}
	if !validTrace(root) {
		root = newTraceID()
	}
	return withSpan(ctx, Span{Trace: root, ID: newSpanID()})
}

// ContinueTrace returns ctx carrying the server span of one inbound request.
// When trusted (the caller is an authenticated agents-cloud component) and h
// carries exactly one valid traceparent, the span continues that trace as a
// child of the caller's span; otherwise it is a new root span and the header
// is ignored. Callers must pass trusted=false for any request a tenant,
// browser or guest can send.
func ContinueTrace(ctx context.Context, h http.Header, trusted bool) context.Context {
	if trusted {
		if v := h.Values(TraceparentHeader); len(v) == 1 {
			if trace, parent, ok := ParseTraceparent(v[0]); ok {
				return withSpan(ctx, Span{Trace: trace, ID: newSpanID(), Parent: parent})
			}
		}
	}
	return withSpan(ctx, Span{Trace: newTraceID(), ID: newSpanID()})
}

// admittedTrace returns ctx with its span re-rooted on the operation a
// handler admitted (Annotate with an operation type), when the request
// started its own root trace. The node agent's assignment span takes the same
// operation ID as its trace ID, so the admission event and every node and
// helper record of the operation share one trace_id. A trace continued from
// an authenticated caller is kept: it already names the caller's trace.
func admittedTrace(ctx context.Context, r *Request) context.Context {
	s := SpanFrom(ctx)
	if r == nil || !s.valid() || s.Parent != "" {
		return ctx
	}
	_, opType := r.snapshot()
	r.mu.Lock()
	op := r.admitted
	r.mu.Unlock()
	if opType == "" || !validTrace(op) || op == s.Trace {
		return ctx
	}
	return withSpan(ctx, Span{Trace: op, ID: s.ID})
}

func (s Span) traceparent() string { return "00-" + s.Trace + "-" + s.ID + "-00" }
