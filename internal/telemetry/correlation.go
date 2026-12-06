// Package telemetry carries bounded log correlation (operation, machine, node
// and generation) through request contexts and across the CP → node → helper
// HTTP hops. Only opaque identifiers are carried: never project or user IDs,
// paths, payloads, tickets or credentials.
//
// The operation ID (OperationHeader, opaque 32-hex only) and the optional W3C
// traceparent (trace.go, authenticated agents-cloud callers only) cross process
// boundaries. Anything else is ignored, never echoed.
package telemetry

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"net/http"
	"regexp"
	"sync"
)

// OperationHeader propagates the operation ID across CP, node and helper hops.
const OperationHeader = "X-Agents-Cloud-Operation"

// RequestHeader carries a control-plane request correlation ID in responses.
const RequestHeader = "X-Agents-Cloud-Request"

var (
	opaqueOperation = regexp.MustCompile(`^[0-9a-f]{32}$`)
	opaqueToken     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`)
)

// Correlation is the set of opaque identifiers attached to log events.
// Empty fields are omitted from events.
type Correlation struct {
	Operation  string
	Machine    string
	Node       string
	Generation int64
}

// ValidOperation reports whether id is an opaque 32-hex operation ID.
func ValidOperation(id string) bool { return opaqueOperation.MatchString(id) }

func (c Correlation) sanitized() Correlation {
	if !ValidOperation(c.Operation) {
		c.Operation = ""
	}
	if !opaqueToken.MatchString(c.Machine) {
		c.Machine = ""
	}
	if !opaqueToken.MatchString(c.Node) {
		c.Node = ""
	}
	if c.Generation < 0 {
		c.Generation = 0
	}
	return c
}

type correlationKey struct{}

// With returns ctx carrying c merged over any correlation already present.
// Invalid identifiers are dropped rather than stored.
func With(ctx context.Context, c Correlation) context.Context {
	c = c.sanitized()
	prior := From(ctx)
	if c.Operation == "" {
		c.Operation = prior.Operation
	}
	if c.Machine == "" {
		c.Machine = prior.Machine
	}
	if c.Node == "" {
		c.Node = prior.Node
	}
	if c.Generation == 0 {
		c.Generation = prior.Generation
	}
	if c == prior {
		return ctx
	}
	ctx = context.WithValue(ctx, correlationKey{}, c)
	if r := requestFrom(ctx); r != nil {
		r.annotate(c, "")
	}
	return ctx
}

// WithOperation is With for an operation ID alone.
func WithOperation(ctx context.Context, id string) context.Context {
	return With(ctx, Correlation{Operation: id})
}

// From returns the correlation carried by ctx (zero when absent).
func From(ctx context.Context) Correlation {
	if ctx == nil {
		return Correlation{}
	}
	c, _ := ctx.Value(correlationKey{}).(Correlation)
	return c
}

// Operation returns the operation ID carried by ctx, if any.
func Operation(ctx context.Context) string { return From(ctx).Operation }

// Attrs returns the correlation (and request ID, when present) as slog
// key/value pairs.
func Attrs(ctx context.Context) []any {
	c := From(ctx)
	var out []any
	if r := requestFrom(ctx); r != nil {
		out = append(out, "request_id", r.id)
		rc, _ := r.snapshot()
		r.mu.Lock()
		admitted := r.admitted
		r.mu.Unlock()
		// The operation a handler recorded (Annotate) is the server's own
		// record and always wins: even a trusted caller's inbound
		// OperationHeader cannot relabel it (SEC-70).
		if c.Operation == "" || admitted != "" {
			c = rc
			if admitted != "" {
				c.Operation = admitted
			}
		}
	}
	if c.Operation != "" {
		out = append(out, "operation_id", c.Operation)
	}
	if c.Machine != "" {
		out = append(out, "machine_id", c.Machine)
	}
	if c.Node != "" {
		out = append(out, "node_id", c.Node)
	}
	if c.Generation > 0 {
		out = append(out, "generation", c.Generation)
	}
	if s := SpanFrom(ctx); s.valid() {
		out = append(out, "trace_id", s.Trace, "span_id", s.ID)
		if s.Parent != "" {
			out = append(out, "parent_span_id", s.Parent)
		}
	}
	return out
}

// Event logs one structured event with the context's correlation attached.
// Callers must only pass bounded, non-secret attributes.
func Event(ctx context.Context, msg string, attrs ...any) {
	slog.InfoContext(ctx, msg, append(Attrs(ctx), attrs...)...)
}

// SetHeader copies the context's operation ID and, when ctx carries a span,
// its traceparent onto an outgoing request.
func SetHeader(ctx context.Context, h http.Header) {
	if id := Operation(ctx); id != "" {
		h.Set(OperationHeader, id)
	}
	if s := SpanFrom(ctx); s.valid() {
		h.Set(TraceparentHeader, s.traceparent())
	}
}

// FromRequest returns r's context carrying a valid inbound operation header.
// Call it only for an authenticated agents-cloud caller (Middleware's
// trustCaller, the helper's UID-checked socket): any other caller would choose
// the operation_id of its own log events.
func FromRequest(r *http.Request) context.Context {
	ctx := r.Context()
	if v := r.Header.Values(OperationHeader); len(v) == 1 && ValidOperation(v[0]) {
		ctx = WithOperation(ctx, v[0])
	}
	return ctx
}

// Request is a mutable per-request annotation holder installed by a server
// middleware. Handlers deep in the stack annotate it with the operation they
// admitted so the middleware can log one correlated event per request.
type Request struct {
	id     string
	mu     sync.Mutex
	c      Correlation
	opType string
	// admitted is the operation a handler named through Annotate; unlike
	// c.Operation it never comes from the inbound OperationHeader, so it is
	// the only operation a request's trace may be re-rooted on.
	admitted string
}

type requestKey struct{}

// NewRequest installs a fresh annotation holder with a random request ID.
func NewRequest(ctx context.Context) (context.Context, *Request) {
	var b [8]byte
	_, _ = rand.Read(b[:])
	r := &Request{id: hex.EncodeToString(b[:])}
	return context.WithValue(ctx, requestKey{}, r), r
}

func requestFrom(ctx context.Context) *Request {
	if ctx == nil {
		return nil
	}
	r, _ := ctx.Value(requestKey{}).(*Request)
	return r
}

// ID returns the request correlation ID.
func (r *Request) ID() string { return r.id }

func (r *Request) annotate(c Correlation, opType string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c = c.sanitized()
	if c.Operation != "" {
		r.c.Operation = c.Operation
	}
	if c.Machine != "" {
		r.c.Machine = c.Machine
	}
	if c.Node != "" {
		r.c.Node = c.Node
	}
	if c.Generation > 0 {
		r.c.Generation = c.Generation
	}
	if opType != "" {
		r.opType = opType
	}
}

func (r *Request) snapshot() (Correlation, string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.c, r.opType
}

// Snapshot returns the annotations recorded so far.
func (r *Request) Snapshot() (Correlation, string) { return r.snapshot() }

// Annotate records an admitted operation on the request holder in ctx, if
// any. opType must be a bounded action name (for example "machine.start").
func Annotate(ctx context.Context, c Correlation, opType string) {
	if r := requestFrom(ctx); r != nil {
		r.annotate(c, opType)
		if c = c.sanitized(); c.Operation != "" {
			r.mu.Lock()
			r.admitted = c.Operation
			r.mu.Unlock()
		}
	}
}

// LogSuffix renders the context's operation ID and span for plain-text log
// lines, as " operation_id=<32 hex> trace_id=<32 hex> span_id=<16 hex>
// parent_span_id=<16 hex>", omitting what is absent ("" when nothing is).
// Every value is validated hex, so it cannot inject log structure.
func LogSuffix(ctx context.Context) string {
	out := ""
	if id := Operation(ctx); id != "" {
		out = " operation_id=" + id
	}
	if s := SpanFrom(ctx); s.valid() {
		out += " trace_id=" + s.Trace + " span_id=" + s.ID
		if s.Parent != "" {
			out += " parent_span_id=" + s.Parent
		}
	}
	return out
}

// RequestID returns the request correlation ID carried by ctx (the
// RequestHeader value), or "" outside a request.
func RequestID(ctx context.Context) string {
	if r := requestFrom(ctx); r != nil {
		return r.id
	}
	return ""
}
