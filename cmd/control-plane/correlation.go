package main

import (
	"net/http"
	"time"

	"github.com/shapehost/shapebox/internal/telemetry"
)

// correlate installs per-request log correlation. It logs one structured
// "api_request" event when a handler admitted an operation, when a node call
// carrying an operation header was refused, or on any server error. Events
// carry only bounded values: route class, method, status, duration and opaque
// identifiers — never paths, query strings, bodies or credentials.
func correlate(next http.Handler) http.Handler {
	return telemetry.Middleware(next, nodeAuthenticated, func(r *http.Request, req *telemetry.Request, status int, d time.Duration) {
		c, opType := req.Snapshot()
		if !(opType != "" || status >= 500 || (c.Operation != "" && status >= 400)) {
			return
		}
		attrs := []any{"route_class", routeClass(r), "method", boundedMethod(r.Method), "status", status, "duration_ms", d.Milliseconds()}
		if opType != "" {
			attrs = append(attrs, "operation_type", opType)
		}
		telemetry.Event(r.Context(), "api_request", attrs...)
	})
}

// nodeAuthenticated reports whether r presented a client certificate that
// verified against a node CA in the server's ClientCAs (the active node CA
// and, with OPS-05 K2, a verify-only one; nodepki.TrustSet). Only such a
// request, from a node agent, may continue an inbound traceparent or carry
// an inbound operation header into its log events; browser, tenant and
// enrollment requests always start a new trace and log only the operation a
// handler records (OPS-04).
func nodeAuthenticated(r *http.Request) bool {
	return r.TLS != nil && len(r.TLS.VerifiedChains) > 0
}

func boundedMethod(m string) string {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
		return m
	}
	return "other"
}
