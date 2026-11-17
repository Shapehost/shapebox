package main

import (
	"net/http"
	"time"

	"github.com/ccycv/agents-cloud/internal/telemetry"
)

// correlate installs per-request log correlation. It logs one structured
// "api_request" event when a handler admitted an operation, when a node call
// carrying an operation header was refused, or on any server error. Events
// carry only bounded values: route class, method, status, duration and opaque
// identifiers — never paths, query strings, bodies or credentials.
func correlate(next http.Handler) http.Handler {
	return telemetry.Middleware(next, func(r *http.Request, req *telemetry.Request, status int, d time.Duration) {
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

func boundedMethod(m string) string {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
		return m
	}
	return "other"
}
