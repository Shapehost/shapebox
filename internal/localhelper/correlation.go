package localhelper

import (
	"context"
	"net/http"

	"github.com/ccycv/agents-cloud/internal/telemetry"
)

// helperRequestContext returns the correlation context of one helper
// request: a valid operation header and the request's span. The listener
// admits only the node agent's UID (credentialListener), so an inbound
// traceparent comes from an authenticated agents-cloud caller and is
// continued when well formed; a caller that sends none (a REV_S3 node agent)
// gets a fresh root span and an otherwise unchanged request. Nothing here is
// written to a response.
func helperRequestContext(r *http.Request) context.Context {
	return telemetry.ContinueTrace(telemetry.FromRequest(r), r.Header, true)
}
