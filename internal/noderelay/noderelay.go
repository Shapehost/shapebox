// Package noderelay holds the control-plane contract shared by the node relay
// brokers (terminal, desktop, file stream and preview) for connection
// replacement: make-before-break draining and the typed reconnecting failure.
package noderelay

import (
	"errors"
	"fmt"
	"net/http"
	"time"
)

// ErrReconnecting reports that the node relay connection selected for a
// request ended before the response arrived. The broker fails such waiters as
// soon as the connection ends instead of holding them to their deadline. New
// requests are routed to the replacement connection once it registers. Only
// callers that know the request is idempotent may retry it.
var ErrReconnecting = errors.New("node relay reconnecting")

// Code is the HTTP error code for ErrReconnecting. Its status is 503 and it
// carries Retry-After: RetryAfterSeconds.
const Code = "node_relay_reconnecting"

// RetryAfterSeconds is the advertised client backoff. A node redials a lost
// relay after one second.
const RetryAfterSeconds = "1"

// DrainBound is the control plane's upper bound for a replaced relay
// connection to finish requests and streams it already carries. It is below
// the five-minute certificate rotation overlap, so a draining connection never
// outlives its certificate's acceptance; the periodic identity check still
// closes it at once when the node acknowledges the rotation, is revoked, or
// the overlap ends.
const DrainBound = 3 * time.Minute

// MaxDraining bounds replaced connections kept per node and relay. A further
// replacement closes the oldest draining connection immediately.
const MaxDraining = 2

// ReconnectWindow is how long after a node's current connection ended without
// a replacement the brokers keep answering ErrReconnecting instead of "no
// connection". The node redials one second after a lost relay, so an
// idempotent client retry after RetryAfterSeconds lands on the redialed
// connection or gets this typed answer again.
const ReconnectWindow = 10 * time.Second

// Lost records nodes whose current connection ended without a replacement.
// The zero value is ready; callers serialize access.
type Lost map[string]time.Time

// Mark records that node lost its current connection.
func (l Lost) Mark(node string) {
	now := time.Now()
	for n, at := range l {
		if now.Sub(at) >= ReconnectWindow {
			delete(l, n)
		}
	}
	l[node] = now
}

// Recent reports whether node lost its connection within ReconnectWindow.
func (l Lost) Recent(node string) bool {
	at, ok := l[node]
	return ok && time.Since(at) < ReconnectWindow
}

// WriteReconnecting answers a request whose relay connection ended.
func WriteReconnecting(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Retry-After", RetryAfterSeconds)
	w.WriteHeader(http.StatusServiceUnavailable)
	w.Write([]byte(`{"error":"` + Code + `"}` + "\n"))
}

// ErrAnswerTimeout reports that a caller still waiting for the node's answer
// reached the broker's per-call bound (callBound in each relay package) while
// the node's relay connection stayed live. Only that call fails: its request
// is abandoned like a cancelled caller's (its late answer is validated and
// dropped) and the connection keeps serving every other request and stream of
// the node. A call's bound counts from when the call started, but the node
// reads requests in order and runs only a few at a time, so on a slow but live
// node a request can wait behind others; that alone must not end the node's
// other streams. The connection itself ends only by each broker's liveness
// rule (answerBound on the oldest unanswered request, counted from when it
// became the oldest), by an invalid answer, or by its identity check. Only
// callers that know the request is idempotent may retry it.
var ErrAnswerTimeout = errors.New("node relay answer timeout")

// ErrAnswerBacklog is an ErrAnswerTimeout refused before sending: the node's
// relay connection already carries as many unanswered requests (callers still
// waiting plus abandoned calls whose answer has not arrived) as its broker
// remembers. The request is never written, so repeating it is always safe; it
// is answered like ErrAnswerTimeout. Refusing new work keeps every unanswered
// request remembered, so a late answer never ends the connection as unknown;
// a node that stops answering is still reconnected by the liveness rule.
var ErrAnswerBacklog = fmt.Errorf("%w: too many unanswered requests", ErrAnswerTimeout)

// TimeoutCode is the HTTP error code for ErrAnswerTimeout. Its status is 503
// and it carries Retry-After: TimeoutRetryAfterSeconds.
const TimeoutCode = "node_relay_timeout"

// TimeoutRetryAfterSeconds is the advertised client backoff after
// ErrAnswerTimeout: the node is live but busy, so the retry waits a little
// longer than a reconnect's.
const TimeoutRetryAfterSeconds = "2"

// WriteTimeout answers a request whose node call reached its bound while the
// node's relay connection stayed live.
func WriteTimeout(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Retry-After", TimeoutRetryAfterSeconds)
	w.WriteHeader(http.StatusServiceUnavailable)
	w.Write([]byte(`{"error":"` + TimeoutCode + `"}` + "\n"))
}

// Transient reports whether e is a typed relay failure an idempotent request
// may retry: the connection is being replaced (ErrReconnecting) or the node
// did not answer this call in time on a live connection (ErrAnswerTimeout).
func Transient(e error) bool {
	return errors.Is(e, ErrReconnecting) || errors.Is(e, ErrAnswerTimeout)
}

// WriteTransient answers a Transient failure with its typed 503.
func WriteTransient(w http.ResponseWriter, e error) {
	if errors.Is(e, ErrAnswerTimeout) {
		WriteTimeout(w)
		return
	}
	WriteReconnecting(w)
}

// RefusalsHeader is set on the control plane's 101 response to a desktop or
// file-stream relay control connection. Its value RefusalCapacity announces
// that the control plane accepts Response.Refusal = RefusalCapacity on a
// refused open. A node sends the field only on a connection whose upgrade
// carried the header: older control planes decode responses with unknown
// fields disallowed and would drop the whole relay connection. An absent
// header (older control plane, or a proxy that strips it) leaves the refusal
// untyped (ok:false only), as before.
const RefusalsHeader = "Agents-Cloud-Relay-Refusals"

// RefusalCapacity is the only typed open refusal: the node refused the stream
// because its project already holds its share of the relay connection's
// streams (node agent relay_project_percent). It depends only on the stream's
// own project, never on other projects' streams; every other refusal (global
// bound, duplicate stream, helper or data failure) stays untyped.
const RefusalCapacity = "capacity"
