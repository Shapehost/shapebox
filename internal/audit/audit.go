// Package audit records security-relevant actions as an append-only, hash
// chained event log (SEC-07, docs/design/audit-log.md).
//
// Every event is written in the same transaction as the action it records,
// through RecordAndCommit, which appends the events under the chain head lock
// and then commits. If the action rolls back, its events roll back; if an
// event cannot be written, the action does not commit.
//
// The CLI verifier is hash-only. VerifyCheckpoints additionally compares
// independently retained, signed checkpoints in the initial epoch. No
// production checkpoint writer, MAC or anchor exporter is installed. A
// rewrite beyond the last independently verified checkpoint can pass.
package audit

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/shapehost/shapebox/internal/telemetry"
)

// Schema is the event schema version this package writes and verifies.
const Schema = 1

// Domain separates audit row hashes from every other SHA-256 in the product.
const Domain = "agents-cloud/audit/v1\x00"

// ActorKind is who acted (design §2.1).
type ActorKind string

const (
	ActorUser        ActorKind = "user"
	ActorNode        ActorKind = "node"
	ActorOperatorCLI ActorKind = "operator_cli"
	ActorSystem      ActorKind = "system"
	ActorAnonymous   ActorKind = "anonymous"
)

// AuthnMethod is how the actor authenticated.
type AuthnMethod string

const (
	AuthnPassword  AuthnMethod = "password"
	AuthnOIDC      AuthnMethod = "oidc"
	AuthnBootstrap AuthnMethod = "bootstrap"
	AuthnSession   AuthnMethod = "session"
	AuthnNodeMTLS  AuthnMethod = "node_mtls"
	AuthnTicket    AuthnMethod = "ticket"
	AuthnLocalCLI  AuthnMethod = "local_cli"
	AuthnAPIKey    AuthnMethod = "api_key"
	AuthnNone      AuthnMethod = "none"
)

// Outcome is the result the event records.
type Outcome string

const (
	OutcomeSucceeded Outcome = "succeeded"
	OutcomeRefused   Outcome = "refused"
	OutcomeFailed    Outcome = "failed"
	OutcomeAccepted  Outcome = "accepted"
)

var (
	// ErrInvalidEvent is an event the registry or the encoder refuses: an
	// unknown action, a wrong target or a details key that is not declared.
	ErrInvalidEvent = errors.New("audit: invalid event")
	// ErrIsolation is a transaction that is not READ COMMITTED (design §4.1).
	ErrIsolation = errors.New("audit: transaction must be READ COMMITTED")
	// ErrHeadHeld is a second head acquisition in one transaction.
	ErrHeadHeld = errors.New("audit: chain head already acquired in this transaction")
	// ErrHeadChanged means a reviewed audit prefix no longer ends at the locked head.
	ErrHeadChanged = errors.New("audit: reviewed head changed")
	// ErrHeadBusy is the chain head lock timing out. It is retryable; the
	// action's transaction is rolled back (fail closed, design §4.1 and Q11).
	ErrHeadBusy = errors.New("audit: chain head busy")
	// ErrCommitWindow rolls back an action if the event timestamp or final
	// database observation falls outside the validity window.
	ErrCommitWindow = errors.New("audit: outside action validity window")
)

// Event is one audited action. TargetKind is fixed by the action's registry
// entry. Empty request fields are filled from the context (WithRequest and
// the telemetry request ID).
type Event struct {
	ActorKind           ActorKind
	ActorID             string
	AuthnMethod         AuthnMethod
	AuthSessionID       string
	NodeCertFingerprint []byte
	PlatformAdmin       bool
	Action              string
	Outcome             Outcome
	ReasonCode          string
	ProjectID           string
	TargetID            string
	OperationID         string
	RequestID           string
	Details             map[string]any
	window              *commitWindow
	expected            *expectedHead
}

type expectedHead struct {
	schema string
	seq    int64
	hash   [32]byte
}

// WithExpectedHead requires the transaction to append immediately after
// this independently reviewed prefix. The check runs under the recorder's
// existing lock before the first event in the batch.
func (e Event) WithExpectedHead(schema string, seq int64, hash [32]byte) Event {
	e.expected = &expectedHead{schema, seq, hash}
	return e
}

type commitWindow struct{ start, end time.Time }

func (w commitWindow) permits(occurred, checked time.Time) bool {
	return !occurred.Before(w.start) && occurred.Before(w.end) &&
		!checked.Before(w.start) && checked.Before(w.end)
}

// WithCommitWindow requires both the recorded event time and the database
// time at the final chain update to be in [start, end). The window itself
// is a transaction guard and is never part of the row.
func (e Event) WithCommitWindow(start, end time.Time) Event {
	e.window = &commitWindow{start, end}
	return e
}

// Request is the authenticated request context an HTTP handler attaches
// after it authenticates a user. It is applied only to events whose actor is
// that user.
type Request struct {
	UserID        string
	AuthSessionID string
	AuthnMethod   AuthnMethod
}

type requestKey struct{}

// WithRequest returns ctx carrying r.
func WithRequest(ctx context.Context, r Request) context.Context {
	return context.WithValue(ctx, requestKey{}, r)
}

// RequestFrom returns the request attached by WithRequest, if any.
func RequestFrom(ctx context.Context) (Request, bool) {
	if ctx == nil {
		return Request{}, false
	}
	r, ok := ctx.Value(requestKey{}).(Request)
	return r, ok
}

// fill applies the context's request fields to an event that leaves them
// empty.
func (e Event) fill(ctx context.Context) Event {
	if e.RequestID == "" {
		e.RequestID = telemetry.RequestID(ctx)
	}
	if r, ok := RequestFrom(ctx); ok && e.ActorKind == ActorUser && r.UserID != "" && r.UserID == e.ActorID {
		if e.AuthSessionID == "" {
			e.AuthSessionID = r.AuthSessionID
		}
		if e.AuthnMethod == "" {
			e.AuthnMethod = r.AuthnMethod
		}
	}
	if e.AuthnMethod == "" {
		switch e.ActorKind {
		case ActorNode:
			e.AuthnMethod = AuthnNodeMTLS
		default:
			e.AuthnMethod = AuthnNone
		}
	}
	return e
}

// User is an event acting as an authenticated user.
func User(actor, action string, outcome Outcome) Event {
	return Event{ActorKind: ActorUser, ActorID: actor, Action: action, Outcome: outcome}
}

// Admin is an event acting as a platform administrator.
func Admin(actor, action string, outcome Outcome) Event {
	e := User(actor, action, outcome)
	e.PlatformAdmin = true
	return e
}

// OperatorCLI is an event acting as a host CLI with direct database access
// (design §2.1): the actor ID is the literal "local" and the method
// local_cli. The host operator's identity is not known to the database.
func OperatorCLI(action string, outcome Outcome) Event {
	return Event{ActorKind: ActorOperatorCLI, ActorID: "local", AuthnMethod: AuthnLocalCLI, Action: action, Outcome: outcome}
}

// System is an event acting as a control plane component (design §2.1): a
// controller, retention job or reconciler named by component. It has no
// credential, so its method is none. The user it acts for, if any, is a
// details value of the action, never the actor.
func System(component, action string, outcome Outcome) Event {
	return Event{ActorKind: ActorSystem, ActorID: component, AuthnMethod: AuthnNone, Action: action, Outcome: outcome}
}

// Node is an event acting as an enrolled node, identified by its certificate
// fingerprint.
func Node(node string, fingerprint []byte, action string, outcome Outcome) Event {
	return Event{ActorKind: ActorNode, ActorID: node, NodeCertFingerprint: fingerprint, Action: action, Outcome: outcome}
}

// Target sets the event's project and target.
func (e Event) Target(project, target string) Event {
	e.ProjectID, e.TargetID = project, target
	return e
}

// Operation sets the operation the event admitted or advanced.
func (e Event) Operation(id string) Event {
	e.OperationID = id
	return e
}

// Authn sets how the actor authenticated and the authorizing auth session.
func (e Event) Authn(method AuthnMethod, session string) Event {
	e.AuthnMethod, e.AuthSessionID = method, session
	return e
}

// Reason sets the reason code.
func (e Event) Reason(code string) Event {
	e.ReasonCode = code
	return e
}

// With adds details keys. Every key must be declared for the action.
func (e Event) With(kv ...any) Event {
	if len(kv)%2 != 0 {
		panic("audit: With needs key, value pairs")
	}
	d := make(map[string]any, len(e.Details)+len(kv)/2)
	for k, v := range e.Details {
		d[k] = v
	}
	for i := 0; i < len(kv); i += 2 {
		d[kv[i].(string)] = kv[i+1]
	}
	e.Details = d
	return e
}

// validText bounds an identifier column: valid UTF-8, no control
// characters, at most max bytes. Identifiers reach the chain only after the
// action authorized them, so they are not unauthenticated input (§2.3 rule 4).
func validText(s string, max int) bool {
	return len(s) <= max && utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) })
}
