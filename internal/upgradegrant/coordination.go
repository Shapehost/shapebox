package upgradegrant

import (
	"bytes"
	"encoding/json"
)

// CoordinationRegistration proposes exactly one direction. The operator and
// issuer must compare it with their independently reviewed evidence.
type CoordinationRegistration struct {
	Forward  *HeartbeatRegistration         `json:"forward,omitempty"`
	Rollback *RollbackHeartbeatRegistration `json:"rollback,omitempty"`
}

func (r CoordinationRegistration) Valid() bool {
	if r.Forward != nil {
		return r.Rollback == nil && r.Forward.Valid()
	}
	return r.Rollback != nil && r.Rollback.Valid()
}

// Node returns no routing identity for an invalid registration.
func (r CoordinationRegistration) Node() string {
	if !r.Valid() {
		return ""
	}
	if r.Forward != nil {
		return r.Forward.Node
	}
	return r.Rollback.Node
}

// CoordinationPoll identifies a registration within the same operator
// session. Only rollback requires an independently observed invocation.
type CoordinationPoll struct {
	ID         string `json:"id"`
	Invocation string `json:"invocation,omitempty"`
}

func validCoordinationID(id string) bool {
	return heartbeatID.MatchString(id) && id != "00000000000000000000000000000000"
}

func (p CoordinationPoll) Valid() bool {
	return validCoordinationID(p.ID) && (p.Invocation == "" || ValidServiceInvocation(p.Invocation))
}

// CoordinationResult with only an ID means pending. Valid checks the wire
// value alone. Consumers must match the ID, direction and original pins.
type CoordinationResult struct {
	ID       string                         `json:"id"`
	Forward  *HeartbeatConfirmation         `json:"forward,omitempty"`
	Rollback *RollbackHeartbeatConfirmation `json:"rollback,omitempty"`
}

func (r CoordinationResult) Valid() bool {
	if !validCoordinationID(r.ID) {
		return false
	}
	if r.Forward != nil {
		return r.Rollback == nil && r.Forward.Matches(r.Forward.Attempt)
	}
	return r.Rollback == nil || r.Rollback.Matches(r.Rollback.Registration, r.Rollback.Invocation)
}

// Require the exact encoding used by json.Marshal, including nested field
// names, byte arrays and omitted optional values. Never expose a partial
// result after an error.
func parseCoordination[T interface{ Valid() bool }](raw []byte) (T, bool) {
	var zero, v T
	if len(raw) == 0 || len(raw) > 16<<10 || json.Unmarshal(raw, &v) != nil || !v.Valid() {
		return zero, false
	}
	wire, err := json.Marshal(v)
	if err != nil || !bytes.Equal(raw, wire) {
		return zero, false
	}
	return v, true
}

func ParseCoordinationRegistration(raw []byte) (CoordinationRegistration, bool) {
	return parseCoordination[CoordinationRegistration](raw)
}

func ParseCoordinationPoll(raw []byte) (CoordinationPoll, bool) {
	return parseCoordination[CoordinationPoll](raw)
}

func ParseCoordinationResult(raw []byte) (CoordinationResult, bool) {
	return parseCoordination[CoordinationResult](raw)
}
