package machines

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/shapehost/shapebox/internal/hoststack"
)

// CKP-22 host-stack guard, control-plane side. The node agent reports its
// guard state in the optional heartbeat capability "host_stack" (validated at
// heartbeat). While that state is changed or unverified, the CP admits no new
// RAM-checkpoint resume on the node and issues no prelaunch refusal probe for
// one already admitted: a probe on a changed stack would record the machine
// resume_refused, which forecloses resuming it once the sanctioned stack is
// restored. The guard never deletes or alters a checkpoint. A node that does
// not report the capability (REV_S3 agents, manual qualification) is not
// guarded here; the generation binding still refuses incompatible resumes.

// HostStackRefusal is the typed refusal of a RAM-checkpoint resume (or its
// refusal probe) while the node's host stack is not the sanctioned one. Its
// Reason is hoststack.ReasonChanged or hoststack.ReasonUnverified.
type HostStackRefusal struct{ Reason string }

func (e *HostStackRefusal) Error() string {
	return fmt.Sprintf("RAM checkpoint resume refused: %s", e.Reason)
}

// Unwrap keeps the refusal in the conflict class: the node's current state
// conflicts with the request, and nothing was changed.
func (e *HostStackRefusal) Unwrap() error { return ErrConflict }

type rowQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// nodeHostStack reads the node's last reported guard state. It returns nil
// when the node does not report one. A stored value that no longer parses
// (it was validated at heartbeat) is reported as unverified.
func nodeHostStack(ctx context.Context, q rowQuerier, node string) (*hoststack.Status, error) {
	var raw []byte
	if e := q.QueryRowContext(ctx, `SELECT capabilities->'host_stack' FROM nodes WHERE id=$1`, node).Scan(&raw); e != nil {
		return nil, e
	}
	if raw == nil {
		return nil, nil
	}
	s, e := hoststack.ParseStatus(raw)
	if e != nil {
		return &hoststack.Status{Version: 1, State: hoststack.StateUnverified}, nil
	}
	return &s, nil
}

// hostStackResumeAdmissible refuses a RAM-checkpoint resume while the node
// reports an unsanctioned host stack.
func hostStackResumeAdmissible(ctx context.Context, q rowQuerier, node string) error {
	s, e := nodeHostStack(ctx, q, node)
	if e != nil {
		return e
	}
	if s != nil {
		if reason := s.RefusalReason(); reason != "" {
			return &HostStackRefusal{Reason: reason}
		}
	}
	return nil
}
