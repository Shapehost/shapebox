package machines

import (
	"database/sql"
	"errors"
)

// unknownIsUnauthorized maps a missing row in a project-scoped browser method
// to ErrUnauthorized (deferred with the method's named error result).
//
// Those methods first check membership of the project, then look up the
// machine, checkpoint, snapshot or publication named in the request (and,
// before that, rows the actor's own project needs to admit work, such as its
// quota). A missing row there means the id is unknown or belongs to another
// project; both answer exactly like a non-member (403 unauthorized), so a
// foreign resource is indistinguishable from a nonexistent one and a missing
// row is never reported as a retryable 503 (finding F1). sql.ErrNoRows is
// never a transient database fault, so no outage is hidden by the mapping.
func unknownIsUnauthorized(err *error) {
	if errors.Is(*err, sql.ErrNoRows) {
		*err = ErrUnauthorized
	}
}
