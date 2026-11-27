package machines

import "github.com/ccycv/agents-cloud/internal/audit"

// operatorEvent is the admission event of a checkpoint operator route (audit
// design §2.2): one audit action per route family, the operations action as
// details.family, and the machine as target. The route's own authorization
// (member, and admin where the route requires it) has already passed.
func operatorEvent(actor string, platformAdmin bool, action, family, project, machine, operation string) audit.Event {
	e := audit.User(actor, action, audit.OutcomeAccepted)
	if platformAdmin {
		e = audit.Admin(actor, action, audit.OutcomeAccepted)
	}
	return e.Target(project, machine).Operation(operation).With("family", family)
}
