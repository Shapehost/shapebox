package machines

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"

	"github.com/ccycv/agents-cloud/internal/audit"
)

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

// completionEvent is the second event of a completion-audited action (audit
// design §4.1): the node that presented leaf settled operation with its
// receipt, whose SHA-256 is receipt. It links to the user's admission by the
// operation ID. Only the certificate's public fingerprint is recorded.
func completionEvent(leaf *x509.Certificate, node, action, project, target, operation string, receipt []byte) audit.Event {
	fingerprint := sha256.Sum256(leaf.Raw)
	return audit.Node(node, fingerprint[:], action, audit.OutcomeSucceeded).Target(project, target).Operation(operation).With("receipt_sha256", hex.EncodeToString(receipt))
}
