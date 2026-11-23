package httpapi

import (
	"testing"

	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

// CKP-13: the node posts the collection receipt to
// /v1/nodes/recovery/collection/complete only after the helper deleted the
// storage. hostruntime sizes valid receipts (MaxRebootCollectionResourceBytes)
// so the completion body fits MaxRebootContractBytes; the route's ingress
// bound must stay exactly that, or a valid receipt would be refused after
// deletion (a larger bound would break the 8 MiB body guard instead).
func TestRebootCompletionIngressMatchesCollectionReceiptBound(t *testing.T) {
	if rebootBodyLimit != hostruntime.MaxRebootContractBytes || hostruntime.MaxRebootCollectionResultBytes > rebootBodyLimit || hostruntime.MaxRebootCollectionResourceBytes >= rebootBodyLimit {
		t.Fatal("collection completion ingress no longer matches the receipt bound", rebootBodyLimit, hostruntime.MaxRebootContractBytes, hostruntime.MaxRebootCollectionResultBytes, hostruntime.MaxRebootCollectionResourceBytes)
	}
	if !isNodeRebootRoute("/v1/nodes/recovery/collection/complete") {
		t.Fatal("collection completion is not a node reboot route")
	}
}
