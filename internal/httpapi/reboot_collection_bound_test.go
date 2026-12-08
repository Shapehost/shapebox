package httpapi

import (
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/userclient"
)

// CKP-13: the node posts the collection receipt to
// /v1/nodes/recovery/collection/complete only after the helper deleted the
// storage. hostruntime sizes valid receipts (MaxRebootCollectionResourceBytes)
// so the completion body fits MaxRebootCompletionBytes; the route's ingress
// bound must stay exactly that, or a valid receipt would be refused after
// deletion.
func TestRebootCompletionIngressMatchesCollectionReceiptBound(t *testing.T) {
	if rebootBodyLimit != hostruntime.MaxRebootCompletionBytes || hostruntime.MaxRebootCollectionResultBytes > rebootBodyLimit || hostruntime.MaxRebootCollectionResourceBytes >= rebootBodyLimit {
		t.Fatal("collection completion ingress no longer matches the receipt bound", rebootBodyLimit, hostruntime.MaxRebootCompletionBytes, hostruntime.MaxRebootCollectionResultBytes, hostruntime.MaxRebootCollectionResourceBytes)
	}
	if !isNodeRebootRoute("/v1/nodes/recovery/collection/complete") {
		t.Fatal("collection completion is not a node reboot route")
	}
}

// CKP-19: every reboot ingress bound equals the bound its senders enforce, so
// a sender never transmits a body this control plane refuses, and the control
// plane never refuses a body a sender's contract admits. The registration
// ingress is the canonical contract bound plus the envelope allowance (the
// store refuses a canonical encoding over the contract bound).
func TestRebootIngressMatchesWireBounds(t *testing.T) {
	if rebootRegistrationBodyLimit != hostruntime.MaxRebootRegistrationBytes+hostruntime.MaxRebootEnvelopeBytes {
		t.Fatal("registration ingress no longer matches its wire bound", rebootRegistrationBodyLimit, hostruntime.MaxRebootRegistrationBytes, hostruntime.MaxRebootEnvelopeBytes)
	}
	if rebootRegistrationBodyBound != rebootRegistrationBodyLimit {
		t.Fatal("the body guard's registration exception differs from the ingress", rebootRegistrationBodyBound, rebootRegistrationBodyLimit)
	}
	if hostruntime.MaxRebootRegistrationBytes != 2*hostruntime.MaxRebootContractBytes {
		t.Fatal("registration bound is no longer two contract artifacts")
	}
	if rebootCollectionBodyLimit != userclient.RebootIdentifierRequestBytes {
		t.Fatal("identifier ingress no longer matches the user client", rebootCollectionBodyLimit, userclient.RebootIdentifierRequestBytes)
	}
	if rebootBodyLimit > maxRequestBodyBound || rebootCollectionBodyLimit > maxRequestBodyBound {
		t.Fatal("a node or identifier reboot bound left the 8 MiB body guard")
	}
}
