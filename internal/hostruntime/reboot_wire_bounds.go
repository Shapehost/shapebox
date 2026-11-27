package hostruntime

// Reboot wire bounds (CKP-19). Each canonical contract artifact (graph,
// registration, retirement or collection command, collection receipt) is at
// most MaxRebootContractBytes, and one request or reply carries at most two of
// them. Every hop that carries artifacts uses exactly these bounds: the
// control plane's ingress, the node and user clients, and the helper socket.
// Each sender refuses a body over its bound before sending it.
const (
	// MaxRebootEnvelopeBytes is the allowance for everything else in one body:
	// the JSON keys around the artifacts, a signed grant, a collection
	// authority and repair, a retirement result and operation identifiers.
	// TestRebootWireBoundsCoverMaximalContracts measures the largest such
	// envelope at a few KiB.
	MaxRebootEnvelopeBytes = 64 << 10
	// MaxRebootRegistrationBytes bounds the canonical registration request
	// (registration and graph). The control plane stores the canonical
	// encoding and refuses a larger one; the user client refuses to send one.
	MaxRebootRegistrationBytes = 2 * MaxRebootContractBytes
	// MaxRebootAuthorityBytes bounds a body carrying a command and its graph:
	// the control plane's execution and receipt replies, and the node's
	// request to its helper.
	MaxRebootAuthorityBytes = 2*MaxRebootContractBytes + MaxRebootEnvelopeBytes
	// MaxRebootCompletionBytes bounds a node's completion request: a
	// retirement result (a few KiB) or a collection receipt, which
	// MaxRebootCollectionResourceBytes sizes to fit with its envelope.
	MaxRebootCompletionBytes = MaxRebootContractBytes
)
