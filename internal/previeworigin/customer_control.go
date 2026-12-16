package previeworigin

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sync/atomic"
)

// A control check compares one operator-supplied authoritative observation.
// It neither queries DNS nor establishes site exclusivity or permission to serve.
type customerControlScope struct {
	installation [32]byte
	binding      string
	generation   uint64
	base         customerBase
}

type customerTXTObservation struct {
	name                   string
	values                 []string
	authoritative, aliased bool
	observedAt             int64 // Unix seconds
}

type customerControlReceipt struct {
	scope                  customerControlScope
	observedAt, verifiedAt int64
	digest                 [32]byte
}

type customerChallenge struct {
	name, value string
	verify      func(customerControlScope, customerTXTObservation, int64) (customerControlReceipt, error)
}

// The caller sets the issuance window and supplies trusted time, the
// current binding and an independent authoritative observation. Copies
// share one successful verification in this process.
// A durable generation check and atomic consumption across replicas would
// be required before this comparison could be used for activation.
func issueCustomerChallenge(dashboard string, scope customerControlScope, issued, expires int64) (customerChallenge, error) {
	if scope.installation == [32]byte{} || !routeLabel.MatchString(scope.binding) ||
		!routeLabel.MatchString(scope.base.project) || scope.generation == 0 || issued <= 0 || expires <= issued {
		return customerChallenge{}, ErrInvalid
	}
	p, err := New(dashboard, scope.base.origin)
	if err != nil {
		return customerChallenge{}, err
	}
	name := "_shapebox-preview." + p.hostname
	var nonce [32]byte
	rand.Read(nonce[:])
	// Bind the entire HTTPS origin, including any non-default port. Only
	// the digest is published. The owner name is distinct from DNS-01.
	payload, err := json.Marshal([]any{"shapebox-preview-control-v1", scope.installation,
		scope.base.project, scope.binding, scope.generation, scope.base.origin, issued, expires, nonce})
	if err != nil {
		return customerChallenge{}, ErrInvalid
	}
	sum := sha256.Sum256(payload)
	value := "shapebox-preview-v1=" + hex.EncodeToString(sum[:])
	var spent atomic.Bool
	verify := func(current customerControlScope, answer customerTXTObservation, now int64) (customerControlReceipt, error) {
		if current != scope || now >= expires || answer.observedAt < issued || answer.observedAt > now ||
			!answer.authoritative || answer.aliased || answer.name != name || len(answer.values) != 1 || answer.values[0] != value {
			return customerControlReceipt{}, ErrInvalid
		}
		evidence, err := json.Marshal([]any{"shapebox-preview-txt-v1", name, value, answer.observedAt, now})
		if err != nil || !spent.CompareAndSwap(false, true) {
			return customerControlReceipt{}, ErrInvalid
		}
		return customerControlReceipt{scope: scope, observedAt: answer.observedAt, verifiedAt: now, digest: sha256.Sum256(evidence)}, nil
	}
	return customerChallenge{name: name, value: value, verify: verify}, nil
}
