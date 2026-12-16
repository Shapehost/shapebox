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

func customerControlName(dashboard string, scope customerControlScope, issued, expires int64) (string, error) {
	if scope.installation == [32]byte{} || !routeLabel.MatchString(scope.binding) ||
		!routeLabel.MatchString(scope.base.project) || scope.generation == 0 || issued <= 0 || expires <= issued {
		return "", ErrInvalid
	}
	p, err := New(dashboard, scope.base.origin)
	if err != nil {
		return "", err
	}
	return "_shapebox-preview." + p.hostname, nil
}

// Bind the public TXT value to the exact pending request. Changing just
// the stored origin, generation or expiry must invalidate the old value.
func customerChallengeHash(scope customerControlScope, issued, expires int64, value string) [32]byte {
	// Only strings, integers and a fixed byte array are encoded.
	payload, _ := json.Marshal([]any{"shapebox-preview-pending-v1", scope.installation,
		scope.base.project, scope.binding, scope.generation, scope.base.origin, issued, expires, value})
	return sha256.Sum256(payload)
}

// Compare against a trusted pending record without spending it. Each
// caller must enforce one-time consumption before returning the receipt.
func compareCustomerControl(name string, scope customerControlScope, issued, expires int64, expected [32]byte, answer customerTXTObservation, now int64) (customerControlReceipt, error) {
	if now >= expires || answer.observedAt < issued || answer.observedAt > now ||
		!answer.authoritative || answer.aliased || answer.name != name || len(answer.values) != 1 ||
		len(answer.values[0]) != len("shapebox-preview-v1=")+64 || customerChallengeHash(scope, issued, expires, answer.values[0]) != expected {
		return customerControlReceipt{}, ErrInvalid
	}
	evidence, err := json.Marshal([]any{"shapebox-preview-txt-v1", name, answer.values[0], answer.observedAt, now})
	if err != nil {
		return customerControlReceipt{}, ErrInvalid
	}
	return customerControlReceipt{scope: scope, observedAt: answer.observedAt, verifiedAt: now, digest: sha256.Sum256(evidence)}, nil
}

// The caller sets the issuance window and supplies trusted time, the
// current binding and an independent authoritative observation. Copies
// share one successful verification in this process.
// A durable generation check and atomic consumption across replicas would
// be required before this comparison could be used for activation.
func issueCustomerChallenge(dashboard string, scope customerControlScope, issued, expires int64) (customerChallenge, error) {
	name, err := customerControlName(dashboard, scope, issued, expires)
	if err != nil {
		return customerChallenge{}, err
	}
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
	expected := customerChallengeHash(scope, issued, expires, value)
	var spent atomic.Bool
	verify := func(current customerControlScope, answer customerTXTObservation, now int64) (customerControlReceipt, error) {
		if current != scope {
			return customerControlReceipt{}, ErrInvalid
		}
		receipt, err := compareCustomerControl(name, scope, issued, expires, expected, answer, now)
		if err != nil || !spent.CompareAndSwap(false, true) {
			return customerControlReceipt{}, ErrInvalid
		}
		return receipt, nil
	}
	return customerChallenge{name: name, value: value, verify: verify}, nil
}
