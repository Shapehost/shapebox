package previeworigin

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sync/atomic"
)

// CustomerScope identifies one generation of a customer preview binding.
// Origin is its canonical HTTPS base, including any non-default port.
type CustomerScope struct {
	Installation             [32]byte
	Project, Binding, Origin string
	Generation               uint64
}

func (s CustomerScope) controlScope() customerControlScope {
	return customerControlScope{
		installation: s.Installation, binding: s.Binding, generation: s.Generation,
		base: customerBase{project: s.Project, origin: s.Origin},
	}
}

// TXTObservation represents the complete direct answer from a trusted DNS
// observer. ObservedAt is in Unix seconds. Values has one entry per TXT RR.
type TXTObservation struct {
	Name                   string
	Values                 []string
	Authoritative, Aliased bool
	ObservedAt             int64
}

// IssueControlProof returns the TXT owner and value to publish and the
// commitment to retain with the pending scope and window (Unix seconds).
// Issuance alone grants no permission to serve traffic.
func IssueControlProof(dashboard string, scope CustomerScope, issued, expires int64) (name, value string, hash [32]byte, err error) {
	return issueCustomerTXT(dashboard, scope.controlScope(), issued, expires)
}

// CompareControlProof compares a trusted pending record with an independent
// DNS observation. Times are Unix seconds, with an exclusive expiry. The
// caller must lock the current binding, supply trusted time and atomically
// spend the proof with the returned digest. Comparison alone is repeatable.
func CompareControlProof(dashboard string, scope CustomerScope, issued, expires int64, hash [32]byte, answer TXTObservation, now int64) (digest [32]byte, err error) {
	current := scope.controlScope()
	name, err := customerControlName(dashboard, current, issued, expires)
	if err != nil {
		return [32]byte{}, err
	}
	receipt, err := compareCustomerControl(name, current, issued, expires, hash, customerTXTObservation{
		name: answer.Name, values: answer.Values, authoritative: answer.Authoritative, aliased: answer.Aliased, observedAt: answer.ObservedAt,
	}, now)
	return receipt.digest, err
}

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

func issueCustomerTXT(dashboard string, scope customerControlScope, issued, expires int64) (string, string, [32]byte, error) {
	name, err := customerControlName(dashboard, scope, issued, expires)
	if err != nil {
		return "", "", [32]byte{}, err
	}
	var nonce [32]byte
	rand.Read(nonce[:])
	// Bind the entire HTTPS origin, including any non-default port. Only
	// the digest is published. The owner name is distinct from DNS-01.
	payload, err := json.Marshal([]any{"shapebox-preview-control-v1", scope.installation,
		scope.base.project, scope.binding, scope.generation, scope.base.origin, issued, expires, nonce})
	if err != nil {
		return "", "", [32]byte{}, ErrInvalid
	}
	sum := sha256.Sum256(payload)
	value := "shapebox-preview-v1=" + hex.EncodeToString(sum[:])
	expected := customerChallengeHash(scope, issued, expires, value)
	return name, value, expected, nil
}

// The caller sets the issuance window and supplies trusted time, the
// current binding and an independent authoritative observation. Copies
// share one successful verification in this process.
// A durable generation check and atomic consumption across replicas would
// be required before this comparison could be used for activation.
func issueCustomerChallenge(dashboard string, scope customerControlScope, issued, expires int64) (customerChallenge, error) {
	name, value, expected, err := issueCustomerTXT(dashboard, scope, issued, expires)
	if err != nil {
		return customerChallenge{}, err
	}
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
