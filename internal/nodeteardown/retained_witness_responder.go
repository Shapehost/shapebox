package nodeteardown

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"slices"
)

var errRetainedWitness = errors.New("retained history challenge refused")

// Private evidence contract for a successful original teardown verification.
// The CLI report alone names neither the installation nor the receipt. An
// independent verifier must have authenticated these exact bindings before
// any installation could reuse the original paths.
const retainedOriginalDomain = "shapebox/teardown-original-verification/v1\x00"

type retainedOriginalStatement struct {
	Host                      Host
	NodeID, InstallPlanSHA256 string
	Prefix                    []retainedPin
	Report                    VerifyReport
}

type retainedOriginalProof struct {
	Body, Signature []byte
}

// The independently provisioned source must return the entire authenticated
// off-host projection. A pending or uncertain append is never committed.
// History holds the historical metadata, not a new inspection of live paths.
type retainedWitnessSnapshot struct {
	Committed bool
	Pins      []retainedPin
	Originals []retainedOriginalProof
	History   retainedObservation
}

// A current-head signature is distinct from a witness reply even when both
// cover the same canonical host and ordered pins. Neither role may sign for
// the original teardown verifier.
const retainedPublisherDomain = "shapebox/teardown-published-head/v1\x00"

type retainedWitnessResponder struct {
	host          Host
	prior         []retainedPin
	key, verifier [ed25519.PublicKeySize]byte
	// Provision the publisher separately from the historical projection.
	publisher retainedWitness
	observe   func(context.Context) (retainedWitnessSnapshot, error)
	sign      func(context.Context, []byte) ([]byte, error)
}

// Only the statement corresponding to the canonical receipt and complete
// ordered prefix can authenticate this position. The check count mirrors
// verifyReceipt: anchors, destinations, units and the runtime directory.
func (w retainedWitnessResponder) statement(ctx context.Context) []byte {
	head := w.publisher.challenge(ctx, w.host, retainedPublisherDomain)
	if head == nil {
		return nil
	}
	s, err := w.observe(ctx)
	if err != nil || !slices.Equal(s.Pins, head) || len(head) < len(w.prior) || !slices.Equal(head[:len(w.prior)], w.prior) {
		return nil
	}
	body := retainedVerifiedBody(ctx, w.host, w.verifier, s)
	if body == nil {
		return nil
	}
	// A publisher can reserve the next append during observation. Compare
	// with our initial copy even when the source reuses its pin buffers.
	fresh := w.publisher.challenge(ctx, w.host, retainedPublisherDomain)
	if !slices.Equal(head, fresh) {
		return nil
	}
	return body
}

// reply implements retainedWitness.fetch. Only the host and nonce come
// from the requester. The source selects the history and both observations
// must authenticate the same canonical evidence. Both sources could still serve the
// same stale prefix. No local state or checkpoint is advanced.
func (w retainedWitnessResponder) reply(ctx context.Context, host Host, nonce [32]byte) ([]byte, []byte, error) {
	if !retainedWitnessLive(ctx) || nonce == [32]byte{} || w.publisher.fetch == nil || len(w.publisher.key) != ed25519.PublicKeySize || w.observe == nil || w.sign == nil ||
		!retainedWitnessHost(w.host) || w.host != host || !retainedWitnessPins(w.prior) ||
		w.key == w.verifier || w.key == [32]byte{} || w.key == [32]byte{1} || w.verifier == [32]byte{} || w.verifier == [32]byte{1} {
		return nil, nil, errRetainedWitness
	}
	publisher := [32]byte(w.publisher.key)
	if publisher == w.key || publisher == w.verifier || publisher == [32]byte{} || publisher == [32]byte{1} {
		return nil, nil, errRetainedWitness
	}
	w.publisher.key = publisher[:]
	w.prior = slices.Clone(w.prior)
	body := w.statement(ctx)
	if body == nil || !retainedWitnessLive(ctx) {
		return nil, nil, errRetainedWitness
	}
	msg := append([]byte(retainedWitnessDomain), nonce[:]...)
	msg = append(msg, body...)
	sig, err := w.sign(ctx, bytes.Clone(msg))
	if err != nil || len(sig) != ed25519.SignatureSize || !retainedWitnessLive(ctx) {
		return nil, nil, errRetainedWitness
	}
	sig = bytes.Clone(sig)
	if !ed25519.Verify(w.key[:], msg, sig) || !retainedWitnessLive(ctx) ||
		!bytes.Equal(body, w.statement(ctx)) || !retainedWitnessLive(ctx) {
		return nil, nil, errRetainedWitness
	}
	return body, sig, nil
}

// Both publication and witness review require the original verifier's
// signatures over every prefix and the exact successful reports.
func retainedVerifiedBody(ctx context.Context, host Host, verifier [ed25519.PublicKeySize]byte, s retainedWitnessSnapshot) []byte {
	if !retainedWitnessLive(ctx) || !s.Committed || !retainedWitnessPins(s.Pins) ||
		len(s.Originals) != len(s.Pins) || !retainedChainMatches(host, s.Pins, s.History) {
		return nil
	}
	for i, proof := range s.Originals {
		if !retainedWitnessLive(ctx) || len(proof.Body) == 0 || len(proof.Body) > maxRetainedStatement ||
			len(proof.Signature) != ed25519.SignatureSize {
			return nil
		}
		r, err := DecodeReceipt(s.History.Journals[i].Receipt)
		if err != nil {
			return nil
		}
		expected, err := json.Marshal(retainedOriginalStatement{
			Host: host, NodeID: r.CP.NodeID, InstallPlanSHA256: r.Install.PlanDigest, Prefix: s.Pins[:i+1],
			Report: VerifyReport{Status: StatusVerified, Checked: len(r.Anchors) + len(r.Archived) + len(r.Units) + 1, Problems: []string{}},
		})
		if err != nil || !bytes.Equal(proof.Body, expected) ||
			!ed25519.Verify(verifier[:], append([]byte(retainedOriginalDomain), expected...), proof.Signature) {
			return nil
		}
	}
	body, err := json.Marshal(retainedStatement{Host: host, Pins: s.Pins})
	if err != nil || len(body) > maxRetainedStatement || !retainedWitnessLive(ctx) {
		return nil
	}
	return body
}
