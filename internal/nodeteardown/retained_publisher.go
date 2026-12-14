package nodeteardown

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"slices"
)

// Private offline protocol. Each store must provide a linearizable committed
// read and an atomic durable compare-and-append. Provision the checkpoint in
// a separate failure domain. No genesis, truncation or replacement operation.
type retainedPublicationStore struct {
	read      func(context.Context, Host) ([]retainedPin, error)
	appendOne func(context.Context, Host, []retainedPin, retainedPin) error
}

type retainedPublisher struct {
	host                Host
	prior               []retainedPin
	key, verifier       [ed25519.PublicKeySize]byte
	checkpoint, history retainedPublicationStore
	sign                func(context.Context, []byte) ([]byte, error)
}

func (p retainedPublisher) valid(ctx context.Context) bool {
	return retainedWitnessLive(ctx) && retainedWitnessHost(p.host) && retainedWitnessPins(p.prior) &&
		p.key != p.verifier && p.key != [32]byte{} && p.key != [32]byte{1} && p.verifier != [32]byte{} && p.verifier != [32]byte{1} &&
		p.checkpoint.read != nil && p.history.read != nil
}

// Keep a private copy even when the stores share a scratch buffer. A store
// reporting a history below the independently supplied prefix cannot vote.
func (p retainedPublisher) read(ctx context.Context, s retainedPublicationStore) []retainedPin {
	if !retainedWitnessLive(ctx) {
		return nil
	}
	pins, err := s.read(ctx, p.host)
	if err != nil || !retainedWitnessLive(ctx) || !retainedWitnessPins(pins) || len(pins) < len(p.prior) || !slices.Equal(pins[:len(p.prior)], p.prior) {
		return nil
	}
	return slices.Clone(pins)
}

func (p retainedPublisher) agreed(ctx context.Context) []retainedPin {
	first := p.read(ctx, p.checkpoint)
	if first == nil || !slices.Equal(first, p.read(ctx, p.history)) || !slices.Equal(first, p.read(ctx, p.checkpoint)) {
		return nil
	}
	return first
}

// publish authorizes exactly one extension of the supplied prefix. The
// checkpoint reserves that exact successor first. A lost acknowledgement
// can only be reconciled by presenting the same verified proposal again.
// If either store is ahead or disagrees, never shorten it to restore service.
func (p retainedPublisher) publish(ctx context.Context, s retainedWitnessSnapshot) error {
	if !p.valid(ctx) || p.checkpoint.appendOne == nil || p.history.appendOne == nil || len(s.Pins) != len(p.prior)+1 ||
		!slices.Equal(s.Pins[:len(p.prior)], p.prior) || retainedVerifiedBody(ctx, p.host, p.verifier, s) == nil {
		return errRetainedWitness
	}
	p.prior = slices.Clone(p.prior)
	next := slices.Clone(s.Pins)
	head := p.read(ctx, p.history)
	checkpoint := p.read(ctx, p.checkpoint)
	if slices.Equal(head, p.prior) {
		if slices.Equal(checkpoint, p.prior) {
			if !retainedWitnessLive(ctx) || p.checkpoint.appendOne(ctx, p.host, slices.Clone(p.prior), next[len(p.prior)]) != nil {
				return errRetainedWitness
			}
			checkpoint = p.read(ctx, p.checkpoint)
		}
		if !slices.Equal(checkpoint, next) || !retainedWitnessLive(ctx) || p.history.appendOne(ctx, p.host, slices.Clone(p.prior), next[len(p.prior)]) != nil {
			return errRetainedWitness
		}
	} else if !slices.Equal(head, next) || !slices.Equal(checkpoint, next) {
		return errRetainedWitness
	}
	if !slices.Equal(next, p.agreed(ctx)) {
		return errRetainedWitness
	}
	return nil
}

// reply signs only an agreed committed head. The requester supplies no pins.
// No signature is released if a new reservation appears during signing.
func (p retainedPublisher) reply(ctx context.Context, host Host, nonce [32]byte) ([]byte, []byte, error) {
	if !p.valid(ctx) || p.sign == nil || p.host != host || nonce == [32]byte{} {
		return nil, nil, errRetainedWitness
	}
	p.prior = slices.Clone(p.prior)
	head := p.agreed(ctx)
	if head == nil {
		return nil, nil, errRetainedWitness
	}
	body, err := json.Marshal(retainedStatement{Host: host, Pins: head})
	if err != nil || len(body) > maxRetainedStatement || !retainedWitnessLive(ctx) {
		return nil, nil, errRetainedWitness
	}
	msg := append([]byte(retainedPublisherDomain), nonce[:]...)
	msg = append(msg, body...)
	sig, err := p.sign(ctx, bytes.Clone(msg))
	if err != nil || len(sig) != ed25519.SignatureSize || !retainedWitnessLive(ctx) {
		return nil, nil, errRetainedWitness
	}
	sig = bytes.Clone(sig)
	if !ed25519.Verify(p.key[:], msg, sig) || !slices.Equal(head, p.agreed(ctx)) || !retainedWitnessLive(ctx) {
		return nil, nil, errRetainedWitness
	}
	return body, sig, nil
}
