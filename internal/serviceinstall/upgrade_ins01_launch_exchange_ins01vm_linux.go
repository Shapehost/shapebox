//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"sync/atomic"
)

// INS01ChildKeys holds the installer, confirmation reader and witness
// reader public keys, in that order. Each private key stays in the child.
type INS01ChildKeys [3]ed25519.PublicKey
type INS01PublicPeer struct {
	Side, Pair string
	Root       []byte
	Leaves     [9][]byte
}

type INS01ChildChannels struct {
	Installed, Operator INS01PublicPeer
}

func (keys INS01ChildKeys) valid() bool {
	var zero [ed25519.PublicKeySize]byte
	for i, k := range keys {
		if len(k) != ed25519.PublicKeySize || bytes.Equal(k, zero[:]) {
			return false
		}
		for _, before := range keys[:i] {
			if bytes.Equal(k, before) {
				return false
			}
		}
	}
	return true
}

func (p INS01ChildChannels) bounded(pair string) bool {
	if !validHash(pair) || p.Installed.Side != "192.0.2.1" || p.Operator.Side != "192.0.2.2" {
		return false
	}
	seen := map[[32]byte]bool{}
	for _, peer := range []*INS01PublicPeer{&p.Installed, &p.Operator} {
		if peer.Pair != pair {
			return false
		}
		for _, der := range append(peer.Leaves[:], peer.Root) {
			if len(der) == 0 || len(der) > 4096 || seen[sha256.Sum256(der)] {
				return false
			}
			seen[sha256.Sum256(der)] = true
		}
	}
	return true
}

type ins01Begin struct {
	Domain string
	Keys   INS01ChildKeys
}
type ins01Start struct {
	Instruction ins01Instruction
	Channels    INS01ChildChannels
	Pins        ins01SlotPins
}

// A turn binds the previous response, the next request, and the reply to
// this request. A failed or timed-out transfer consumes the entire channel.
type ins01Exchange struct {
	busy     chan struct{}
	relay    ins01Relay
	sequence uint32
	last     [32]byte
	lost     atomic.Bool
	closed   atomic.Bool
}

func newINS01Exchange(r ins01Relay) *ins01Exchange {
	return &ins01Exchange{busy: make(chan struct{}, 1), relay: r}
}

func (x *ins01Exchange) begin(ctx context.Context, first bool) bool {
	if x == nil {
		return false
	}
	if x.busy == nil || upgradeReviewExpired(ctx) {
		x.lost.Store(true)
		return false
	}
	if _, ok := ctx.Deadline(); !ok {
		x.lost.Store(true)
		return false
	}
	select {
	case x.busy <- struct{}{}:
	case <-ctx.Done():
		x.lost.Store(true)
		return false
	}
	if x.closed.Load() || x.lost.Load() || (x.sequence == 0) != first || x.sequence >= 512 || !x.relay.intact(ctx) {
		x.end(false)
		return false
	}
	x.sequence++
	return true
}

func (x *ins01Exchange) end(success bool) {
	if !success {
		x.lost.Store(true)
	}
	<-x.busy
}

func ins01Decode[T any](raw []byte) (T, error) {
	var dst, zero T
	if len(raw) == 0 || len(raw) > ins01FrameLimit || json.Unmarshal(raw, &dst) != nil {
		return zero, ErrRecoveryRequired
	}
	exact, err := json.Marshal(dst)
	if err != nil || !bytes.Equal(raw, exact) {
		return zero, ErrRecoveryRequired
	}
	return dst, nil
}
func ins01Call[Q, R any](ctx context.Context, x *ins01Exchange, first bool, q Q, valid func(R) bool) (R, error) {
	var zero R
	if !x.begin(ctx, first) {
		return zero, ErrRecoveryRequired
	}
	success := false
	defer func() { x.end(success) }()
	if valid == nil {
		return zero, ErrRecoveryRequired
	}
	raw, err := json.Marshal(q)
	if err != nil || x.relay.send(ctx, x.sequence, x.last, raw) != nil {
		return zero, ErrRecoveryRequired
	}
	got, err := x.relay.receive(ctx, x.sequence, sha256.Sum256(raw))
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	out, err := ins01Decode[R](got)
	if err != nil || !valid(out) || !x.relay.intact(ctx) {
		return zero, ErrRecoveryRequired
	}
	x.last = sha256.Sum256(got)
	if x.lost.Load() {
		return zero, ErrRecoveryRequired
	}
	success = true
	return out, nil
}
func ins01Serve[Q, R any](ctx context.Context, x *ins01Exchange, first bool, serve func(context.Context, Q) (R, error)) error {
	if !x.begin(ctx, first) {
		return ErrRecoveryRequired
	}
	success := false
	defer func() { x.end(success) }()
	if serve == nil {
		return ErrRecoveryRequired
	}
	raw, err := x.relay.receive(ctx, x.sequence, x.last)
	if err != nil {
		return ErrRecoveryRequired
	}
	q, err := ins01Decode[Q](raw)
	if err != nil || x.lost.Load() || !x.relay.intact(ctx) {
		return ErrRecoveryRequired
	}
	out, err := serve(ctx, q)
	if err != nil {
		return ErrRecoveryRequired
	}
	reply, err := json.Marshal(out)
	if err != nil || x.relay.send(ctx, x.sequence, sha256.Sum256(raw), reply) != nil {
		return ErrRecoveryRequired
	}
	x.last = sha256.Sum256(reply)
	if x.lost.Load() {
		return ErrRecoveryRequired
	}
	success = true
	return nil
}

// The owner signs only keys from the authenticated child. Provisioning
// binds the public peers and the fixed installation to the same exchange.
func (x *ins01Exchange) start(ctx context.Context, keys INS01ChildKeys) (ins01Start, error) {
	if !keys.valid() {
		return ins01Start{}, ErrRecoveryRequired
	}
	return ins01Call(ctx, x, true, ins01Begin{ins01InstallerDomain, keys}, func(out ins01Start) bool {
		scope, err := out.Instruction.authority()
		_, ok := out.Pins.expected(scope, out.Instruction.Trust)
		return err == nil && ok && out.Channels.bounded(out.Instruction.Pair)
	})
}

func (x *ins01Exchange) serveStart(ctx context.Context, d *ins01LaunchDraft, r ins01LaunchRequest, timeline *ins01LaunchTimeline, issue func(context.Context, INS01ChildKeys) (INS01ChildChannels, error), phase *string) error {
	return ins01Serve(ctx, x, true, func(step context.Context, q ins01Begin) (ins01Start, error) {
		var zero ins01Start
		if q.Domain != ins01InstallerDomain || !q.Keys.valid() || issue == nil || phase == nil {
			return zero, ErrRecoveryRequired
		}
		*phase = "instruction"
		ins, err := d.instruction(step, r)
		if err != nil {
			return zero, ErrRecoveryRequired
		}
		*phase = "owner-pins"
		pins, err := timeline.slotPins(step, d)
		if err != nil || timeline.trust != ins.Trust {
			return zero, ErrRecoveryRequired
		}
		*phase = "issue"
		channels, err := issue(step, q.Keys)
		if err != nil || !channels.bounded(ins.Pair) || d.in.protected(step) != nil || upgradeReviewExpired(step) {
			return zero, ErrRecoveryRequired
		}
		if after, err := timeline.slotPins(step, d); err != nil || after != pins {
			return zero, ErrRecoveryRequired
		}
		*phase = "delivery"
		return ins01Start{ins, channels, pins}, nil
	})
}

func (x *ins01Exchange) forward(ctx context.Context, q ins01LaunchChallenge) (ins01LaunchAnswer, error) {
	return ins01Call(ctx, x, false, q, func(a ins01LaunchAnswer) bool { return a.valid(q) })
}
