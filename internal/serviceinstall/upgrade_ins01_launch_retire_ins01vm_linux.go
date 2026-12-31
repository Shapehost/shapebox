//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"bytes"
	"context"
)

// The last acknowledgement holds the authenticated child open until the
// owner has validated its final frame. It retires this transport only.
// Receipt and service state are read independently after the child exits.
const ins01EndWitnesses = "retire-witnesses-v1"

func (x *ins01Exchange) closeWitnesses(ctx context.Context, reviewed string) error {
	if x == nil {
		return ErrRecoveryRequired
	}
	if !validHash(reviewed) {
		x.lost.Store(true)
		return ErrRecoveryRequired
	}
	q := ins01LaunchChallenge{Role: ins01EndWitnesses, Reviewed: reviewed}
	_, err := ins01Call(ctx, x, false, q, func(a ins01LaunchAnswer) bool {
		return a.Query == q && a.Inventory == nil && a.Head == nil && a.Signature == nil && x.closed.CompareAndSwap(false, true)
	})
	if err != nil {
		return ErrRecoveryRequired
	}
	digest, err := stageReceive(ctx, x.relay.socket, x.relay.pid)
	if err != nil || !bytes.Equal(digest, x.last[:]) || !x.relay.intact(ctx) || x.lost.Load() {
		x.lost.Store(true)
		return ErrRecoveryRequired
	}
	return nil
}

func (x *ins01Exchange) serveWitnesses(ctx context.Context, reviewed string, answer ins01LaunchForward) error {
	if x == nil {
		return ErrRecoveryRequired
	}
	if !validHash(reviewed) || answer == nil {
		x.lost.Store(true)
		return ErrRecoveryRequired
	}
	want := ins01LaunchChallenge{Role: ins01EndWitnesses, Reviewed: reviewed}
	for {
		done := false
		err := ins01Serve(ctx, x, false, func(step context.Context, q ins01LaunchChallenge) (ins01LaunchAnswer, error) {
			if q.Role != ins01EndWitnesses {
				return answer(step, q)
			}
			if q != want || !x.closed.CompareAndSwap(false, true) {
				return ins01LaunchAnswer{}, ErrRecoveryRequired
			}
			done = true
			return ins01LaunchAnswer{Query: q}, nil
		})
		if err != nil {
			return ErrRecoveryRequired
		}
		if done {
			if !x.relay.intact(ctx) || x.lost.Load() || stageSend(ctx, x.relay.socket, x.last[:]) != nil {
				x.lost.Store(true)
				return ErrRecoveryRequired
			}
			return nil
		}
	}
}
