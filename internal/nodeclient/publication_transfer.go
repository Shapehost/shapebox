package nodeclient

import (
	"context"
	"errors"
	"sync"
)

// publicationTransferGate serializes the client's bulk publication and import
// work, regardless of format version. It is not a process memory limit. Metadata
// receipts and cancellation/abort signaling must not acquire this gate.
// Like Client's existing mutexes, the gate must not be copied after first use.
type publicationTransferGate struct {
	once sync.Once
	slot chan struct{}
}

// acquirePublicationTransfer holds no Client.mu while waiting or transferring.
// Callers acquire before backend/source I/O and obtain fresh grants afterwards.
// They must release only after their synchronous bulk calls have returned; merely
// canceling an I/O context is not sufficient to release ownership.
func (c *Client) acquirePublicationTransfer(ctx context.Context) (func(), error) {
	if ctx == nil {
		return nil, errors.New("publication transfer context required")
	}
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	g := &c.publicationTransfer
	g.once.Do(func() { g.slot = make(chan struct{}, 1) })
	select {
	case g.slot <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	var once sync.Once
	release := func() { once.Do(func() { <-g.slot }) }
	// Cancellation may race with a free slot. Do not hand a canceled waiter a
	// permit merely because select chose the ready slot branch.
	if e := ctx.Err(); e != nil {
		release()
		return nil, e
	}
	return release, nil
}
