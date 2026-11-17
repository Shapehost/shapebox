package httpapi

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"sync"
	"time"
)

// revocationRefresh bounds how long a newly revoked, retired or overlap-expired
// node certificate can still reach a relay slot in this process.
const revocationRefresh = 10 * time.Second

// nodeRevocations is a process-local snapshot of permanently refused node
// certificate fingerprints. Node relay endpoints consult it after TLS chain
// verification and before taking a control or data slot, so a revoked but
// unexpired certificate (≤ 1 h, at most 24 h) no longer holds a slot for the
// 4 s database identity check. The snapshot is advisory and fails open: a
// certificate it does not list (refresh failure, incomplete snapshot, or
// revocation after the last refresh) still reaches the authoritative
// LockIdentity check, exactly as before.
type nodeRevocations struct {
	load func(context.Context) ([][32]byte, bool, error)
	// refreshing serializes load and replace, so a slower periodic load that
	// started before a revocation committed can never overwrite the snapshot
	// taken by the refresh that follows the revocation.
	refreshing sync.Mutex
	mu         sync.RWMutex
	refused    map[[32]byte]struct{}
	start      sync.Once
}

func (n *nodeRevocations) contains(leaf *x509.Certificate) bool {
	if n == nil || leaf == nil {
		return false
	}
	sum := sha256.Sum256(leaf.Raw)
	n.mu.RLock()
	defer n.mu.RUnlock()
	_, found := n.refused[sum]
	return found
}

// refresh replaces the snapshot. A failed or incomplete load keeps the union
// of the old and new entries: refused states are terminal, so no entry can
// become valid again before its certificate expires.
func (n *nodeRevocations) refresh(ctx context.Context) error {
	n.refreshing.Lock()
	defer n.refreshing.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	list, complete, e := n.load(ctx)
	if e != nil {
		return e
	}
	next := make(map[[32]byte]struct{}, len(list))
	for _, fingerprint := range list {
		next[fingerprint] = struct{}{}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if !complete {
		for fingerprint := range n.refused {
			next[fingerprint] = struct{}{}
		}
	}
	n.refused = next
	return nil
}
func (n *nodeRevocations) run(ctx context.Context) {
	n.start.Do(func() {
		go func() {
			ticker := time.NewTicker(revocationRefresh)
			defer ticker.Stop()
			for {
				n.refresh(ctx)
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
			}
		}()
	})
}

// startNodeRevocations is called by every node relay enablement; the first
// relay context owns the refresh loop.
func (h *Handler) startNodeRevocations(ctx context.Context) {
	if h.machines == nil {
		return
	}
	if h.revocations == nil {
		h.revocations = &nodeRevocations{load: h.machines.RefusedNodeCertificates}
	}
	h.revocations.run(ctx)
}

// refusedNode answers 401 for a certificate in the revocation snapshot before
// any relay slot or database identity work.
func (h *Handler) refusedNode(leaf *x509.Certificate) bool {
	return h.revocations.contains(leaf)
}
