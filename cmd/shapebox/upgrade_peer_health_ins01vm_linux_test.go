//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01rollback

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"os"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Live pin custody never borrows the child key or an operator credential.
// The sole mutable stream shared with post-child settlement is the
// supervisor's existing, independently authenticated setup connection.
type ins01RollbackCustody struct {
	link                      *ins01Link
	store                     *serviceinstall.INS01RollbackVault
	installed                 bool
	reg                       upgradegrant.RollbackHeartbeatRegistration
	scope, review             string
	stop                      context.CancelFunc
	completion                []<-chan error
	reader                    serviceinstall.UpgradeEndpoint
	opened, closed, committed atomic.Bool
}

func ins01CustodyScope(bundle serviceinstall.INS01ChildChannels, r upgradegrant.RollbackHeartbeatRegistration, digest string) (string, error) {
	roles := ins01RoleDigest(bundle)
	if !r.Valid() || !ins01ExpectedPin(roles) || !ins01ExpectedPin(digest) || digest == roles || digest == r.Binding.PlanSHA256 {
		return "", errINS01Peer
	}
	r.Intent, r.RollbackIntent, r.Expires = r.Intent.UTC(), r.RollbackIntent.UTC(), r.Expires.UTC()
	doc, err := json.Marshal(struct {
		Roles, Review string
		Registration  upgradegrant.RollbackHeartbeatRegistration
	}{roles, digest, r})
	if err != nil {
		return "", errINS01Peer
	}
	return ins01Digest(append([]byte("shapebox/ins01-rollback-custody/v1\x00"), doc...)), nil
}

// Recheck the public scope including the three issued roles against the
// actual two supervisory CAs, setup transport and local key identities.
func (l *ins01Link) custodyPeers(b serviceinstall.INS01ChildChannels, r upgradegrant.RollbackHeartbeatRegistration) (*ins01Remote, error) {
	if l == nil || l.channel == nil || l.local == nil || l.peer == nil || l.local.root == nil || l.peer.root == nil || !l.issued.Load() ||
		l.local.public.Pair != ins01EligibleReview || !ins01PrivatePair(l.channel, l.local.public.Side) {
		return nil, errINS01Peer
	}
	pair, err := ins01CheckPeers(b, ins01EligibleReview)
	if err != nil {
		return nil, errINS01Peer
	}
	here, there := pair[0], pair[1]
	if l.local.public.Side == ins01Operator {
		here, there = there, here
	} else if l.local.public.Side != ins01Installed {
		return nil, errINS01Peer
	}
	state := l.channel.ConnectionState()
	if !state.HandshakeComplete || state.DidResume || state.Version != tls.VersionTLS13 ||
		state.NegotiatedProtocol != "shapebox-ins01-"+ins01Setup.name()+"/v1" ||
		len(state.PeerCertificates) != 1 || sha256.Sum256(state.PeerCertificates[0].Raw) != there.pins[ins01Setup] ||
		!bytes.Equal(here.root.Raw, l.local.root.Raw) || !bytes.Equal(there.root.Raw, l.peer.root.Raw) {
		return nil, errINS01Peer
	}
	for i, local := range l.local.ids {
		role := ins01Role(i)
		if r.Certificate == here.pins[role] || r.Certificate == there.pins[role] {
			return nil, errINS01Peer
		}
		if role.child() && l.local.public.Side == ins01Installed {
			if local.PrivateKey != nil || len(local.Certificate) != 0 || len(l.local.public.Leaves[role]) != 0 {
				return nil, errINS01Peer
			}
		} else {
			id, e := upgradegrant.EndpointIdentity(local, role.usage(l.local.public.Side))
			if e != nil || len(id.Certificate) != 1 || sha256.Sum256(id.Certificate[0]) != here.pins[role] ||
				!bytes.Equal(id.Certificate[0], l.local.public.Leaves[role]) {
				return nil, errINS01Peer
			}
		}
		if role.child() && l.local.public.Side == ins01Operator {
			if l.peer.pins[role] != ([32]byte{}) || len(l.public.Leaves[role]) != 0 {
				return nil, errINS01Peer
			}
		} else if there.pins[role] != l.peer.pins[role] || sha256.Sum256(l.public.Leaves[role]) != there.pins[role] {
			return nil, errINS01Peer
		}
	}
	return there, nil
}

func (l *ins01Link) custodyListener(ctx context.Context, remote *ins01Remote, role ins01Role) (serviceinstall.UpgradeListener, error) {
	var zero serviceinstall.UpgradeListener
	if remote == nil || role != ins01Custodian && role != ins01ReadOnly && role != ins01Witness ||
		role.server() != l.local.public.Side || remote.pins[role] == ([32]byte{}) {
		return zero, errINS01Peer
	}
	socket, err := ins01Listen(ctx, role)
	if err != nil {
		return zero, errINS01Peer
	}
	if socket.Addr().String() != role.address() {
		socket.Close()
		return zero, errINS01Peer
	}
	return serviceinstall.UpgradeListener{Listener: socket, Identity: l.local.ids[role], Roots: remote.roots(), Peer: remote.pins[role]}, nil
}

// Provision before arming either client. A failed initialization is terminal,
// including failures after an empty private directory was created.
func (l *ins01Link) rollbackCustody(ctx context.Context, bundle serviceinstall.INS01ChildChannels, r upgradegrant.RollbackHeartbeatRegistration, digest string, observeUntil time.Time) (*ins01RollbackCustody, error) {
	if os.Getenv("SB_INS01_ACTION") != "peer-rollback-v1" || !ins01HealthActive(ctx) || !time.Now().Before(observeUntil) || observeUntil.After(r.Expires) || time.Now().Before(r.RollbackIntent) || !time.Now().Before(r.Expires) {
		return nil, errINS01Peer
	}
	scope, err := ins01CustodyScope(bundle, r, digest)
	if err != nil {
		return nil, errINS01Peer
	}
	remote, err := l.custodyPeers(bundle, r)
	if err != nil {
		return nil, errINS01Peer
	}
	end := time.Now().Add(30 * time.Second)
	if observeUntil.Before(end) {
		end = observeUntil
	}
	live, stop := context.WithDeadline(ctx, end)
	h := &ins01RollbackCustody{link: l, stop: stop, installed: l.local.public.Side == ins01Installed, scope: scope, review: digest, reg: r}
	h.store, err = serviceinstall.INS01OpenRollbackVault(r, h.installed)
	if err != nil {
		stop()
		return nil, errINS01Peer
	}
	armed := false
	defer func() {
		if !armed {
			h.close()
		}
	}()
	roles := []ins01Role{ins01Custodian, ins01ReadOnly}
	if !h.installed {
		roles = []ins01Role{ins01Witness}
		key := ins01ReadOnly
		h.reader = serviceinstall.UpgradeEndpoint{Address: key.address(), ServerName: key.name(), Roots: remote.roots(), Identity: l.local.ids[key], Peer: remote.pins[key]}
		if h.reader.Prepare(map[[32]byte]bool{r.Certificate: true}) != nil {
			return nil, errINS01Peer
		}
	}
	for _, role := range roles {
		ep, e := l.custodyListener(live, remote, role)
		if e != nil {
			return nil, errINS01Peer
		}
		done := make(chan error, 1)
		h.completion = append(h.completion, done)
		go func() {
			err := h.store.Serve(live, ep, role != ins01ReadOnly)
			if ep.Listener.Close() != nil || err != nil || !ins01HealthActive(live) {
				stop()
				done <- errINS01Peer
				return
			}
			done <- nil
		}()
	}
	if !ins01HealthActive(live) {
		return nil, errINS01Peer
	}
	armed = true
	return h, nil
}

func ins01HealthActive(ctx context.Context) bool {
	if ctx == nil || ctx.Err() != nil {
		return false
	}
	d, ok := ctx.Deadline()
	return ok && time.Now().Before(d)
}

func (h *ins01RollbackCustody) join() error {
	var result error
	for _, c := range h.completion {
		if <-c != nil {
			result = errINS01Peer
		}
	}
	h.completion = nil
	return result
}

func (h *ins01RollbackCustody) close() error {
	if h == nil || !h.closed.CompareAndSwap(false, true) {
		return errINS01Peer
	}
	h.stop()
	err := h.join()
	if h.store.Close() != nil || err != nil || !h.committed.Load() {
		return errINS01Peer
	}
	return nil
}

// Start a distinct, bounded post-CLI phase. No operation after this barrier
// can publish or extend a live review. Never continue from a failed request.
func (h *ins01RollbackCustody) settlementWindow(ctx context.Context, installed bool, f func(context.Context) error) error {
	if h == nil || h.link == nil || h.store == nil || h.installed != installed || !ins01HealthActive(ctx) ||
		h.closed.Load() || !h.opened.CompareAndSwap(false, true) {
		return errINS01Peer
	}
	step, stop := context.WithTimeout(ctx, 30*time.Second)
	defer stop()
	interrupt := context.AfterFunc(step, h.stop)
	defer interrupt()
	if h.join() != nil || h.store.Freeze(step) != nil || !ins01HealthActive(step) {
		return errINS01Peer
	}
	h.stop()
	if h.link.exchange(step, func() error { return f(step) }) != nil || h.store.Check(step) != nil ||
		!ins01HealthActive(step) || !h.committed.CompareAndSwap(false, true) {
		return errINS01Peer
	}
	return nil
}
