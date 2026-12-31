//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"context"
	"crypto/sha256"
	"os"
)

// INS01OwnerLinks are held by the service supervisor throughout the launch.
// Intent custody belongs to the operator guest. The process responsible for
// restoring the helper cannot act as its own invocation observer.
type INS01OwnerLinks struct {
	Observer UpgradeListener
	Intent   UpgradeEndpoint
	Issue    func(context.Context, INS01ChildKeys) (INS01ChildChannels, error)
}

func (l INS01OwnerLinks) bind(ctx context.Context, d *ins01LaunchDraft, owner, intent *os.File) (UpgradeListener, upgradeIntentArchive, error) {
	var zero UpgradeListener
	var none upgradeIntentArchive
	if ctx == nil || d == nil || l.Issue == nil || owner == nil || intent == nil || l.Observer.Listener == nil ||
		l.Observer.Listener.Addr().String() != "192.0.2.1:17503" || l.Intent.Address != "192.0.2.2:17508" || l.Intent.ServerName != "ins01-8.test" ||
		d.in.enrolled == ([32]byte{}) || !validHash(d.reviewed) || d.reviewed != d.scope.reviewed {
		return zero, none, ErrRecoveryRequired
	}
	observer, err := pinObservationListener(ctx, l.Observer, d.in.enrolled)
	if err != nil {
		return zero, none, ErrRecoveryRequired
	}
	local := sha256.Sum256(observer.Identity.Certificate[0])
	pins := map[[32]byte]bool{d.in.enrolled: true, observer.Peer: true, local: true}
	if len(pins) != 3 || l.Intent.Prepare(pins) != nil || len(pins) != 5 {
		return zero, none, ErrRecoveryRequired
	}
	a := upgradeIntentArchive{dir: intent, pin: IntentPinClient{Node: d.scope.node, Plan: d.reviewed, Open: l.Intent.OpenCustody}}
	if !a.provisioned(d.scope, owner) || upgradeReviewExpired(ctx) {
		return zero, none, ErrRecoveryRequired
	}
	return observer, a, nil
}
