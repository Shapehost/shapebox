//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"context"
	"os"
)

// INS01InstallerLinks carries a single installed-host listener and two
// dedicated clients. Other roles are public pin pairs only. The caller
// keeps the listener and private health directory open through return.
type INS01InstallerLinks struct {
	Installer                          UpgradeListener
	Confirmation, Witness              UpgradeEndpoint
	Publication, ReadOnly, Observation [2][32]byte
}

func (b INS01InstallerLinks) bind(ctx context.Context, v ins01Instruction, health *os.File) (witnessChannels, error) {
	var zero witnessChannels
	if health == nil || !v.bounded() || b.Installer.Listener == nil || b.Installer.Listener.Addr().String() != "192.0.2.1:17502" ||
		b.Confirmation.Address != "192.0.2.2:17506" || b.Confirmation.ServerName != "ins01-6.test" ||
		b.Witness.Address != "192.0.2.2:17507" || b.Witness.ServerName != "ins01-7.test" {
		return zero, ErrRecoveryRequired
	}
	w := witnessChannels{
		listener: b.Installer, confirmation: b.Confirmation, custody: b.Witness,
		enrolled: v.Enrollment.Fingerprint, operatorCustody: b.Publication, confirmationCustody: b.ReadOnly, invocationObserver: b.Observation,
		node: v.Enrollment.Node, plan: v.Reviewed, dir: health,
	}
	out, _, err := w.freeze(ctx)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	return out, nil
}
