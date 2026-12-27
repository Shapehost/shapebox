package hostruntime

import (
	"errors"
	"os"
)

// An attempted launch has no ordinary route. Until durable startup and
// manager transfer, only the source activity may populate this slot.
// Fleet shutdown waits for that activity before touching the child.
type damageAttempt struct {
	lock  *os.File
	child interface{ stopOwnedProcess() error }
}

// Process-only fencing preserves disks, cgroups, network and journals.
// Keep the handle for a retry if termination could not be established.
func (a *damageAttempt) fence() error {
	if a.child == nil {
		return nil
	}
	if err := a.child.stopOwnedProcess(); err != nil {
		return errors.Join(ErrRecoveryRequired, err)
	}
	a.child = nil
	return nil
}
