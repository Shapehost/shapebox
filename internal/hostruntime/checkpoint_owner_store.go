package hostruntime

import (
	"os"
	"path/filepath"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// openOwnedCheckpointStore opens the manager workspace's checkpoint store for
// mutation. The store accepts only a proof that m.lock, the owner workspace
// lock taken by persistentProfileLock, is held now, and every mutation
// re-proves it (CKP-16). Read-only callers use checkpoint.OpenReader.
func (m *PersistentManager) openOwnedCheckpointStore() (*checkpoint.Store, error) {
	return openOwnedCheckpointStore(m.lock, m.p.Workspace)
}

func openOwnedCheckpointStore(lock *os.File, workspace string) (*checkpoint.Store, error) {
	owner, e := checkpoint.ProveOwnerLock(lock)
	if e != nil {
		return nil, e
	}
	return checkpoint.Open(filepath.Join(workspace, "checkpoint-artifacts"), owner)
}
