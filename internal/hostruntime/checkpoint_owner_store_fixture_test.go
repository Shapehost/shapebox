package hostruntime

import (
	"os"
	"path/filepath"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// testOwnedStore is a fixture's mutable checkpoint store. Fixtures write store
// state the way managers do: under the owner workspace lock (CKP-16).
type testOwnedStore struct {
	*checkpoint.Store
	taken *os.File // the owner lock this fixture took; Close releases it
}

func (s *testOwnedStore) Close() error {
	e := s.Store.Close()
	if s.taken != nil {
		s.taken.Close()
		s.taken = nil
	}
	return e
}

// openTestOwnedCheckpointStore takes the owner lock of root's workspace for a
// fixture with no manager holding it, and releases it on Close.
func openTestOwnedCheckpointStore(root string) (*testOwnedStore, error) {
	return openTestOwnedCheckpointStoreHeld(nil, root)
}

// openTestOwnedCheckpointStore borrows m's owner lock when m holds it, and
// otherwise takes it for the fixture until Close.
func (m *PersistentManager) openTestOwnedCheckpointStore() (*testOwnedStore, error) {
	return openTestOwnedCheckpointStoreHeld(m.lock, filepath.Join(m.p.Workspace, "checkpoint-artifacts"))
}

func openTestOwnedCheckpointStoreHeld(held *os.File, root string) (*testOwnedStore, error) {
	if filepath.Base(root) != "checkpoint-artifacts" {
		return nil, ErrInvalid
	}
	workspace := filepath.Dir(root)
	lock, taken := held, (*os.File)(nil)
	if lock == nil {
		var e error
		if lock, e = persistentLock(workspace); e != nil {
			return nil, e
		}
		taken = lock
	}
	s, e := openOwnedCheckpointStore(lock, workspace)
	if e != nil {
		if taken != nil {
			taken.Close()
		}
		return nil, e
	}
	return &testOwnedStore{Store: s, taken: taken}, nil
}
