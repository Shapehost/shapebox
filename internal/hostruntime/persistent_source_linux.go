package hostruntime

import (
	"context"
	"errors"
	"time"
)

// Keep the final reads inside the helper's 25s handler drain and the
// manager's 35s close wait. These are cooperative deadlines. A blocked
// syscall can still delay cleanup. Leave room for the terminal journal.
const (
	persistentStopBudget   = 23 * time.Second
	persistentSourceBudget = 20 * time.Second
)

// Distinguish the local verification deadline without returning paths,
// digests or a caller timeout that could be mistaken for a lost request.
var errPersistentSourceTimeout = errors.New("persistent source image verification timed out")

func persistentSourceContext(parent context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(parent, persistentSourceBudget)
}

// Read both complete sources afresh after syncing the retained disks.
// Neither worker may outlive Stop, including on failure or cancellation.
func verifyPersistentSources(ctx context.Context, p Profile) error {
	ctx, cancel := persistentSourceContext(ctx)
	defer cancel()
	if err := verifyObservationDisks(ctx, p); err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return errPersistentSourceTimeout
		}
		return errors.New("persistent source image changed or verification failed")
	}
	return nil
}
