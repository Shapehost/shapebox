package hostruntime

import (
	"context"
	"errors"
	"time"
)

// Budget from Stop entry. The helper’s 25s drain and manager’s 35s close
// wait may already be running. Earlier guest shutdown and blocking calls
// can still delay cleanup beyond those limits.
const (
	persistentStopBudget   = 23 * time.Second
	persistentSourceBudget = 20 * time.Second
)

func persistentSourceContext(parent context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(parent, persistentSourceBudget)
}

// Read both complete sources afresh after syncing the retained disks.
// Neither worker may outlive Stop, including on failure or cancellation.
func verifyPersistentSources(ctx context.Context, p Profile) error {
	ctx, cancel := persistentSourceContext(ctx)
	defer cancel()
	results := collectDiskChecks(ctx, profileDiskCheck(p))
	return persistentSourceResult(ctx.Err(), results)
}

// verifyArtifact returns the exact context error when it stops reading.
// Require the shared budget to have expired too. A wrapped or joined
// deadline can hide a separate failure, as can looking only at root.
func persistentSourceResult(budgetErr error, results [2]error) error {
	if budgetErr == nil && results[0] == nil && results[1] == nil {
		return nil
	}
	if budgetErr == context.DeadlineExceeded {
		onlyDeadline := func(err error) bool { return err == nil || err == context.DeadlineExceeded }
		if onlyDeadline(results[0]) && onlyDeadline(results[1]) {
			return ErrPersistentSourceTimeout
		}
	}
	return errors.New("persistent source image changed or verification failed")
}
