package machines

import (
	"context"
	"database/sql"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/upgradeevents"
)

// maintenanceUpgradeEvents runs with the node and capacity locked. A move
// to draining also permits resume, so it ends the full cordon. Return the
// invalidations to the caller for one commit with the triggering action.
func maintenanceUpgradeEvents(ctx context.Context, tx *sql.Tx, node, from, to string, change audit.Event) ([]audit.Event, error) {
	events := []audit.Event{change}
	if from != NodeModeCordoned || to == NodeModeCordoned {
		return events, nil
	}
	voids, err := upgradeevents.VoidCordonExit(ctx, tx, node)
	if err != nil {
		return nil, err
	}
	return append(events, voids...), nil
}
