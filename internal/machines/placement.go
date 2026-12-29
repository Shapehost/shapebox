package machines

import (
	"context"
	"database/sql"
	"errors"
)

// Bound the candidate buffer without treating a large pool as exhausted.
// The inventory filter only narrows discovery. Each fit still needs a fresh
// check under the node and capacity locks, including after any lock wait.
func selectPlacement(ctx context.Context, tx *sql.Tx, pool string, fits func(string, bool) (string, bool, error)) (string, string, error) {
	const pageSize = 128
	var after string
	contended := false
	for {
		rows, err := tx.QueryContext(ctx, `SELECT n.id FROM nodes n
 JOIN node_capacities c ON c.node_id=n.id
 JOIN node_inventory v ON v.id=n.id
 WHERE n.pool=$1 AND NOT c.maintenance AND n.id>$2
 AND v.state='Ready' AND v.readiness_scope='linux_microvm'
 ORDER BY n.id LIMIT $3`, pool, after, pageSize)
		if err != nil {
			return "", "", err
		}
		page := make([]string, 0, pageSize)
		for rows.Next() {
			var id string
			if err = rows.Scan(&id); err != nil {
				rows.Close()
				return "", "", err
			}
			page = append(page, id)
		}
		if err = rows.Err(); err != nil {
			rows.Close()
			return "", "", err
		}
		rows.Close()
		for _, candidate := range page {
			var locked string
			err = tx.QueryRowContext(ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE SKIP LOCKED`, candidate).Scan(&locked)
			if errors.Is(err, sql.ErrNoRows) {
				// A skipped node can justify a retry but can never win this attempt.
				if !contended {
					_, ok, err := fits(candidate, false)
					if err != nil {
						return "", "", err
					}
					contended = ok
				}
				continue
			}
			if err != nil {
				return "", "", err
			}
			generation, ok, err := fits(candidate, true)
			if err != nil {
				return "", "", err
			}
			if ok {
				return candidate, generation, nil
			}
		}
		if len(page) < pageSize {
			break
		}
		after = page[len(page)-1]
	}
	if contended {
		return "", "", errPlacementContended
	}
	return "", "", ErrNoCapacity
}
