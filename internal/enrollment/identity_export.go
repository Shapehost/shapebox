package enrollment

import (
	"context"
	"crypto/x509"
	"database/sql"
)

// LockIdentity authenticates a transport-verified certificate against current
// database identity under the node lock. Callers must obey quota/policy/node lock order.
func LockIdentity(ctx context.Context, tx *sql.Tx, leaf *x509.Certificate) (string, error) {
	id, _, _, _, e := lockIdentity(ctx, tx, leaf)
	return id, e
}
