//go:build integration

package machines

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5/stdlib"
)

// The store must not confirm a release when Commit fails. Use the same
// PostgreSQL fixture and SQL as the caller, but let the test choose whether
// the database rolls back or commits before the driver reports an error.
var errReleaseCommit = errors.New("injected missing commit acknowledgement")

type releaseConnector struct {
	driver.Connector
	commit bool
	skip   *atomic.Int64
}

func (c releaseConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return releaseConn{conn.(*stdlib.Conn), c.commit, c.skip}, nil
}

type releaseConn struct {
	*stdlib.Conn
	commit bool
	skip   *atomic.Int64
}

func (c releaseConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	tx, err := c.Conn.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	if c.skip.Add(-1) >= 0 {
		return tx, nil
	}
	return releaseTx{tx, c.commit}, nil
}

type releaseTx struct {
	driver.Tx
	commit bool
}

func (tx releaseTx) Commit() error {
	finish := tx.Tx.Rollback
	if tx.commit {
		finish = tx.Tx.Commit
	}
	if err := finish(); err != nil {
		return err
	}
	return errReleaseCommit
}

func unconfirmedRelease(t *testing.T, ctx context.Context, s *Store, commit bool) *Store {
	t.Helper()
	return unconfirmedAfter(t, ctx, s, commit, 0)
}

// Permit preliminary transactions before interrupting the target transaction.
func unconfirmedAfter(t *testing.T, ctx context.Context, s *Store, commit bool, skip int64) *Store {
	t.Helper()
	var remaining atomic.Int64
	remaining.Store(skip)
	conn, err := s.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fault := *s
	if err := conn.Raw(func(raw any) error {
		cfg := raw.(*stdlib.Conn).Conn().Config()
		fault.db = sql.OpenDB(releaseConnector{stdlib.GetConnector(*cfg), commit, &remaining})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fault.db.Close() })
	return &fault
}
