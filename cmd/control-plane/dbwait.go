package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// INS-41: after a host reset, a co-located PostgreSQL may not accept
// connections when the control plane first starts. The shipped unit orders
// only after network-online.target, and its file is hash-pinned by the
// release-N build and install tools, so the ordering is handled here: the
// control plane waits a bounded time for the database before it migrates.
// The wait is not a substitute for systemd's Restart=on-failure, which still
// covers a database that stays down longer than the bound.
//
// These are variables only so the run() test can shorten them.
var (
	// databaseReadyBudget bounds the whole wait. It is kept below the unit's
	// TimeoutStopSec (60 s) so a stop during the wait is not escalated.
	databaseReadyBudget = 30 * time.Second
	// databaseReadyInterval is the pause between attempts.
	databaseReadyInterval = 500 * time.Millisecond
)

// sqlStateCannotConnectNow is PostgreSQL's "the database system is starting
// up" (and "shutting down"/"in recovery mode") rejection.
const sqlStateCannotConnectNow = "57P03"

// databaseNotReady reports whether a failed connection attempt may succeed
// later without operator action. The server answering with any SQLSTATE other
// than 57P03 (for example a bad password, an unknown role or database) is a
// configuration fault and is not retried, and neither is a server certificate
// that fails verification: a starting PostgreSQL refuses connections or
// answers 57P03, it does not present a different certificate. Every other
// error (refused, reset, missing Unix socket, timeout, name resolution, which
// can lag the network at boot) is a server that is not reachable yet.
func databaseNotReady(err error) bool {
	if err == nil {
		return false
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code == sqlStateCannotConnectNow
	}
	var verifyErr *tls.CertificateVerificationError
	var authorityErr x509.UnknownAuthorityError
	var hostnameErr x509.HostnameError
	var invalidErr x509.CertificateInvalidError
	if errors.As(err, &verifyErr) || errors.As(err, &authorityErr) || errors.As(err, &hostnameErr) || errors.As(err, &invalidErr) {
		return false
	}
	return true
}

// databaseWaiter is the startup readiness wait. Clock and sleep are fields so
// tests run without real time.
type databaseWaiter struct {
	ping     func(context.Context) error
	now      func() time.Time
	sleep    func(context.Context, time.Duration) error
	budget   time.Duration
	interval time.Duration
	log      io.Writer
}

func newDatabaseWaiter(ping func(context.Context) error, log io.Writer) databaseWaiter {
	return databaseWaiter{
		ping:     ping,
		now:      time.Now,
		sleep:    sleepContext,
		budget:   databaseReadyBudget,
		interval: databaseReadyInterval,
		log:      log,
	}
}

func sleepContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// wait pings until the database answers, a non-retryable error is returned,
// or the budget is spent. It returns nil on success and otherwise the last
// ping error. Error text is never logged: it can name the host and role.
func (w databaseWaiter) wait(ctx context.Context) error {
	deadline := w.now().Add(w.budget)
	waitCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	for attempt := 1; ; attempt++ {
		err := w.ping(waitCtx)
		if err == nil {
			if attempt > 1 {
				fmt.Fprintf(w.log, "database reachable after %d attempts\n", attempt)
			}
			return nil
		}
		if !databaseNotReady(err) {
			return err
		}
		if attempt == 1 {
			fmt.Fprintf(w.log, "database not reachable yet; retrying for up to %s\n", w.budget)
		}
		if !w.now().Add(w.interval).Before(deadline) {
			return err
		}
		if w.sleep(waitCtx, w.interval) != nil {
			return err
		}
	}
}
