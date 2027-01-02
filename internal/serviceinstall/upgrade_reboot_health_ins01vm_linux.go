//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01interrupt && ins01reboot && !ins01rollback && !ins01fleet && !ins01crash

package serviceinstall

import (
	"context"
	"database/sql"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
)

type INS01RebootHealthPins = rebootHealthPins
type INS01RebootBaseline = rebootBaseline
type INS01RebootHealth = rebootHealth
type ins01RebootHealthRow = rebootHealthRow

// CaptureINS01RebootBaseline reads only the isolated test control plane.
// protect must continuously retain the interrupted attempt and source pins.
func CaptureINS01RebootBaseline(ctx context.Context, db *sql.DB, p INS01RebootHealthPins, protect func(context.Context) error) (INS01RebootBaseline, error) {
	var zero INS01RebootBaseline
	r, err := readINS01RebootHealth(ctx, db, p, protect)
	if err != nil || !r.current(p) || r.generation != p.SourceGeneration {
		return zero, ErrRecoveryRequired
	}
	b := INS01RebootBaseline{r.sequence, r.epoch, r.heartbeat.UTC(), r.at.UTC(), hash(r.capabilities), p.binding()}
	if !b.valid(p) {
		return zero, ErrRecoveryRequired
	}
	return b, nil
}

// CheckINS01RebootDrained requires the exact pre-reboot heartbeat to remain
// unchanged. Call before any restored node dispatch, under its start guard.
func CheckINS01RebootDrained(ctx context.Context, db *sql.DB, p INS01RebootHealthPins, b INS01RebootBaseline, protect func(context.Context) error) error {
	if !b.valid(p) {
		return ErrRecoveryRequired
	}
	r, err := readINS01RebootHealth(ctx, db, p, protect)
	if err != nil || !r.baseline(p, b) {
		return ErrRecoveryRequired
	}
	return nil
}

// WaitINS01RebootHealth observes the installed node's ordinary mTLS POST;
// it never registers, impersonates the node, or submits qualification. The
// caller brackets every sample with the same live helper/node generation
// through protect and retains the maintenance hold after this function.
func WaitINS01RebootHealth(ctx context.Context, db *sql.DB, p INS01RebootHealthPins, b INS01RebootBaseline, protect func(context.Context) error) (INS01RebootHealth, error) {
	if db == nil {
		return INS01RebootHealth{}, ErrRecoveryRequired
	}
	return waitRebootHealth(ctx, p, b, protect, func(step context.Context) (ins01RebootHealthRow, error) {
		return readINS01RebootHealth(step, db, p, protect)
	})
}

func readINS01RebootHealth(ctx context.Context, db *sql.DB, p INS01RebootHealthPins, protect func(context.Context) error) (ins01RebootHealthRow, error) {
	var zero, r ins01RebootHealthRow
	if upgradeReviewExpired(ctx) || db == nil || p.binding() == "" || !time.Now().Before(p.CertificateExpires) || protect == nil {
		return zero, ErrRecoveryRequired
	}
	// Reobserving the installed units includes file and process checks. Give
	// those the enclosing recovery deadline, keeping the SQL snapshot short.
	if protect(ctx) != nil || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	step, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	tx, err := db.BeginTx(step, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	defer tx.Rollback()
	var count int
	err = audit.INS01RebootHealth(step, tx, p.Schema, p.Node, p.Certificate, p.CertificateExpires, p.InstallSHA256, p.IssuerHeadSHA256).
		Scan(&r.at, &r.heartbeat, &r.sequence, &r.epoch, &r.generation, &r.invocation, &r.capabilities,
			&r.challenge, &r.digest, &r.issued, &r.expires, &r.accepted, &r.valid, &r.receipt, &count)
	if err != nil || count != 1 || tx.Commit() != nil || upgradeReviewExpired(step) {
		return zero, ErrRecoveryRequired
	}
	if protect(ctx) != nil || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	return r, nil
}
