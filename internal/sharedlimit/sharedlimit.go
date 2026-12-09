// Package sharedlimit enforces request-rate budgets in PostgreSQL, so every
// control-plane process charges one budget and a restart does not refill it
// (migration 0065, docs/operator/request-limits.md#shared-budgets).
//
// It is the second tier: callers charge their in-process limiter first, so a
// flood that the in-process limiter refuses never reaches the database, and
// only requests that would do database work anyway pay one extra round trip.
//
// Each budget cell is a token bucket stored as a theoretical arrival time
// (GCRA). One statement charges up to maxCharges cells in order; a later cell
// is charged only when every earlier one admitted, exactly like the
// in-process limiters charge an address before an account. The statement is a
// primary-key upsert per cell and never scans the table.
//
// Rows are bounded. Keys an attacker chooses (addresses, submitted account
// identifiers) map into Class.Slots cells per class through a keyed digest
// (HMAC-SHA256 with a per-installation secret held in the database), so an
// address flood creates at most Slots rows and nobody can pick a key that
// lands in a chosen victim's cell. Keys only authenticated users create (user
// ids) use the full 63-bit digest. Rows of full buckets are deleted by a
// bounded background sweep. No row stores an address, identifier or user id.
//
// The database clock (now()) is the only clock, so processes with skewed
// clocks still share one budget exactly.
package sharedlimit

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/ratelimit"
)

// Class is one shared budget. ID is stored in the database and must stay
// stable across releases.
type Class struct {
	ID   int16
	Name string
	Rate ratelimit.Rate
	// Slots aggregates keys into at most Slots cells (the row bound of the
	// class). Zero keys each value by its 63-bit digest; use it only for keys
	// an attacker cannot mint (user ids).
	Slots uint64
	// FailOpen admits the request when the database cannot answer (the
	// in-process tier still applies). Otherwise the caller must refuse.
	FailOpen bool
}

// Charge is one cell to charge: a class and a key within it.
type Charge struct {
	Class Class
	Key   string
}

// Result reports the decision. When Admitted is false, Refused is the index
// of the charge that refused and RetryAfter how long until that cell admits
// one request.
type Result struct {
	Admitted   bool
	Refused    int
	RetryAfter time.Duration
}

const (
	// Timeout bounds one Admit, including waiting for a pool connection.
	Timeout = time.Second
	// maxCharges bounds the statement size.
	maxCharges = 4
	// sweepEvery and sweepBatch bound background deletion of full buckets.
	sweepEvery = time.Minute
	sweepBatch = 1000
	// MaxRefill bounds how long one class takes to refill from empty (burst
	// emission intervals). It keeps every interval and timestamp the charge
	// statement computes far inside PostgreSQL's ranges: a slower rate would
	// make every charge of the class fail with "interval out of range", which
	// silently disables a fail-open class.
	MaxRefill = 366 * 24 * time.Hour
)

// ValidRate reports whether r is a valid shared rate: a valid ratelimit.Rate
// that refills from empty within MaxRefill.
func ValidRate(r ratelimit.Rate) error {
	if err := r.Validate(); err != nil {
		return err
	}
	if !(interval(r)*r.Burst <= float64(MaxRefill/time.Microsecond)) {
		return errors.New("shared rate must refill from empty within 366 days (burst / per_second)")
	}
	return nil
}

// ErrUnavailable wraps every database failure of Admit.
var ErrUnavailable = errors.New("shared request limit unavailable")

// Limiter charges shared budgets. It is safe for concurrent use and touches
// the database only inside Admit and its sweep.
type Limiter struct {
	db *sql.DB

	mu        sync.Mutex
	salt      []byte
	lastSweep time.Time
	sweeping  bool

	calls, failures atomic.Int64
}

// New returns a limiter on db. It does not touch the database.
func New(db *sql.DB) *Limiter { return &Limiter{db: db} }

// Calls is the number of Admit calls that reached the database, and Failures
// how many of them failed. They exist for tests and diagnostics.
func (l *Limiter) Calls() int64    { return l.calls.Load() }
func (l *Limiter) Failures() int64 { return l.failures.Load() }

// interval is the GCRA emission interval in microseconds, rounded up so the
// shared rate never exceeds the configured one.
func interval(r ratelimit.Rate) float64 { return math.Ceil(1e6 / r.PerSecond) }

func (l *Limiter) key(ctx context.Context) ([]byte, error) {
	l.mu.Lock()
	salt := l.salt
	l.mu.Unlock()
	if salt != nil {
		return salt, nil
	}
	if err := l.db.QueryRowContext(ctx, `SELECT salt FROM request_limit_secret WHERE singleton`).Scan(&salt); err != nil {
		return nil, err
	}
	if len(salt) != 32 {
		return nil, errors.New("invalid request limit secret")
	}
	l.mu.Lock()
	l.salt = salt
	l.mu.Unlock()
	return salt, nil
}

// Slot returns the cell of key in class c under salt.
func Slot(salt []byte, c Class, key string) int64 {
	m := hmac.New(sha256.New, salt)
	var id [2]byte
	binary.BigEndian.PutUint16(id[:], uint16(c.ID))
	m.Write(id[:])
	m.Write([]byte(key))
	v := binary.BigEndian.Uint64(m.Sum(nil)[:8]) >> 1
	if c.Slots > 0 {
		v %= c.Slots
	}
	return int64(v)
}

var statements [maxCharges + 1]string

func init() {
	for n := 1; n <= maxCharges; n++ {
		statements[n] = statement(n)
	}
}

// statement charges n cells in order. Cell i is inserted (first use) or
// advanced only when cell i-1 admitted. ON CONFLICT DO UPDATE locks the row
// and re-evaluates the condition on its latest version, so concurrent
// processes serialize per cell and never overspend. The final row reports,
// per cell, whether it admitted and its previous arrival time relative to
// now() (for Retry-After of the refusing cell).
func statement(n int) string {
	var b strings.Builder
	b.WriteString("WITH ")
	for i := 0; i < n; i++ {
		p := 4 * i
		class, slot, step, limit := p+1, p+2, p+3, p+4
		guard := ""
		if i > 0 {
			guard = fmt.Sprintf(" WHERE EXISTS (SELECT 1 FROM c%d)", i-1)
		}
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, `c%[1]d AS (INSERT INTO request_limit_cells AS c(class, slot, tat) SELECT $%[2]d::smallint, $%[3]d::bigint, now() + $%[4]d::float8 * interval '1 microsecond'%[6]s
 ON CONFLICT (class, slot) DO UPDATE SET tat = greatest(c.tat, now()) + $%[4]d::float8 * interval '1 microsecond'
 WHERE greatest(c.tat, now()) + $%[4]d::float8 * interval '1 microsecond' <= now() + $%[5]d::float8 * interval '1 microsecond'
 RETURNING 1)`, i, class, slot, step, limit, guard)
	}
	b.WriteString(" SELECT ")
	for i := 0; i < n; i++ {
		p := 4 * i
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, `(SELECT count(*) FROM c%[1]d), (SELECT extract(epoch FROM greatest(r.tat, now()) - now())::float8 FROM request_limit_cells r WHERE r.class = $%[2]d::smallint AND r.slot = $%[3]d::bigint)`, i, p+1, p+2)
	}
	return b.String()
}

// Admit charges every charge in order inside one statement (one round trip
// once the digest key is cached). A database failure returns an error that
// wraps ErrUnavailable; the caller applies the class policy (FailOpen).
func (l *Limiter) Admit(ctx context.Context, charges ...Charge) (Result, error) {
	if len(charges) == 0 || len(charges) > maxCharges {
		return Result{}, errors.New("sharedlimit: 1..4 charges required")
	}
	for i, c := range charges {
		if c.Class.ID < 1 || ValidRate(c.Class.Rate) != nil {
			return Result{}, errors.New("sharedlimit: invalid class")
		}
		// One statement must not upsert a cell twice (PostgreSQL cannot
		// order two data-modifying CTEs on one row), and two keys of one
		// class may share a slot.
		for _, d := range charges[:i] {
			if d.Class.ID == c.Class.ID {
				return Result{}, errors.New("sharedlimit: class charged twice")
			}
		}
	}
	l.calls.Add(1)
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	result, err := l.admit(ctx, charges)
	if err != nil {
		l.failures.Add(1)
		return Result{}, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	l.maybeSweep()
	return result, nil
}

func (l *Limiter) admit(ctx context.Context, charges []Charge) (Result, error) {
	salt, err := l.key(ctx)
	if err != nil {
		return Result{}, err
	}
	args := make([]any, 0, 4*len(charges))
	for _, c := range charges {
		step := interval(c.Class.Rate)
		args = append(args, c.Class.ID, Slot(salt, c.Class, c.Key), step, step*c.Class.Rate.Burst)
	}
	counts := make([]int64, len(charges))
	ahead := make([]sql.NullFloat64, len(charges))
	dst := make([]any, 0, 2*len(charges))
	for i := range charges {
		dst = append(dst, &counts[i], &ahead[i])
	}
	if err = l.db.QueryRowContext(ctx, statements[len(charges)], args...).Scan(dst...); err != nil {
		return Result{}, err
	}
	for i, c := range charges {
		if counts[i] == 1 {
			continue
		}
		// The refusing cell was not advanced: it needs greatest(tat, now) +
		// step - limit to pass, i.e. ahead + step - burst*step from now.
		step := interval(c.Class.Rate) / 1e6
		wait := ahead[i].Float64 + step - step*c.Class.Rate.Burst
		if wait < 0 {
			wait = 0
		}
		return Result{Refused: i, RetryAfter: time.Duration(wait * float64(time.Second))}, nil
	}
	return Result{Admitted: true, Refused: -1}, nil
}

// maybeSweep deletes at most sweepBatch rows of full buckets, at most once per
// sweepEvery per process, in the background. Deleting a full bucket is
// indistinguishable from keeping it; the tat condition is re-evaluated on a
// row another process advanced concurrently, so a live cell is never deleted.
func (l *Limiter) maybeSweep() {
	l.mu.Lock()
	if l.sweeping || time.Since(l.lastSweep) < sweepEvery {
		l.mu.Unlock()
		return
	}
	l.sweeping, l.lastSweep = true, time.Now()
	l.mu.Unlock()
	go func() {
		defer func() {
			l.mu.Lock()
			l.sweeping = false
			l.mu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		l.Sweep(ctx)
	}()
}

// Sweep deletes up to sweepBatch rows whose bucket is full and reports how
// many it deleted. It never waits for a row lock: a cell a charge holds is
// skipped (SKIP LOCKED). Waiting would deadlock with a two-cell charge that
// holds the address cell and waits for an account cell the sweep already
// deleted, and PostgreSQL would abort one of them (a login refused 503).
// FOR UPDATE re-evaluates tat on the latest row version.
func (l *Limiter) Sweep(ctx context.Context) (int64, error) {
	res, err := l.db.ExecContext(ctx, `DELETE FROM request_limit_cells WHERE (class, slot) IN (SELECT class, slot FROM request_limit_cells WHERE tat <= now() LIMIT $1 FOR UPDATE SKIP LOCKED) AND tat <= now()`, sweepBatch)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
