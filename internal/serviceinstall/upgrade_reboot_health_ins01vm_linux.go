//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01interrupt && ins01reboot && !ins01rollback && !ins01fleet && !ins01crash

package serviceinstall

import (
	"context"
	"database/sql"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"math"
	"regexp"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// INS01RebootHealthPins comes from retained pre-reboot authority and fresh
// local observations. Generation, BootID, HelperSHA256, NodeInvocation and
// RecoveredAt are needed only after the actual restored node starts.
type INS01RebootHealthPins struct {
	Node, Schema, InstallSHA256, IssuerHeadSHA256, SourceGeneration string
	Generation, BootID, HelperSHA256, NodeInvocation                string
	Certificate                                                     [32]byte
	CertificateExpires, RecoveredAt                                 time.Time
}

// INS01RebootBaseline is captured before reboot while admission is closed.
// Retain these exact fields with the independently retained checkpoint.
type INS01RebootBaseline struct {
	Sequence, Epoch                   int64
	HeartbeatAt, CapturedAt           time.Time
	CapabilitiesSHA256, BindingSHA256 string
}

// INS01RebootHealth records a fresh installed POST and accepted restricted
// qualification. It does not settle a terminal report or reopen admission.
type INS01RebootHealth struct {
	Sequence, Epoch                                 int64
	HeartbeatAt, AcceptedAt, CheckedAt              time.Time
	Generation, NodeInvocation, QualificationSHA256 string
}

var ins01RebootSchema = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

func (p INS01RebootHealthPins) binding() string {
	if !upgradeID.MatchString(p.Node) || !ins01RebootSchema.MatchString(p.Schema) ||
		!validHash(p.InstallSHA256) || !validHash(p.IssuerHeadSHA256) || !validHash(p.SourceGeneration) ||
		p.Certificate == ([32]byte{}) || p.CertificateExpires.IsZero() || p.CertificateExpires.Location() != time.UTC {
		return ""
	}
	raw, err := json.Marshal(struct {
		Node, Schema, Install, Issuer, Generation string
		Certificate                               [32]byte
		Expires                                   time.Time
	}{p.Node, p.Schema, p.InstallSHA256, p.IssuerHeadSHA256, p.SourceGeneration, p.Certificate, p.CertificateExpires})
	if err != nil {
		return ""
	}
	return hash(raw)
}

func (p INS01RebootHealthPins) fresh() bool {
	return p.binding() != "" && validHash(p.Generation) && p.Generation != p.SourceGeneration &&
		bootPattern.MatchString(p.BootID) && validHash(p.HelperSHA256) && upgradegrant.ValidServiceInvocation(p.NodeInvocation) &&
		!p.RecoveredAt.IsZero() && p.RecoveredAt.Location() == time.UTC && !p.RecoveredAt.After(time.Now()) &&
		p.RecoveredAt.Before(p.CertificateExpires)
}

func (b INS01RebootBaseline) valid(p INS01RebootHealthPins) bool {
	return b.Sequence > 0 && b.Sequence < math.MaxInt64 && b.Epoch > 0 && b.Epoch < math.MaxInt64 &&
		!b.HeartbeatAt.IsZero() && b.HeartbeatAt.Location() == time.UTC && b.CapturedAt.Location() == time.UTC &&
		!b.CapturedAt.Before(b.HeartbeatAt) && b.CapturedAt.Before(b.HeartbeatAt.Add(2*time.Minute)) &&
		b.CapturedAt.Before(p.CertificateExpires) && validHash(b.CapabilitiesSHA256) &&
		b.BindingSHA256 != "" && b.BindingSHA256 == p.binding()
}

type ins01RebootHealthRow struct {
	at, heartbeat                    time.Time
	sequence, epoch                  int64
	generation, invocation           string
	capabilities                     []byte
	challenge, digest                string
	issued, expires, accepted, valid sql.NullTime
	receipt                          []byte
}

func (r ins01RebootHealthRow) current(p INS01RebootHealthPins) bool {
	return !r.at.IsZero() && !r.heartbeat.IsZero() && !r.at.Before(r.heartbeat) &&
		r.at.Before(p.CertificateExpires) && !r.at.After(time.Now().Add(5*time.Second)) &&
		r.sequence > 0 && r.epoch > 0 && len(r.capabilities) > 0 && len(r.capabilities) <= 16<<10
}

func (r ins01RebootHealthRow) baseline(p INS01RebootHealthPins, b INS01RebootBaseline) bool {
	return b.valid(p) && r.current(p) && !r.at.Before(b.CapturedAt) && r.sequence == b.Sequence && r.epoch == b.Epoch &&
		r.generation == p.SourceGeneration && r.heartbeat.Equal(b.HeartbeatAt) && hash(r.capabilities) == b.CapabilitiesSHA256
}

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
	return waitINS01RebootHealth(ctx, p, b, protect, func(step context.Context) (ins01RebootHealthRow, error) {
		return readINS01RebootHealth(step, db, p, protect)
	})
}

func waitINS01RebootHealth(ctx context.Context, p INS01RebootHealthPins, b INS01RebootBaseline, protect func(context.Context) error,
	read func(context.Context) (ins01RebootHealthRow, error)) (INS01RebootHealth, error) {
	var zero INS01RebootHealth
	if upgradeReviewExpired(ctx) || !p.fresh() || !b.valid(p) || !p.RecoveredAt.After(b.CapturedAt) || protect == nil || read == nil {
		return zero, ErrRecoveryRequired
	}
	step, cancel := context.WithTimeout(ctx, 180*time.Second)
	defer cancel()
	step, expire := context.WithDeadline(step, p.CertificateExpires)
	defer expire()
	var posted *ins01RebootHealthRow
	var previous ins01RebootHealthRow
	for !upgradeReviewExpired(step) {
		if protect(step) != nil {
			return zero, ErrRecoveryRequired
		}
		r, err := read(step)
		if err != nil || protect(step) != nil || upgradeReviewExpired(step) || r.at.Before(previous.at) {
			return zero, ErrRecoveryRequired
		}
		done, err := r.check(p, b, posted)
		if err != nil {
			return zero, ErrRecoveryRequired
		}
		if r.sequence == b.Sequence+1 {
			if posted == nil {
				copy := r
				posted = &copy
			}
			if previous.challenge != "" && previous.sequence == r.sequence &&
				(previous.challenge != r.challenge || previous.issued != r.issued || previous.expires != r.expires) {
				return zero, ErrRecoveryRequired
			}
		}
		if done {
			if protect(step) != nil || upgradeReviewExpired(step) {
				return zero, ErrRecoveryRequired
			}
			return INS01RebootHealth{r.sequence, r.epoch, r.heartbeat.UTC(), r.accepted.Time.UTC(), r.at.UTC(),
				r.generation, r.invocation, r.digest}, nil
		}
		previous = r
		select {
		case <-step.Done():
			return zero, ErrRecoveryRequired
		case <-time.After(50 * time.Millisecond):
		}
	}
	return zero, ErrRecoveryRequired
}

func (r ins01RebootHealthRow) check(p INS01RebootHealthPins, b INS01RebootBaseline, posted *ins01RebootHealthRow) (bool, error) {
	if !r.current(p) || !b.valid(p) || !p.fresh() {
		return false, ErrRecoveryRequired
	}
	if posted == nil && r.baseline(p, b) {
		return false, nil
	}
	if r.sequence != b.Sequence+1 || r.epoch != b.Epoch+1 || r.generation != p.Generation || r.invocation != p.NodeInvocation ||
		r.heartbeat.Before(p.RecoveredAt) || !r.at.Before(r.heartbeat.Add(2*time.Minute)) ||
		posted != nil && (!r.heartbeat.Equal(posted.heartbeat) || r.invocation != posted.invocation ||
			r.epoch != posted.epoch || hash(r.capabilities) != hash(posted.capabilities)) {
		return false, ErrRecoveryRequired
	}
	if r.challenge == "" {
		if r.digest != "" || r.issued.Valid || r.expires.Valid || r.accepted.Valid || r.valid.Valid || len(r.receipt) != 0 {
			return false, ErrRecoveryRequired
		}
		return false, nil
	}
	if !upgradegrant.ValidServiceInvocation(r.challenge) || !r.issued.Valid || !r.expires.Valid ||
		r.issued.Time.Before(r.heartbeat) || r.issued.Time.After(r.at) || !r.expires.Time.After(r.issued.Time) {
		return false, ErrRecoveryRequired
	}
	if !r.accepted.Valid && !r.valid.Valid && r.digest == "" && len(r.receipt) == 0 && r.at.Before(r.expires.Time) {
		return false, nil
	}
	if !r.accepted.Valid || !r.valid.Valid || r.accepted.Time.Before(r.issued.Time) || r.accepted.Time.After(r.at) ||
		!r.accepted.Time.Before(r.expires.Time) || !r.valid.Time.After(r.at) || !validHash(r.digest) || len(r.receipt) == 0 || len(r.receipt) > 64<<10 {
		return false, ErrRecoveryRequired
	}
	var receipt hostruntime.Receipt
	if jsonv2.Unmarshal(r.receipt, &receipt, jsonv2.RejectUnknownMembers(true)) != nil || !receipt.ValidQualificationEvidence() ||
		receipt.OperationID != r.challenge || receipt.GenerationSHA256 != p.Generation || receipt.HostGeneration.BootID != p.BootID ||
		receipt.HostGeneration.HelperSHA256 != p.HelperSHA256 || !receipt.Evidence.Network.PassedForProfile(receipt.HostGeneration.EffectiveRuntimeProfile()) ||
		receipt.StartedAt.Before(r.issued.Time) || receipt.CompletedAt.After(r.expires.Time) ||
		receipt.CompletedAt.After(r.accepted.Time.Add(5*time.Second)) || receipt.CompletedAt.Sub(receipt.StartedAt) > 2*time.Minute {
		return false, ErrRecoveryRequired
	}
	raw, err := json.Marshal(receipt)
	if err != nil || len(raw) > 32768 || hash(raw) != r.digest {
		return false, ErrRecoveryRequired
	}
	return true, nil
}

// The query requires maintenance without any tenant allocation in the
// dedicated sbins test database. Accepted evidence must have exactly one
// committed node_mtls audit event for this certificate and receipt. There is
// no upgrade coordination slot and no terminal settlement is inferred.
const ins01RebootHealthQuery = `WITH seen AS MATERIALIZED (SELECT clock_timestamp() AS at)
 SELECT seen.at,n.last_heartbeat_at,n.last_sequence,n.qualification_epoch,n.reported_generation,
 COALESCE(n.capabilities->>'service_invocation_id',''),n.capabilities::text,
 COALESCE(q.id,''),COALESCE(q.receipt_sha256,''),q.issued_at,q.expires_at,q.accepted_at,q.valid_until,q.receipt::text,count(*) OVER ()
 FROM nodes n CROSS JOIN seen
 JOIN node_certificates c ON c.node_id=n.id AND c.fingerprint=n.cert_fingerprint
 JOIN node_capacities d ON d.node_id=n.id
 JOIN node_upgrade_heads h ON h.node_id=n.id AND h.install_receipt_sha256=decode($5,'hex')
 LEFT JOIN node_qualifications q ON q.node_id=n.id AND q.epoch=n.qualification_epoch
 WHERE current_database()='sbins' AND session_user='root' AND current_user=session_user
 AND current_schema()::text=$1 AND NOT pg_is_in_recovery() AND current_setting('transaction_read_only')='on'
 AND n.id=$2 AND n.revoked_at IS NULL AND n.state='Validating' AND n.upgrade_heartbeat IS NULL
 AND c.status='active' AND c.fingerprint=$3 AND c.serial=n.cert_serial AND c.not_after=n.cert_not_after
 AND c.not_after=$4 AND c.not_before<=n.last_heartbeat_at AND c.not_after>seen.at
 AND n.capabilities->>'host_generation_sha256'=n.reported_generation
 AND NOT (n.capabilities ? 'service_upgrade') AND h.sequence=1 AND h.head_sha256=decode($6,'hex')
 AND d.maintenance AND NOT d.drain_only AND NOT EXISTS(SELECT FROM machines) AND NOT EXISTS(SELECT FROM machine_reservations)
 AND (q.id IS NULL OR (q.generation_sha256=n.reported_generation AND q.retired_at IS NULL))
 AND ((q.accepted_at IS NULL AND n.qualification_id IS NULL AND n.qualification_valid_until IS NULL)
 OR (q.accepted_at IS NOT NULL AND n.qualification_id=q.id AND n.qualification_valid_until=q.valid_until
 AND octet_length(q.receipt::text)<=65536 AND 1=(SELECT count(*) FROM audit_events a
 WHERE a.action='qualification.accept' AND a.actor_kind='node' AND a.actor_id=n.id
 AND a.authn_method='node_mtls' AND a.node_cert_fingerprint=c.fingerprint
 AND a.target_kind='node' AND a.target_id=n.id AND a.outcome='succeeded' AND a.occurred_at BETWEEN q.accepted_at AND seen.at
 AND a.details=jsonb_build_object('challenge_id',q.id,'receipt_sha256',q.receipt_sha256,'generation_sha256',n.reported_generation))))
 LIMIT 1`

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
	err = tx.QueryRowContext(step, ins01RebootHealthQuery, p.Schema, p.Node, p.Certificate[:], p.CertificateExpires, p.InstallSHA256, p.IssuerHeadSHA256).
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
