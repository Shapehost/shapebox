package serviceinstall

import (
	"context"
	"database/sql"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"regexp"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// rebootHealthPins comes from retained pre-reboot authority and fresh
// local observations. Generation, BootID, HelperSHA256, NodeInvocation and
// RecoveredAt are needed only after the actual restored node starts.
type rebootHealthPins struct {
	Node, Schema, InstallSHA256, IssuerHeadSHA256, SourceGeneration string
	Generation, BootID, HelperSHA256, NodeInvocation                string
	Certificate                                                     [32]byte
	CertificateExpires, RecoveredAt                                 time.Time
}

// rebootHealth records a fresh installed POST and accepted restricted
// qualification. It does not settle a terminal report or reopen admission.
type rebootHealth struct {
	Sequence, Epoch                                 int64
	HeartbeatAt, AcceptedAt, CheckedAt              time.Time
	Generation, NodeInvocation, QualificationSHA256 string
}

var rebootSchema = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

func (p rebootHealthPins) binding() string {
	if !upgradeID.MatchString(p.Node) || !rebootSchema.MatchString(p.Schema) ||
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

func (p rebootHealthPins) fresh() bool {
	return p.binding() != "" && validHash(p.Generation) && p.Generation != p.SourceGeneration &&
		bootPattern.MatchString(p.BootID) && validHash(p.HelperSHA256) && upgradegrant.ValidServiceInvocation(p.NodeInvocation) &&
		!p.RecoveredAt.IsZero() && p.RecoveredAt.Location() == time.UTC && !p.RecoveredAt.After(time.Now()) &&
		p.RecoveredAt.Before(p.CertificateExpires)
}

func (b rebootBaseline) valid(p rebootHealthPins) bool {
	return b.within(p.CertificateExpires) && b.BindingSHA256 == p.binding()
}

type rebootHealthRow struct {
	at, heartbeat                    time.Time
	sequence, epoch                  int64
	generation, invocation           string
	capabilities                     []byte
	challenge, digest                string
	issued, expires, accepted, valid sql.NullTime
	receipt                          []byte
}

func (r rebootHealthRow) current(p rebootHealthPins) bool {
	return !r.at.IsZero() && !r.heartbeat.IsZero() && !r.at.Before(r.heartbeat) &&
		r.at.Before(p.CertificateExpires) && !r.at.After(time.Now().Add(5*time.Second)) &&
		r.sequence > 0 && r.epoch > 0 && len(r.capabilities) > 0 && len(r.capabilities) <= 16<<10
}

func (r rebootHealthRow) baseline(p rebootHealthPins, b rebootBaseline) bool {
	return b.valid(p) && r.current(p) && !r.at.Before(b.CapturedAt) && r.sequence == b.Sequence && r.epoch == b.Epoch &&
		r.generation == p.SourceGeneration && r.heartbeat.Equal(b.HeartbeatAt) && hash(r.capabilities) == b.CapabilitiesSHA256
}

func waitRebootHealth(ctx context.Context, p rebootHealthPins, b rebootBaseline, protect func(context.Context) error,
	read func(context.Context) (rebootHealthRow, error)) (rebootHealth, error) {
	var zero rebootHealth
	if upgradeReviewExpired(ctx) || !p.fresh() || !b.valid(p) || !p.RecoveredAt.After(b.CapturedAt) || protect == nil || read == nil {
		return zero, ErrRecoveryRequired
	}
	step, cancel := context.WithTimeout(ctx, 180*time.Second)
	defer cancel()
	step, expire := context.WithDeadline(step, p.CertificateExpires)
	defer expire()
	var posted *rebootHealthRow
	var previous rebootHealthRow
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
			return rebootHealth{r.sequence, r.epoch, r.heartbeat.UTC(), r.accepted.Time.UTC(), r.at.UTC(),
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

func (r rebootHealthRow) check(p rebootHealthPins, b rebootBaseline, posted *rebootHealthRow) (bool, error) {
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
