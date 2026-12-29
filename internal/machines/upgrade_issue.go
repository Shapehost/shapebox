package machines

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"github.com/shapehost/shapebox/migrations"
)

// upgradeIssueEvidence is internal only. The caller must independently
// authenticate the installation, issuer prefix and current head, execution
// key and release catalog. No API accepts these pins from a request.
type upgradeIssueEvidence struct {
	Head    upgradeAppendHead
	session *upgradeSessionAttempt
	// VerifyGenesis runs outside SQL locks before any first grant.
	VerifyGenesis func(context.Context) (upgradegrant.GenesisLease, error)
	// Refresh verifies extension of Head using independent witness evidence
	// outside database locks. It cannot authorize a new issuance.
	Refresh                      func(context.Context, upgradeAppendHead) (upgradeAppendHead, error)
	Source                       hostruntime.HostGeneration
	Pins                         upgradeReleasePins
	Manifest, Signature, Archive string
}

// issueUpgrade is the transaction boundary for one already reviewed request.
// Keep the original result available on retry even if the archive has since
// disappeared. Never hold a PostgreSQL lock while reading an archive.
func (s *Store) issueUpgrade(ctx context.Context, actor, key string, req upgradeIssueRequest, evidence upgradeIssueEvidence) ([]byte, error) {
	digest, err := req.digest()
	if err != nil || !commandID.MatchString(actor) || !text(key, 256) || req.InstallSHA256 != evidence.Head.InstallSHA256 ||
		evidence.Head.KeyID == "" || evidence.Head.KeyID != s.signer.KeyID() || evidence.Head.PublicKey != s.signer.PublicKey() {
		return nil, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var target *upgradeReleaseTarget
	for attempt := 0; attempt < 3; attempt++ {
		var raw []byte
		if target != nil && evidence.Head.Sequence == 0 {
			raw, err = s.issueFirstUpgrade(ctx, actor, key, digest, req, evidence, target)
		} else {
			raw, err = s.issueUpgradeTx(ctx, actor, key, digest, req, evidence, target, nil)
		}
		if errors.Is(err, errUpgradeHeadChanged) {
			return s.replayAdvancedUpgrade(ctx, actor, key, digest, req, evidence)
		}
		if !errors.Is(err, errUpgradeArchiveRequired) {
			var pg *pgconn.PgError
			if attempt == 1 && errors.As(err, &pg) && pg.Code == "23505" && pg.ConstraintName == "issuer_request_key" {
				// Only resolve the winner. Do not retry signing on a conflict.
				target = nil
				continue
			}
			return raw, err
		}
		if attempt != 0 {
			return nil, ErrConflict
		}
		if evidence.Pins.SecurityFloor == nil || evidence.Pins.ManifestSHA256 != req.ManifestSHA256 || evidence.Source.SHA256() != req.GenerationSHA256 {
			return nil, ErrConflict
		}
		floor := *evidence.Pins.SecurityFloor
		evidence.Pins.SecurityFloor = &floor
		publisher := base64.RawURLEncoding.EncodeToString(evidence.Pins.Publisher)
		if publisher == evidence.Head.PublicKey {
			return nil, ErrConflict
		}
		for _, retired := range s.retiredExecutionKeys {
			if publisher == retired {
				return nil, ErrConflict
			}
		}
		v, err := verifyUpgradeRelease(ctx, evidence.Manifest, evidence.Signature, evidence.Archive, evidence.Pins)
		if err != nil {
			return nil, err
		}
		target = &v
	}
	return nil, ErrConflict
}

// An issuer may advance while a first caller waits for the installation
// lock or while a subsequent caller waits for the database head. In either
// case a new authenticated checkpoint permits one replay lookup only.
func (s *Store) replayAdvancedUpgrade(ctx context.Context, actor, key, digest string, req upgradeIssueRequest, evidence upgradeIssueEvidence) ([]byte, error) {
	if evidence.Refresh == nil {
		return nil, ErrConflict
	}
	old := evidence.Head
	next, err := evidence.Refresh(ctx, old)
	if err != nil {
		return nil, err
	}
	if next.InstallSHA256 != old.InstallSHA256 || next.KeyID != old.KeyID || next.PublicKey != old.PublicKey ||
		next.Sequence <= old.Sequence || next.CanonicalBytes <= old.CanonicalBytes {
		return nil, ErrConflict
	}
	evidence.Head = next
	// Retry only the original lookup, once. A different winner never
	// permits another signature under stale evidence.
	raw, err := s.issueUpgradeTx(ctx, actor, key, digest, req, evidence, nil, nil)
	if errors.Is(err, errUpgradeArchiveRequired) || errors.Is(err, errUpgradeHeadChanged) {
		return nil, ErrConflict
	}
	return raw, err
}

var errUpgradeHeadChanged = errors.New("upgrade head changed during review")
var errUpgradeArchiveRequired = errors.New("new upgrade needs verified release")

func (s *Store) issueUpgradeTx(ctx context.Context, actor, key, digest string, req upgradeIssueRequest, e upgradeIssueEvidence, target *upgradeReleaseTarget, genesis *upgradeGenesis) ([]byte, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := migrations.LockUpgradeSchema(ctx, tx); err != nil {
		return nil, err
	}
	var sessionEnd time.Time
	if e.session != nil {
		sessionEnd, err = heartbeatOperator(ctx, tx, e.session.principal, e.session.maxAge)
		if err != nil {
			return nil, err
		}
	}
	l, err := lockUpgradeMaintenance(ctx, tx, actor, req.NodeID)
	if err != nil {
		return nil, err
	}
	// Compare with the independently trusted head, including on replay. A
	// concurrently advanced head requires a fresh review before retry.
	var current bool
	err = tx.QueryRowContext(ctx, `SELECT sequence=$3 AND canonical_bytes=$4 AND encode(head_sha256,'hex')=$5 AND encode(key_id,'hex')=$6
 FROM node_upgrade_heads WHERE node_id=$1 AND install_receipt_sha256=decode($2,'hex') FOR UPDATE`, req.NodeID, req.InstallSHA256, e.Head.Sequence, e.Head.CanonicalBytes, e.Head.HeadSHA256, e.Head.KeyID).Scan(&current)
	if err == nil && !current {
		return nil, errUpgradeHeadChanged
	}
	missing := errors.Is(err, sql.ErrNoRows)
	if err != nil && !missing {
		return nil, err
	}
	if missing && e.Head.Sequence != 0 {
		return nil, ErrConflict
	}
	// A pre-provisioned empty row proves no more than an absent row.
	if e.Head.Sequence == 0 {
		if e.VerifyGenesis == nil || e.Head.CanonicalBytes != 0 {
			return nil, ErrConflict
		}
		if target == nil {
			return nil, errUpgradeArchiveRequired
		}
		if genesis == nil || !genesis.matches(req, e.Head) {
			return nil, ErrConflict
		}
		if missing {
			if err := l.registerGenesis(ctx, *genesis); err != nil {
				return nil, err
			}
		}
	}
	if raw, hit, err := l.replayReviewedUpgrade(ctx, key, digest, req.InstallSHA256, e.Head.PublicKey, e.session); err != nil || hit {
		return raw, err
	}
	if target == nil {
		return nil, errUpgradeArchiveRequired
	}
	if _, err := readUpgradeHistory(ctx, tx, req.NodeID, req.InstallSHA256, e.Head.KeyID); err != nil {
		return nil, err
	}
	floor, err := migrations.ReadSecurityFloor(ctx, tx)
	if err != nil {
		return nil, err
	}
	if e.Pins.CPSchemaVersion != int(migrations.Version) || floor.Floor > *e.Pins.SecurityFloor || target.ManifestSHA256 != req.ManifestSHA256 {
		return nil, ErrConflict
	}
	plan, artifacts, err := l.assessBinaryUpgrade(ctx, e.Source, req.PolicyID, target.HelperSHA256)
	if err == errUpgradeTargetPolicy || err == errUpgradeMaintenancePolicy {
		if e.session != nil {
			now, err := l.issueTime(ctx)
			if err != nil {
				return nil, err
			}
			if genesis != nil && !genesis.current(ctx, now) {
				return nil, ErrConflict
			}
			if _, err := heartbeatOperator(ctx, tx, e.session.principal, e.session.maxAge); err != nil {
				return nil, err
			}
			if err := tx.Rollback(); err != nil {
				return nil, err
			}
			e.session.policyRefused = ctx.Err() == nil && (genesis == nil || genesis.live(ctx))
		}
		return nil, ErrConflict
	}
	if err != nil {
		return nil, err
	}
	if plan.ReportedGenerationSHA256 != req.GenerationSHA256 {
		return nil, ErrConflict
	}
	grant, err := id()
	if err != nil {
		return nil, err
	}
	now, until, err := l.issueWindow(ctx)
	if err != nil {
		return nil, err
	}
	if genesis != nil && !genesis.current(ctx, now) {
		return nil, ErrConflict
	}
	if e.session != nil {
		if _, err := heartbeatOperator(ctx, tx, e.session.principal, e.session.maxAge); err != nil {
			return nil, err
		}
	}
	signed, err := s.signer.SignUpgrade(upgradegrant.Payload{
		Version: 1, ID: grant, KeyID: e.Head.KeyID, Class: "ii", NodeID: req.NodeID, GenerationSHA256: req.GenerationSHA256,
		ManifestSHA256: req.ManifestSHA256, PolicyID: req.PolicyID, Artifacts: artifacts, MaintenanceMode: plan.MaintenanceMode,
		UpgradeAllowed: plan.Upgrade.Allowed, StoppedMachines: plan.RetainedDisks, CPSchemaVersion: e.Pins.CPSchemaVersion,
		CPRelease: e.Pins.CPRelease, PreviousRelease: e.Pins.PreviousRelease, IssuedAt: now, ExpiresAt: now.Add(time.Duration(req.ValiditySeconds) * time.Second),
	})
	if err != nil {
		return nil, err
	}
	// appendUpgrade also caps the window at the signed grant expiry.
	if genesis != nil && genesis.reviewUntil().Before(until) {
		until = genesis.reviewUntil()
	}
	if e.session != nil {
		if sessionEnd.Before(until) {
			until = sessionEnd
		}
		// Waiting for the audit head cannot extend the caller's review.
		if end, ok := ctx.Deadline(); ok && end.Before(until) {
			until = end
		}
	}
	return l.appendUpgrade(ctx, e.Head, key, digest, signed, until)
}
