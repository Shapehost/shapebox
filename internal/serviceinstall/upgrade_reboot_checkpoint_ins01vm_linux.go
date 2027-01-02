//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01interrupt && ins01reboot && !ins01crash && !ins01rollback && !ins01fleet

package serviceinstall

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"maps"
	"os"
	"time"
)

// This observation belongs to the supervising test process. It is never a
// launch ticket. Its digest must leave the guest before shutdown and be
// supplied independently on the next boot together with the operator pin.
// Do not persist the node key, enrollment document, login or session.
const (
	rebootDirectory = "/root/ins01vm/launch-reboot"
	rebootFile      = "swapped.json"
	rebootLimit     = 384 << 10
)

type rebootFilePins struct {
	Backups, Live  [5]upgradeJournalStamp
	Config         upgradeJournalStamp
	Parents        [3]upgradeJournalStamp
	Source, Target [2]upgradeJournalStamp
}

func rebootFiles(f observedFilePins) rebootFilePins {
	return rebootFilePins{f.backups, f.live, f.config, f.releases.parents, f.releases.installed, f.releases.target}
}

type rebootCheckpoint struct {
	Version                          int
	Stop                             INS01Interrupted
	Historical, Trust, Owner, Issuer string
	OwnerStamp                       upgradeJournalStamp
	Intent                           reservedUpgradeIntent
	Times                            [7]time.Time
	Stamps                           map[string]upgradeJournalStamp
	Files                            rebootFilePins
	Agent, Identity                  upgradeJournalStamp
	IdentitySHA256                   string
	Certificate                      [32]byte
	InitialPlan, Preflight           string
	PreviousHelper, PreviousNode     string
	Baseline                         INS01RebootBaseline
}

func (c *rebootCheckpoint) healthPins(p upgradeHistoricalProof, schema string) INS01RebootHealthPins {
	return INS01RebootHealthPins{Node: p.NodeID, Schema: schema, InstallSHA256: p.HeadReceiptSHA256,
		IssuerHeadSHA256: hash([]byte(c.Issuer)), SourceGeneration: p.Generation.SHA256(), HelperSHA256: ins01CycleAgent,
		Certificate: c.Certificate, CertificateExpires: p.CertificateExpires}
}

func readRebootEntry(dir *os.File, name string, max int64) ([]byte, retirementStamp, error) {
	var raw []byte
	d, ok := ownerDirectoryStamp(dir)
	if !ok || !rollbackRootMatches(dir, dir.Name()) {
		return nil, retirementStamp{}, ErrRecoveryRequired
	}
	st, err := readPrivateEntry(dir, d.Dev, name, false, max, func(f *os.File, size int64) error {
		if size < 1 || size > max {
			return ErrRecoveryRequired
		}
		var err error
		raw, err = io.ReadAll(io.LimitReader(f, size+1))
		if err != nil || int64(len(raw)) != size {
			return ErrRecoveryRequired
		}
		return nil
	})
	if err != nil || !rollbackRootMatches(dir, dir.Name()) {
		return nil, retirementStamp{}, ErrRecoveryRequired
	}
	return raw, st, nil
}

func writeRebootEntry(ctx context.Context, dir *os.File, name string, raw []byte, limit int64) error {
	if len(raw) == 0 || int64(len(raw)) > limit || !rollbackRootMatches(dir, dir.Name()) {
		return ErrRecoveryRequired
	}
	st, err := publishPrivateObservation(ctx, dir, name, limit, (*os.File).Sync, func(f *os.File) error {
		n, err := f.Write(raw)
		if err != nil || n != len(raw) {
			return ErrRecoveryRequired
		}
		return nil
	})
	if err != nil {
		return ErrRecoveryRequired
	}
	body, again, err := readRebootEntry(dir, name, limit)
	if err != nil || st != again || string(body) != string(raw) || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	return nil
}

// INS01CheckpointAtSwap is a mutually exclusive alternative to same-boot
// recovery. The existing supervisor has already reaped its direct child,
// joined both peers and repeated the locked occupied-owner review.
func INS01CheckpointAtSwap(ctx context.Context, in INS01LaunchInput, approved func(string) bool, db *sql.DB, schema string) (INS01Interrupted, string, string) {
	if db == nil || schema == "" {
		return INS01Interrupted{}, "", "reboot-database"
	}
	var digest string
	finish := func(parent context.Context, trial *ins01SwappedTrial, s *ins01LaunchSession, lost <-chan struct{}) string {
		if digest != "" || !trial.validObservation() || trial.lease == nil || !trial.lease.Intact() || trial.lease.ClaimFleet() != nil {
			return "reboot-fleet"
		}
		t := s.timeline
		d, o := t.draft, t.stage.Load()
		if d == nil || o == nil || t.slot.Load() == nil || t.record.Load() == nil || len(d.in.rows) != 1 || !o.mu.TryLock() {
			return "reboot-observer"
		}
		defer o.mu.Unlock()
		slot, record := *t.slot.Load(), *t.record.Load()
		proof, ok := ins01InterruptObservation(d, o, t.trust, record)
		if !ok || !d.source.helper.validInvocation() || !d.source.node.validInvocation() || d.source.bootID != proof.Generation.BootID {
			return "reboot-history"
		}
		guard := func(step context.Context) error {
			select {
			case <-lost:
				return ErrRecoveryRequired
			default:
			}
			if upgradeReviewExpired(step) || !trial.lease.Intact() || !approved(d.reviewed) || trial.refs.check(step) != nil ||
				!t.pin.occupied.Load() || t.slot.Load() == nil || *t.slot.Load() != slot || d.in.protected(step) != nil {
				return ErrRecoveryRequired
			}
			return nil
		}
		check := rebootCheckpoint{Version: 1, Stop: trial.observation, Historical: o.historical, Trust: t.trust, Owner: slot.raw, OwnerStamp: slot.stamp,
			Issuer: d.in.rows[0], Intent: record, Times: [7]time.Time(o.times), Stamps: maps.Clone(o.journal.stamps), Files: rebootFiles(o.files),
			Agent: o.identity.state, Identity: o.identity.file, IdentitySHA256: o.identity.digest, Certificate: d.in.enrolled,
			InitialPlan: o.initial.Plan, Preflight: o.initial.HelperPreflight, PreviousHelper: d.source.helper.invocation, PreviousNode: d.source.node.invocation}
		var err error
		check.Baseline, err = CaptureINS01RebootBaseline(parent, db, check.healthPins(proof, schema), guard)
		if err != nil || guard(parent) != nil {
			return "reboot-baseline"
		}
		raw, err := json.Marshal(check)
		if err != nil || len(raw) > rebootLimit {
			return "reboot-size"
		}
		dir, err := ins01PrivateDir(rebootDirectory)
		if err != nil {
			return "reboot-directory"
		}
		err = writeRebootEntry(parent, dir, rebootFile, raw, rebootLimit)
		if dir.Close() != nil || err != nil || guard(parent) != nil {
			return "reboot-publication"
		}
		digest = hash(raw)
		return ""
	}
	out, why := ins01InterruptAfterSwap(ctx, in, approved, ins01StopTestInstaller, finish)
	if why != "" {
		return INS01Interrupted{}, "", why
	}
	if !validHash(digest) {
		return INS01Interrupted{}, "", "reboot-checkpoint"
	}
	return out, digest, ""
}
