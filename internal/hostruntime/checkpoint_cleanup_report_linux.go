//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"strings"
	"time"
)

func cleanupReportName(challenge string) string { return "report-" + challenge + ".json" }

type cleanupReportRecord struct {
	challenge  string
	continuing bool
	issued     time.Time
	raw        []byte
}

// The control plane independently validates the selected challenge and
// recording deadline. Returning an old report never extends either.
func (f *PersistentFleet) reopenCleanupReport(ctx context.Context, t CleanupDamageTarget, first, latest string) ([]byte, error) {
	if !operationPattern.MatchString(first) || !operationPattern.MatchString(latest) {
		return nil, ErrInvalid
	}
	hold := cleanupHold{snapshotHash(t), first}
	record := cleanupReportRecord{challenge: latest}
	err := f.withCleanupDamageTarget(ctx, t, func(call context.Context, p Profile, j *checkpointJournal) error {
		return cleanupDamageCurrent(call, p, j, t, &hold, &record)
	})
	if err != nil {
		return nil, err
	}
	return record.raw, nil
}

func persistCleanupReport(ctx context.Context, p Profile, j *checkpointJournal, t CleanupDamageTarget, hold cleanupHold, challenge string, raw []byte) error {
	const family = "checkpoint-deletions"
	dir, err := openPrivateJournalBeneath(j.root, family)
	if err != nil {
		return err
	}
	defer dir.Close()
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = writeExclusiveAt(dir, cleanupReportName(challenge), retainCleanupReport(raw)); err != nil {
		return err
	}
	record := cleanupReportRecord{challenge: challenge}
	if err = cleanupDamageCurrent(ctx, p, j, t, &hold, &record); err != nil {
		return err
	}
	if !bytes.Equal(record.raw, raw) || sameJournalEntry(j.root, family, dir) != nil {
		return ErrRecoveryRequired
	}
	return ctx.Err()
}

func addCleanupReport(next map[string]string, samples map[string]cleanupSample, name string, raw []byte, t CleanupDamageTarget, want *cleanupReportRecord) error {
	challenge := strings.TrimSuffix(strings.TrimPrefix(name, "report-"), ".json")
	if name != cleanupReportName(challenge) || !operationPattern.MatchString(challenge) || len(next) >= cleanupReportLimit {
		return ErrRecoveryRequired
	}
	raw, err := openCleanupReport(raw)
	if err != nil {
		return err
	}
	q, err := decodeCleanupReport(raw, t, challenge)
	if err != nil {
		return ErrRecoveryRequired
	}
	if _, dup := next[q.PreviousChallenge]; dup {
		return ErrRecoveryRequired
	}
	next[q.PreviousChallenge] = challenge
	samples[challenge] = q
	if want != nil && challenge == want.challenge {
		want.raw = raw
	}
	return nil
}
