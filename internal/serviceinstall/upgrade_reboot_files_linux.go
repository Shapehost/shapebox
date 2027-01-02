package serviceinstall

import (
	"context"
	"maps"
	"os"
	"reflect"
	"time"
)

// The release files and all saved forms retain their original identities.
// Rehash both executables before the first append and after restoration.
func (r *rebootReview) releases(ctx context.Context, verify bool) bool {
	now, err := r.dirs.forms.scanRelease(ctx, r.proof.Installed.Agent.SHA256, r.order.Plan, r.journal, verify)
	f := r.checkpoint.Files
	return err == nil && now.targetPresent && now.parents == f.Parents && now.installed == f.Source && now.target == f.Target
}

func (r *rebootReview) unchanged(ctx context.Context) error {
	if r.held(ctx) != nil {
		return ErrRecoveryRequired
	}
	actual, err := scanUpgradeRecords(r.roots.data)
	if err != nil || !reflect.DeepEqual(r.journal, actual) || !r.releases(ctx, false) || r.held(ctx) != nil {
		return ErrRecoveryRequired
	}
	return nil
}

// No rollback_intent is appended until both restored and candidate forms
// can be accounted for. After the append, never attempt to convert another
// partial or interrupted form into a successful rollback.
func (r *rebootReview) restore(ctx context.Context) string {
	before, err := r.files.scan(ctx)
	if err != nil || !r.releases(ctx, true) || r.idle(ctx) != nil {
		return "reboot-release-files"
	}
	f := r.checkpoint.Files
	pins := observedFilePins{backups: f.Backups, live: f.Live, config: f.Config, swapped: true,
		releases: interruptedReleaseStamps{parents: f.Parents, installed: f.Source, target: f.Target, targetPresent: true}}
	if !pins.accept("candidate", before, pins.releases) {
		return "reboot-form-pins"
	}
	dir := r.journal.attempts[0]
	records := r.journal.records[dir]
	swapped, review, err := r.files.rollbackSwapReview(ctx, before, r.proof, records, r.initial)
	if err != nil || !reflect.DeepEqual(swapped, before) {
		return "reboot-compare-swapped"
	}
	guard := func(step context.Context) error {
		if r.idle(step) != nil || !r.releases(step, false) || review(step) != nil || r.held(step) != nil {
			return ErrRecoveryRequired
		}
		return nil
	}
	// Reviewing both releases and backing files may have consumed the
	// service budget. Recheck admission immediately before the first append.
	if guard(ctx) != nil || r.unchanged(ctx) != nil || r.drained(ctx) != nil ||
		!recoveryWindow(ctx, r.plan.Authorization.Payload.ExpiresAt, r.proof.CertificateExpires, time.Now()) {
		return "reboot-intent-guard"
	}
	next, err := recordRollbackIntent(ctx, r.stage, r.journal, r.proof, r.plan, guard, (*os.File).Sync)
	if err != nil {
		return "reboot-intent-write"
	}
	r.journal = next
	name, _, err := checkStartPrefix(r.roots.data, next, r.proof, r.plan, 7, true)
	if err != nil || name != dir || len(next.records[dir]) != 9 || next.records[dir]["swapped.json"] != records["swapped.json"] ||
		r.unchanged(ctx) != nil || guard(ctx) != nil {
		return "reboot-intent-readback"
	}
	// Observe the actual synced intent, never a time taken from file metadata.
	r.intent = time.Now().UTC()
	if r.intent.Before(r.recovered) {
		return "reboot-intent-time"
	}
	prefix := func(step context.Context) error {
		if r.idle(step) != nil || r.unchanged(step) != nil {
			return ErrRecoveryRequired
		}
		return nil
	}
	planDigest := hash([]byte(records["plan.json"]))
	if planDigest != r.order.Plan {
		return "reboot-plan-changed"
	}
	restored, err := restoreUpgradeFiles(ctx, r.roots, r.files, swapped, planDigest, prefix, (*os.File).Sync)
	if err != nil || !maps.Equal(restored.files[1], swapped.files[0]) || !maps.Equal(restored.stamps[0], swapped.stamps[0]) ||
		restored.dirs[0] != swapped.dirs[0] || prefix(ctx) != nil {
		return "reboot-restore"
	}
	r.forms = restored
	if _, err := compareUpgradeFileRecords(r.proof, next.records[dir], r.initial, restored.files[0], restored.files[1], true); err != nil {
		return "reboot-restore-files"
	}
	held := r.held
	r.held = func(step context.Context) error {
		if held(step) != nil || !r.releases(step, false) {
			return ErrRecoveryRequired
		}
		if _, _, err := r.files.confirm(step, restored); err != nil || held(step) != nil {
			return ErrRecoveryRequired
		}
		return nil
	}
	// A cold boot need not have stop timestamps. Retain the measured unused
	// state while verifying the restored fragments and reloading the manager.
	manager := installedSwapReload()
	for _, unit := range installationUnits(r.proof.Installed) {
		if prefix(ctx) != nil || manager.verify(ctx, unitPath(unit)) != nil {
			return "reboot-verify-units"
		}
	}
	if prefix(ctx) != nil {
		return "reboot-pre-reload"
	}
	start, err := nodeHealthUsec()
	if err != nil || manager.reload(ctx) != nil {
		return "reboot-reload"
	}
	end, err := nodeHealthUsec()
	if err != nil || r.unchanged(ctx) != nil {
		return "reboot-reload-custody"
	}
	if requireCurrentUnits(ctx, r.proof.Installed, manager.showReload) != nil {
		return "reboot-reload-stale"
	}
	after, err := observeRebootStopped(ctx, r.proof.Installed, r.order.BootID, r.dirs.root)
	if err != nil {
		return "reboot-reload-unused"
	}
	if !r.stopped.matchesReload(after, start, end) {
		return "reboot-reload-continuity"
	}
	r.stopped = after
	if prefix(ctx) != nil {
		return "reboot-reload-prefix"
	}
	if !r.releases(ctx, true) || prefix(ctx) != nil {
		return "reboot-reload-release"
	}
	return ""
}
