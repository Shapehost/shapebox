package nodeteardown

import (
	"bytes"
	"context"
	"maps"
	"slices"
	"strconv"
	"time"

	"github.com/shapehost/shapebox/internal/fsidentity"
	"github.com/shapehost/shapebox/internal/teardownproof"
	"golang.org/x/sys/unix"
)

// Both the original verification and subsequent witness review require
// independently retained inputs for every installation in the prefix.
func cloneRetainedInstallations(originals []retainedInstallation) []retainedInstallation {
	// At most 32 installations. Own each plan and decision before any
	// filesystem or witness callback can change the caller's buffers.
	originals = slices.Clone(originals)
	for i, v := range originals {
		if len(v.plan) > maxConfigFile || len(v.decision) > MaxDecisionBytes {
			return nil
		}
		originals[i].plan = bytes.Clone(v.plan)
		originals[i].decision = bytes.Clone(v.decision)
	}
	return originals
}

func retainedInstallationsMatch(host Host, pins []retainedPin, journals []retainedJournal, originals []retainedInstallation, held func() bool) bool {
	for _, v := range originals {
		if !held() || !v.expected.matchesRetainedPlan(host, v.plan) {
			return false
		}
	}
	return retainedDecisionsMatch(host, pins, journals, originals) && held()
}

// Private read-only review. The caller independently authenticates the
// current host, original verification records and retained witness key.
// The DATA lock spans both nonce exchanges and all local observations.
// A match authorizes no installation, journal change or checkpoint update.
func (w retainedWitness) reviewLocked(ctx context.Context, env Environment, root *fsys, host Host, prior []retainedPin, o retainedObservation, originals []retainedInstallation, check teardownproof.RetainedDisclosureCheck) bool {
	return w.reviewHistoryLocked(ctx, env, root, host, prior, o, originals, check, false)
}

// The caller supplies independent archive identities, never local journal
// bytes. Retain the same lock through both witness exchanges.
func (w retainedWitness) reviewDiskLocked(ctx context.Context, env Environment, root *fsys, host Host, prior []retainedPin, anchors []Anchor, targets map[string]Identity, originals []retainedInstallation, check teardownproof.RetainedDisclosureCheck) bool {
	if !retainedWitnessPins(prior) || len(targets) == 0 {
		return false
	}
	o := retainedObservation{Journals: make([]retainedJournal, len(prior)), Anchors: anchors, Targets: targets}
	for i, pin := range prior {
		o.Journals[i].Name = pin.PlanSHA256
	}
	return w.reviewHistoryLocked(ctx, env, root, host, prior, o, originals, check, true)
}

func (w retainedWitness) reviewHistoryLocked(ctx context.Context, env Environment, root *fsys, host Host, prior []retainedPin, o retainedObservation, originals []retainedInstallation, check teardownproof.RetainedDisclosureCheck, fromDisk bool) bool {
	if check == nil || w.fetch == nil || !inventoryKeyPresent(w.key) || !retainedWitnessPins(prior) || len(originals) != len(prior) {
		return false
	}
	prior = slices.Clone(prior)
	w.key = bytes.Clone(w.key)
	originals = cloneRetainedInstallations(originals)
	if originals == nil {
		return false
	}
	return withRetainedLock(ctx, env, root, host, o, func(ctx context.Context, fs *fsys, data int, held func() bool, o retainedObservation) bool {
		var initial []retainedJournalStamp
		if fromDisk {
			initial = readRetainedPrefix(ctx, data, host, prior, o, held)
			if initial == nil {
				return false
			}
		}
		if !retainedInstallationsMatch(host, prior, o.Journals, originals, held) {
			return false
		}
		fetch := w.fetch
		w.fetch = func(c context.Context, h Host, n [32]byte) ([]byte, []byte, error) {
			if !held() {
				return nil, nil, errInventoryPreview
			}
			body, sig, err := fetch(c, h, n)
			if !held() {
				return nil, nil, errInventoryPreview
			}
			return body, sig, err
		}
		// Pin local identities before the first challenge. Matching bytes
		// alone cannot show whether a file survived either exchange.
		journals := inspectRetainedAfterRead(ctx, data, host, prior, o, initial)
		if journals == nil || !held() {
			return false
		}
		archives := inspectRetainedArchives(ctx, env, fs, host, prior, o)
		if archives == nil || !held() {
			return false
		}
		unchanged := func() bool {
			return held() && maps.Equal(archives, inspectRetainedArchives(ctx, env, fs, host, prior, o)) &&
				held() && slices.Equal(journals, inspectRetainedJournals(ctx, data, host, prior, o)) && held()
		}
		return w.verify(ctx, host, prior, func(step context.Context, _ Host, pins []retainedPin) bool {
			if !slices.Equal(pins, prior) || !unchanged() {
				return false
			}
			for i, pin := range pins {
				request := teardownproof.RetainedRequest{
					Index: i, Count: len(pins),
					PlanSHA256: pin.PlanSHA256, ReceiptSHA256: pin.ReceiptSHA256,
					Installation: originals[i].expected.localInstallation(),
				}
				// A disclosure can block while another process replaces a
				// journal or archive owner without taking DATA. Recheck
				// the original stamps before requesting another disclosure
				// or the closing witness challenge.
				if !held() || !check(step, request) || !unchanged() {
					return false
				}
			}
			return true
		}) && unchanged()
	})
}

// Both the original observation and a later independent review must see
// the pinned DATA directory under uninterrupted exclusive custody.
func withRetainedLock(ctx context.Context, env Environment, root *fsys, host Host, o retainedObservation, review func(context.Context, *fsys, int, func() bool, retainedObservation) bool) bool {
	if ctx == nil || ctx.Err() != nil || root == nil || root.rootUID != 0 || env.RootUID != 0 || env.RootGID != 0 ||
		!retainedWitnessHost(host) || review == nil || len(o.Journals) == 0 || len(o.Journals) > 32 ||
		len(o.Targets) > 4096 || len(o.Anchors) != 4*len(o.Journals) {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// Take ownership before any callback. The caller supplies pins
	// independently of the local candidate bytes.
	o.Journals = slices.Clone(o.Journals)
	left := 64 << 20
	for i, j := range o.Journals {
		if len(j.Plan) > MaxPlanBytes || len(j.Receipt) > MaxReceiptBytes || len(j.Plan)+len(j.Receipt) > left {
			return false
		}
		left -= len(j.Plan) + len(j.Receipt)
		o.Journals[i].Plan = bytes.Clone(j.Plan)
		o.Journals[i].Receipt = bytes.Clone(j.Receipt)
	}
	o.Anchors = slices.Clone(o.Anchors)
	o.Targets = maps.Clone(o.Targets)
	fs := &fsys{root: root.root}
	data, err := fs.openDir(host.DataDir)
	if err != nil {
		return false
	}
	defer unix.Close(data)
	var st unix.Stat_t
	if unix.Fstat(data, &st) != nil || st.Mode != unix.S_IFDIR|0700 || st.Uid != 0 || st.Gid != 0 ||
		uint64(st.Dev) != host.DataDevice || st.Ino != host.DataInode || !checkpointLive(ctx) ||
		unix.Flock(data, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return false
	}
	// Reopen by name for identity and inspect the original lock in place.
	held := func() bool {
		if !checkpointLive(ctx) {
			return false
		}
		named, err := fs.openDir(host.DataDir)
		if err != nil {
			return false
		}
		defer unix.Close(named)
		var now unix.Stat_t
		mount, e := mountIDAt(named, "")
		original, e2 := mountIDAt(data, "")
		return e == nil && e2 == nil && original == mount && strconv.FormatUint(mount, 10) == host.MountID &&
			unix.Fstat(named, &now) == nil && now.Dev == st.Dev && now.Ino == st.Ino && now.Ctim == st.Ctim &&
			fsidentity.ExclusiveFlockHeld(data, st.Ino) && checkpointLive(ctx)
	}
	return held() && review(ctx, fs, data, held, o) && held()
}
