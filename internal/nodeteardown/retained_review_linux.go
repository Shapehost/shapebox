package nodeteardown

import (
	"bytes"
	"context"
	"maps"
	"slices"
	"strconv"
	"time"

	"github.com/shapehost/shapebox/internal/fsidentity"
	"golang.org/x/sys/unix"
)

// Private read-only review. The caller independently authenticates the
// current host, original verification records and retained witness key.
// The DATA lock spans both nonce exchanges and all local observations.
// A match authorizes no installation, journal change or checkpoint update.
func (w retainedWitness) reviewLocked(ctx context.Context, env Environment, root *fsys, host Host, prior []retainedPin, o retainedObservation, decisions [][]byte) bool {
	if w.fetch == nil || !inventoryKeyPresent(w.key) || !retainedWitnessPins(prior) || len(decisions) != len(prior) {
		return false
	}
	prior = slices.Clone(prior)
	w.key = bytes.Clone(w.key)
	decisions = slices.Clone(decisions)
	for i, raw := range decisions {
		if len(raw) > MaxDecisionBytes {
			return false
		}
		decisions[i] = bytes.Clone(raw)
	}
	return withRetainedLock(ctx, env, root, host, o, func(ctx context.Context, fs *fsys, data int, held func() bool, o retainedObservation) bool {
		if !retainedDecisionsMatch(host, prior, o.Journals, decisions) || !held() {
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
		var current []retainedPin
		var journals []retainedJournalStamp
		var archives map[string]retainedArchiveStamp
		if !w.verify(ctx, host, prior, func(c context.Context, h Host, pins []retainedPin) bool {
			if !slices.Equal(pins, prior) {
				return false
			}
			current = slices.Clone(pins)
			journals = inspectRetainedJournals(c, data, h, current, o)
			if journals == nil {
				return false
			}
			archives = inspectRetainedArchives(c, env, fs, h, current, o)
			return archives != nil
		}) || journals == nil || archives == nil || !checkpointLive(ctx) {
			return false
		}
		return maps.Equal(archives, inspectRetainedArchives(ctx, env, fs, host, current, o)) &&
			slices.Equal(journals, inspectRetainedJournals(ctx, data, host, current, o)) && checkpointLive(ctx)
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
			fsidentity.ExclusiveFlockHeld(data, st.Ino)
	}
	return held() && review(ctx, fs, data, held, o) && held()
}
