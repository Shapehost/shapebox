package nodeteardown

import (
	"context"
	"maps"
	"slices"

	"golang.org/x/sys/unix"
)

// readRetainedOriginal rebuilds a single same-boot candidate after path reuse.
// The caller independently authenticates the original pin and complete archive
// identities before any journal opens. A fresh reviewLocked must still check
// the candidate against the witness and disk under its own DATA lock.
func readRetainedOriginal(ctx context.Context, env Environment, root *fsys, host Host, pin retainedPin, anchors []Anchor, targets map[string]Identity) (retainedObservation, bool) {
	pins := []retainedPin{pin}
	if !retainedWitnessPins(pins) || len(targets) == 0 {
		return retainedObservation{}, false
	}
	seed := retainedObservation{Journals: []retainedJournal{{Name: pin.PlanSHA256}}, Anchors: anchors, Targets: targets}
	var result retainedObservation
	ok := withRetainedLock(ctx, env, root, host, seed, func(ctx context.Context, fs *fsys, data int, held func() bool, o retainedObservation) bool {
		mount, err := mountIDAt(data, "")
		if err != nil || !held() {
			return false
		}
		w := retainedJournalWalk{ctx: ctx, mount: mount, device: host.DataDevice, seen: map[uint64]bool{host.DataInode: true}}
		w.reserveArchives(o)
		j := &o.Journals[0]
		if !w.dir(data, JournalDirName, []string{j.Name}, func(parent int) bool {
			return w.dir(parent, j.Name, []string{"plan.json", "receipt.json", "steps"}, func(dir int) bool {
				return w.readPinned(dir, "plan.json", pin.PlanSHA256, MaxPlanBytes, &j.Plan) &&
					w.readPinned(dir, "receipt.json", pin.ReceiptSHA256, MaxReceiptBytes, &j.Receipt)
			})
		}) {
			return false
		}
		r, err := DecodeReceipt(j.Receipt)
		if err != nil || !slices.Equal(r.Anchors, o.Anchors) || len(r.Archived) != len(o.Targets) {
			return false
		}
		got := make(map[string]Identity, len(r.Archived))
		for _, a := range r.Archived {
			got[a.To] = a.Identity
		}
		if !maps.Equal(got, o.Targets) || !held() {
			return false
		}
		o.Anchors, o.Targets = r.Anchors, got

		// The complete walk starts with DATA, then visits the same
		// directories and files before checking every intent and result.
		stamps := inspectRetainedJournals(ctx, data, host, pins, o)
		if len(stamps) <= len(w.stamps) || !slices.Equal(stamps[1:1+len(w.stamps)], w.stamps) ||
			!retainedArchivesMatch(ctx, env, fs, host, pins, o) || !held() ||
			!slices.Equal(stamps, inspectRetainedJournals(ctx, data, host, pins, o)) {
			return false
		}
		result = o
		return true
	})
	if !ok {
		return retainedObservation{}, false
	}
	return result, true
}

func (w *retainedJournalWalk) readPinned(dir int, name, digest string, limit int, dst *[]byte) bool {
	return w.check(dir, name, unix.S_IFREG|0600, func(fd int, st unix.Stat_t) bool {
		if st.Nlink != 1 || st.Size <= 0 || st.Size > int64(limit) {
			return false
		}
		buf := make([]byte, int(st.Size)+1)
		n, err := unix.Pread(fd, buf, 0)
		if err != nil || n != int(st.Size) || FileSHA256(buf[:n]) != digest {
			return false
		}
		*dst = buf[:n:n]
		return true
	})
}
