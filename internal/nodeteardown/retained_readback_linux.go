package nodeteardown

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"slices"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/teardownproof"
	"golang.org/x/sys/unix"
)

func (expected installationObservation) matchesRetainedPlan(host Host, rawPlan []byte) bool {
	if !nodeID.MatchString(expected.NodeID) || expected.Journal.Shape != ShapeComplete ||
		len(rawPlan) > maxConfigFile || FileSHA256(rawPlan) != expected.Journal.InstallPlanFileSHA256 {
		return false
	}
	ip, err := serviceinstall.ParsePlan(rawPlan)
	if err != nil || ip.Digest != expected.Journal.PlanDigest {
		return false
	}
	canonical, err := json.MarshalIndent(ip, "", "  ")
	if err != nil || !bytes.Equal(rawPlan, append(canonical, '\n')) {
		return false
	}
	digest, ok := originalDataDigest(ip, host)
	return ok && digest == expected.DataIdentity
}

// reviewOriginalLocked compares a single original installation after reuse.
// The caller authenticates the saved installation plan, journal pins, archive
// identities and witness key independently. No live installation path is read.
// A match authorizes no apply or change to retained history.
func (w retainedWitness) reviewOriginalLocked(ctx context.Context, env Environment, root *fsys, host Host, pin retainedPin, anchors []Anchor, targets map[string]Identity, expected installationObservation, rawPlan, rawDecision []byte, check teardownproof.RetainedDisclosureCheck) bool {
	if check == nil || ctx == nil || ctx.Err() != nil || w.fetch == nil || !inventoryKeyPresent(w.key) ||
		len(rawDecision) > MaxDecisionBytes || !expected.matchesRetainedPlan(host, rawPlan) {
		return false
	}
	// Local inventory callbacks must not be able to change the trust key.
	w.key = bytes.Clone(w.key)
	rawDecision = bytes.Clone(rawDecision)
	return withRetainedOriginal(ctx, env, root, host, pin, anchors, targets, func(ctx context.Context, _ retainedObservation, r Receipt, unchanged func() bool) bool {
		if r.Install != expected.Journal || r.CP.NodeID != expected.NodeID ||
			!retainedDecisionMatches(r.CP, host, expected.Journal.PlanDigest, rawDecision) {
			return false
		}
		// The signed head must cover exactly this installation. A longer
		// history requires its own independent review of every installation.
		pins := []retainedPin{pin}
		// Even a singleton needs independent evidence of its original
		// two-admin disclosure between the two witnessed heads.
		request := teardownproof.RetainedRequest{
			Index: 0, Count: 1, PlanSHA256: pin.PlanSHA256, ReceiptSHA256: pin.ReceiptSHA256,
			Installation: expected.localInstallation(),
		}
		return w.verify(ctx, host, pins, func(step context.Context, _ Host, current []retainedPin) bool {
			return slices.Equal(current, pins) && unchanged() && check(step, request) && unchanged()
		}) && unchanged()
	})
}

// readRetainedOriginal returns local evidence only. A signed review always
// reconstructs the observation again under its own uninterrupted DATA lock.
func readRetainedOriginal(ctx context.Context, env Environment, root *fsys, host Host, pin retainedPin, anchors []Anchor, targets map[string]Identity) (retainedObservation, bool) {
	var result retainedObservation
	ok := withRetainedOriginal(ctx, env, root, host, pin, anchors, targets, func(_ context.Context, o retainedObservation, _ Receipt, _ func() bool) bool {
		result = o
		return true
	})
	if !ok {
		return retainedObservation{}, false
	}
	return result, true
}

func withRetainedOriginal(ctx context.Context, env Environment, root *fsys, host Host, pin retainedPin, anchors []Anchor, targets map[string]Identity, review func(context.Context, retainedObservation, Receipt, func() bool) bool) bool {
	pins := []retainedPin{pin}
	if review == nil || !retainedWitnessPins(pins) || len(targets) == 0 {
		return false
	}
	seed := retainedObservation{Journals: []retainedJournal{{Name: pin.PlanSHA256}}, Anchors: anchors, Targets: targets}
	return withRetainedLock(ctx, env, root, host, seed, func(ctx context.Context, fs *fsys, data int, held func() bool, o retainedObservation) bool {
		initial := readRetainedPrefix(ctx, data, host, pins, o, held)
		if initial == nil {
			return false
		}
		j := o.Journals[0]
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
		stamps := inspectRetainedAfterRead(ctx, data, host, pins, o, initial)
		if stamps == nil || !held() {
			return false
		}
		archives := inspectRetainedArchives(ctx, env, fs, host, pins, o)
		if archives == nil || !held() || !slices.Equal(stamps, inspectRetainedJournals(ctx, data, host, pins, o)) || !held() {
			return false
		}
		// Preserve the stamps from before the first signed challenge.
		// Equal contents cannot establish that the same files survived.
		unchanged := func() bool {
			return held() && maps.Equal(archives, inspectRetainedArchives(ctx, env, fs, host, pins, o)) &&
				held() && slices.Equal(stamps, inspectRetainedJournals(ctx, data, host, pins, o)) && held()
		}
		return review(ctx, o, r, unchanged)
	})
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

// Read exactly the ordered pins under the existing DATA lease. Never use
// directory enumeration to infer which installations should be present.
func readRetainedPrefix(ctx context.Context, data int, host Host, pins []retainedPin, o retainedObservation, held func() bool) []retainedJournalStamp {
	if !retainedWitnessPins(pins) || len(pins) != len(o.Journals) || !held() {
		return nil
	}
	mount, err := mountIDAt(data, "")
	if err != nil || !held() {
		return nil
	}
	w := retainedJournalWalk{ctx: ctx, mount: mount, device: host.DataDevice, seen: map[uint64]bool{host.DataInode: true}}
	w.reserveArchives(o)
	names := make([]string, len(pins))
	for i, pin := range pins {
		names[i] = pin.PlanSHA256
	}
	remaining := 64 << 20
	if !w.dir(data, JournalDirName, names, func(parent int) bool {
		for i, pin := range pins {
			journal := &o.Journals[i]
			if !held() || journal.Name != pin.PlanSHA256 || !w.dir(parent, journal.Name, []string{"plan.json", "receipt.json", "steps"}, func(dir int) bool {
				if !w.readPinned(dir, "plan.json", pin.PlanSHA256, min(remaining, MaxPlanBytes), &journal.Plan) {
					return false
				}
				remaining -= len(journal.Plan)
				if !w.readPinned(dir, "receipt.json", pin.ReceiptSHA256, min(remaining, MaxReceiptBytes), &journal.Receipt) {
					return false
				}
				remaining -= len(journal.Receipt)
				return true
			}) {
				return false
			}
		}
		return true
	}) || !held() {
		return nil
	}
	return w.stamps
}
