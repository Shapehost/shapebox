package nodeteardown

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"runtime"
	"slices"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"golang.org/x/sys/unix"
)

type ordinaryApplyReview struct {
	review ordinaryAssignmentReview
	record ordinaryAssignmentRecord
}

type mixedApplyReview struct {
	review ordinaryAssignmentReview
	record ordinaryAssignmentRecord
}

type pairedApplyReview struct {
	record retainedPairedRecord
	signed inventoryExport
	review inventoryReview
	fetch  qualifiedPlanFetch
}

type inventoryApplyWindow struct{ issued, expires int64 }

// The caller has selected exactly one history. Take both bounds by value
// from independent custody before any lock or host callback can reuse it.
func selectedApplyWindow(ordinary *ordinaryApplyReview, paired *pairedApplyReview, mixed *mixedApplyReview) inventoryApplyWindow {
	var assignment *inventoryRevalidation
	switch {
	case ordinary != nil:
		assignment = ordinary.review.review.revalidation
	case mixed != nil:
		assignment = mixed.review.review.revalidation
	case paired != nil && paired.review.pairedRefresh != nil:
		e := paired.review.pairedRefresh.expected
		return inventoryApplyWindow{e.IssuedAt, e.ExpiresAt}
	}
	if assignment == nil {
		return inventoryApplyWindow{}
	}
	return inventoryApplyWindow{assignment.expected.IssuedAt, assignment.expected.ExpiresAt}
}

// The final locked host and journal observations can outlast the signed
// window even while a shorter monotonic caller deadline remains live.
func (w inventoryApplyWindow) confirm(ctx context.Context, fresh func() bool, clock func() time.Time) bool {
	if ctx == nil || w.issued <= 0 || w.expires <= w.issued {
		return false
	}
	deadline, ok := ctx.Deadline()
	if !ok || deadline.After(time.Unix(w.expires, 0)) {
		return false
	}
	live := func() bool {
		now := clock()
		return ctx.Err() == nil && now.Before(deadline) && w.issued <= now.Unix() && now.Unix() < w.expires
	}
	return live() && fresh() && live()
}

// compareInventoryBeforeApply exercises only the read-only part of apply.
// The caller supplies independent custody for exactly one history. Neither
// a receipt nor permission to continue survives release of the DATA lock.
func compareInventoryBeforeApply(ctx context.Context, env Environment, in ApplyInput, ordinary *ordinaryApplyReview, paired *pairedApplyReview) error {
	return compareSelectedInventoryBeforeApply(ctx, env, in, ordinary, paired, nil)
}

func compareSelectedInventoryBeforeApply(ctx context.Context, env Environment, in ApplyInput, ordinary *ordinaryApplyReview, paired *pairedApplyReview, mixed *mixedApplyReview) error {
	if !checkpointLive(ctx) || os.Geteuid() != 0 || (ordinary == nil && paired == nil && mixed == nil) ||
		ordinary != nil && (paired != nil || mixed != nil) || paired != nil && mixed != nil ||
		env.heldData != nil || env.comparisonPin != nil || env.InventoryRequest != nil || env.InventoryRequestSHA256 != "" || in.Decision == nil {
		return errInventoryPreview
	}
	// Retain the original deadline comparison in addition to the snapshot.
	o, pair, m := ordinary, paired, mixed
	currentWindow := func() inventoryApplyWindow { return selectedApplyWindow(o, pair, m) }
	// Snapshot the independently selected evidence before Lock or any
	// observation can replace the record, key, callback or signed bytes.
	if ordinary != nil {
		frozen := *ordinary
		if !freezeAssignmentInputs(&frozen.review) {
			return errInventoryPreview
		}
		ordinary = &frozen
	} else if mixed != nil {
		frozen := *mixed
		if !freezeAssignmentInputs(&frozen.review) {
			return errInventoryPreview
		}
		mixed = &frozen
	} else {
		frozen := *paired
		if len(frozen.record.decision) > MaxDecisionBytes || !freezeReviewInputs(&frozen.review, &frozen.signed) {
			return errInventoryPreview
		}
		frozen.record.decision = bytes.Clone(frozen.record.decision)
		paired = &frozen
	}
	window := selectedApplyWindow(ordinary, paired, mixed)
	request, err := freezeInventoryApplyRequest(in)
	if err != nil {
		return errInventoryPreview
	}
	decision := *request.Decision
	request.Decision = &decision
	if !freezeComparisonPlan(&request, &env) {
		return errInventoryPreview
	}
	a, lock, err := openApplyPreflight(ctx, env, request, true)
	if err != nil {
		return errInventoryPreview
	}
	defer a.fs.close()
	defer lock.Close()
	env.Lock = nil
	env.heldData, _ = lock.(*os.File)
	if env.heldData == nil {
		return errInventoryPreview
	}
	fd, err := unix.FcntlInt(env.heldData.Fd(), unix.F_DUPFD_CLOEXEC, 3)
	runtime.KeepAlive(env.heldData)
	if err != nil {
		return errInventoryPreview
	}
	env.comparisonPin = os.NewFile(uintptr(fd), "inventory DATA pin")
	defer env.comparisonPin.Close()
	p := planner{ctx: ctx, fs: a.fs, env: env, layout: a.layout}
	fresh := func() bool {
		if !p.installationLockMatches(a.plan.Host) {
			return false
		}
		state, err := a.observeApplyState()
		return err == nil && state == journalAbsent && p.installationLockMatches(a.plan.Host)
	}
	if !fresh() {
		return errInventoryPreview
	}
	// The evidence selects no authority. Require agreement with the
	// independent choice before asking either verifier for a response.
	_, inventory := a.plan.inventoryEvidencePath()
	if inventory != (paired != nil || mixed != nil) || window != currentWindow() {
		return errInventoryPreview
	}
	if ordinary != nil {
		err = ordinary.review.checkBeforeApply(ctx, env, request, ordinary.record)
	} else if mixed != nil {
		err = mixed.checkBeforeApply(ctx, env, request)
	} else {
		err = checkRetainedPairedBeforeApply(ctx, env, request, paired.record, paired.signed, paired.review, paired.fetch)
	}
	if err != nil || !window.confirm(ctx, fresh, time.Now) || window != currentWindow() {
		return errInventoryPreview
	}
	return nil
}

// These copies freeze local inputs only. Live authority and enrollment
// still have to answer every challenge in the locked comparison.
func freezeReviewInputs(r *inventoryReview, signed *inventoryExport) bool {
	if len(signed.Body) > 4<<20 || len(signed.Signature) > ed25519.SignatureSize {
		return false
	}
	signed.Body = bytes.Clone(signed.Body)
	signed.Signature = bytes.Clone(signed.Signature)
	if r.witness != nil {
		w := *r.witness
		if !inventoryKeyPresent(w.key) {
			return false
		}
		w.key = bytes.Clone(w.key)
		r.witness = &w
	}
	if r.revalidation != nil {
		a := *r.revalidation
		if a.bound != nil || !inventoryKeyPresent(a.key) {
			return false
		}
		a.key = bytes.Clone(a.key)
		r.revalidation = &a
	}
	if r.pairedRefresh != nil {
		v := *r.pairedRefresh
		if v.qualified != nil || !inventoryKeyPresent(v.key) {
			return false
		}
		v.key = bytes.Clone(v.key)
		r.pairedRefresh = &v
	}
	return true
}

func freezeAssignmentInputs(r *ordinaryAssignmentReview) bool {
	if len(r.local.Decision) > MaxDecisionBytes || len(r.local.Owners) > 1024 || !freezeReviewInputs(&r.review, &r.signed) {
		return false
	}
	r.local.Decision = bytes.Clone(r.local.Decision)
	r.local.Owners = slices.Clone(r.local.Owners)
	raw, err := json.Marshal(r.generation)
	if err != nil {
		return false
	}
	var generation hostruntime.HostGeneration
	if json.Unmarshal(raw, &generation) != nil {
		return false
	}
	r.generation = generation
	return true
}

// A by-value plan still shares its smoke profile, actions and artifact
// arrays. Detach the request and give each host callback its own copy.
func freezeComparisonPlan(request *ApplyInput, env *Environment) bool {
	facts := env.Facts
	if facts == nil {
		return false
	}
	raw, err := json.Marshal(request.InstallPlan)
	if err != nil {
		return false
	}
	plan, err := serviceinstall.ParsePlan(raw)
	if err != nil {
		return false
	}
	request.InstallPlan = plan
	env.Facts = func(ctx context.Context, supplied serviceinstall.Plan) (HostFacts, error) {
		current, err := json.Marshal(supplied)
		if err != nil || !bytes.Equal(raw, current) {
			return HostFacts{}, errInventoryPreview
		}
		independent, err := serviceinstall.ParsePlan(raw)
		if err != nil {
			return HostFacts{}, errInventoryPreview
		}
		return facts(ctx, independent)
	}
	return true
}
