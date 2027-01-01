//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"reflect"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// No lock is acquired by this reader. The supervisor independently checks
// the holder, retained roots and service exclusion on both sides of each
// live sample. Never replace a failed sample with a later successful one.
func (o *ins01ForwardObserver) measure(ctx context.Context, review time.Time) (machines.UpgradeHeartbeatEvidence, error) {
	var zero machines.UpgradeHeartbeatEvidence
	var err error
	o.started, err = nodeHealthUsec()
	if err != nil || o.started < o.closed || !o.guarded(ctx) || !o.readFiles(ctx, true) || !o.beforeGrant() {
		o.in.turn.reject("observer-before-grant")
		return zero, ErrRecoveryRequired
	}
	if !o.sample(ctx, true) || !o.readFiles(ctx, false) || !o.beforeGrant() || !o.guarded(ctx) ||
		!time.Now().Before(review) {
		o.in.turn.reject("observer-after-sample")
		return zero, ErrRecoveryRequired
	}
	r := upgradegrant.HeartbeatRegistration{
		HeartbeatAttempt: upgradegrant.HeartbeatAttempt{Node: o.proof.NodeID, Certificate: o.in.Enrollment.Fingerprint,
			Expires: o.proof.CertificateExpires.UTC(), Sequence: o.sequence + 1, Generation: o.generation, Pending: o.pending()},
		Intent: o.proof.IntentTime, SourceGeneration: o.in.Enrollment.Generation,
		TargetManifest: o.in.ManifestSHA256, TargetHelper: o.in.TargetSHA256,
	}
	if !r.Valid() || !r.Expires.After(time.Now()) {
		o.in.turn.reject("observer-registration")
		return zero, ErrRecoveryRequired
	}
	return machines.UpgradeHeartbeatEvidence{Head: o.head, ReviewUntil: review, Forward: &r}, nil
}

func (o *ins01ForwardObserver) guarded(ctx context.Context) bool {
	in := o.in
	if upgradeReviewExpired(ctx) || !o.roots.intact() || in.Protected(ctx) != nil {
		return in.turn.reject("observer-guard")
	}
	h, err := in.Issuer(ctx)
	if err != nil || h != o.head {
		return in.turn.reject("observer-issuer")
	}
	now := time.Now()
	return !now.Before(o.proof.IntentTime) && now.Before(o.plan.Authorization.Payload.ExpiresAt) &&
		now.Before(o.proof.CertificateExpires) && !upgradeReviewExpired(ctx)
}

func (o *ins01ForwardObserver) pending() upgradegrant.Pending {
	return upgradegrant.Pending{Plan: o.in.PlanSHA256, Authorization: o.plan.Binding.AuthorizationSHA256}
}

func (o *ins01ForwardObserver) beforeGrant() bool {
	id, seq, err := o.identity()
	return err == nil && seq == o.sequence && id.file == o.before.file && id.digest == o.before.digest &&
		id.state.Dev == o.before.state.Dev && id.state.Ino == o.before.state.Ino &&
		o.state.intactForReport(o.proof, true) && cleanUpgradeStart(o.in.Agent)
}

func (o *ins01ForwardObserver) sameProcess(u runningUpgradeUnits) bool {
	return u.node.validInvocation() && u.helper.validInvocation() && u.node.invocation != u.helper.invocation &&
		u.node.started >= o.closed && u.node.started <= o.started && u.helper.started <= u.node.started && u == o.units
}

// RestrictedNetwork is outside the generation digest. Keep the same
// explicit requirement as the initial installed pair review on every
// running probe, including the original source before a rollback.
func ins01ObservedGeneration(ctx context.Context, pid int) (hostruntime.GenerationObservation, error) {
	g, err := runningHelperGeneration(ctx, pid)
	if err != nil || !g.RestrictedNetwork {
		return hostruntime.GenerationObservation{}, ErrRecoveryRequired
	}
	return g, nil
}

func (o *ins01ForwardObserver) sample(ctx context.Context, first bool) bool {
	live := runningReportReview{observe: observeRunningUpgrade, generation: ins01ObservedGeneration}
	generation, err := live.compareDuring(ctx, o.proof, o.plan, o.releases.target[1], func(u runningUpgradeUnits) error {
		if first {
			o.units = u
		}
		if !o.sameProcess(u) {
			return ErrRecoveryRequired
		}
		return nil
	})
	if err != nil || !validHash(generation) || generation == o.in.Enrollment.Generation {
		return o.in.turn.reject("observer-live")
	}
	if first {
		o.generation = generation
	}
	if o.generation != generation || upgradeReviewExpired(ctx) {
		return o.in.turn.reject("observer-generation")
	}
	return true
}

// Between the two authenticated measurements the installer and node need
// the helper's sole smoke slot. Compare both services to the first sample
// twice per watchdog pass, including the cgroups, invocations and pinned
// executable identities. The final pass always reads the generation too.
func (o *ins01ForwardObserver) watchProcesses(ctx context.Context, observe func(context.Context, Plan, string) (runningUpgradeUnits, error)) bool {
	t := o.in.turn
	if t == nil || !t.requested.Load() || !t.reading.Load() || t.refusal.Load() != nil || observe == nil || upgradeReviewExpired(ctx) || !validHash(o.generation) {
		return false
	}
	installed, ok := upgradedPlan(o.proof.Installed, o.proof.Manifest)
	digest := o.plan.Binding.TargetAgentSHA256
	if !ok || !validHash(digest) || digest != o.in.TargetSHA256 || installed.Agent.SHA256 != digest || o.releases.target[1].Size != o.plan.Binding.TargetAgentSize {
		return false
	}
	for range 2 {
		units, err := observe(ctx, installed, digest)
		if err != nil || !o.sameProcess(units) || upgradeReviewExpired(ctx) {
			return false
		}
	}
	return true
}

// Identity and acknowledgement publication can replace files while the
// operator is waiting. Read the resulting sequence only after confirmation.
// The final live sample still has to match the first pair of processes.
func (o *ins01ForwardObserver) check(ctx context.Context, confirmed bool) bool {
	if !o.guarded(ctx) || !o.readFiles(ctx, false) {
		return false
	}
	if confirmed || o.in.turn == nil {
		if !o.sample(ctx, false) {
			return false
		}
	} else if !o.watchProcesses(ctx, observeRunningUpgrade) {
		return o.in.turn.reject("observer-process")
	}
	if !o.readFiles(ctx, false) {
		return false
	}
	if confirmed {
		at, err := o.in.Intent(ctx)
		if err != nil || !at.Equal(o.proof.IntentTime) {
			return o.in.turn.reject("observer-intent")
		}
		id, seq, err := o.identity()
		if err != nil || seq != o.sequence+1 || id.file.Ino == o.before.file.Ino || id.file.Dev != o.before.file.Dev ||
			id.state.Dev != o.before.state.Dev || id.state.Ino != o.before.state.Ino {
			return o.in.turn.reject("observer-identity")
		}
	}
	return o.guarded(ctx)
}

// Existing bytes and identities remain immutable. Only the active attempt's
// directory may change its stamp when the writer appends a linked suffix.
func ins01ObservationExtends(root string, before, after *upgradeJournalSnapshot) bool {
	if before == nil || after == nil || len(before.attempts) != 1 || !reflect.DeepEqual(before.attempts, after.attempts) ||
		!maps.Equal(before.install, after.install) {
		return false
	}
	dir := before.attempts[0]
	active := root + "/service-upgrade/" + dir
	if before.stamps[active].Ino == 0 {
		return false
	}
	for path, old := range before.stamps {
		seen, ok := after.stamps[path]
		if !ok || seen.Dev != old.Dev || seen.Ino != old.Ino || path != active && seen != old {
			return false
		}
	}
	for name, raw := range before.records[dir] {
		if after.records[dir][name] != raw {
			return false
		}
	}
	return true
}

func (o *ins01ForwardObserver) readFiles(ctx context.Context, first bool) bool {
	if upgradeReviewExpired(ctx) || !o.roots.intact() || !o.markerMatches(first) {
		return o.in.turn.reject("observer-marker")
	}
	j, err := scanUpgradeRecords(o.in.Data)
	if err != nil || !ins01ObservationExtends(o.in.Data.Name(), o.journal, j) {
		return o.in.turn.reject("observer-prefix")
	}
	if !o.validateJournal(j, true) {
		return o.in.turn.reject("observer-journal")
	}
	records := j.records[j.attempts[0]]
	if o.generation == "" && len(records) != 12 {
		return o.in.turn.reject("observer-count")
	}
	p := o.proof.Installed
	releases, err := o.roots.scanRelease(ctx, p.Agent.SHA256, o.in.PlanSHA256, j, first)
	if err != nil || releases.installed[1].Size != installedUpgradeAgentSize(p) ||
		releases.target[1].Size != o.plan.Binding.TargetAgentSize {
		return o.in.turn.reject("observer-release")
	}
	files, err := o.roots.openForms(o.in.Data, o.in.PlanSHA256, false)
	if err != nil {
		return o.in.turn.reject("observer-form-open")
	}
	forms, err := files.scan(ctx)
	if files.backups.Close() != nil || err != nil {
		return o.in.turn.reject("observer-form-scan")
	}
	if first {
		raw, err := PlanFileBytes(p)
		if err != nil {
			return false
		}
		initial := upgradeInitialInstall{Plan: string(raw), HelperPreflight: string(o.in.HelperPreflight)}
		updated, err := compareUpgradeFileRecords(o.proof, records, initial, forms.files[0], forms.files[1], false)
		if err != nil || len(updated) != 3 {
			return o.in.turn.reject("observer-form-compare")
		}
		for _, changed := range updated {
			if !changed {
				return o.in.turn.reject("observer-form-change")
			}
		}
		o.forms, o.releases = forms, releases
	} else if releases != o.releases || !reflect.DeepEqual(forms, o.forms) {
		return o.in.turn.reject("observer-drift")
	}
	o.journal = j
	return o.roots.intact() && !upgradeReviewExpired(ctx)
}

func (o *ins01ForwardObserver) markerMatches(first bool) bool {
	m, err := openUpgradeReportMarker(o.in.Data)
	if err != nil {
		return false
	}
	defer m.close()
	parent, held, ok := upgradeAgentLockParent(o.in.Agent)
	named, mount, live := upgradeAgentLockParent(m.state)
	if !ok || !live || parent != named || held != mount || named.Dev != o.before.state.Dev || named.Ino != o.before.state.Ino ||
		!upgradeAgentRecordAbsent(m.state, "revoked.json") || !o.acceptMarker(m.raw, m.fileStamp, first) {
		return false
	}
	// The exchange can precede acknowledgement retirement. Validate any
	// visible acknowledgement against the original invocation in either form.
	if upgradeAgentRecordAbsent(m.state, nodeHealthAckName) {
		return true
	}
	if o.generation == "" || !upgradeAgentRecordAbsent(m.state, nodeHealthAckName+".tmp") {
		return false
	}
	want := upgradegrant.HeartbeatAck{Version: 1, Node: o.proof.NodeID, Invocation: o.units.node.invocation,
		Sequence: o.sequence + 1, Generation: o.generation, Pending: o.pending()}
	ack, err := openUpgradeAgentRecord(o.in.Data, nodeHealthAckName)
	if err != nil {
		return false
	}
	defer ack.close()
	got, complete := upgradegrant.ParseHeartbeatAck(ack.raw)
	return complete && got == want && ack.stateStamp.Dev == named.Dev && ack.stateStamp.Ino == named.Ino
}

// The signed launcher can publish a completed report before the operator
// returns. Allow exactly one pending-to-terminal exchange. The terminal is
// provisional until validateJournal verifies its entire receipt and chain.
func (o *ins01ForwardObserver) acceptMarker(raw []byte, stamp upgradeJournalStamp, first bool) bool {
	if stamp.Dev == 0 || stamp.Ino == 0 {
		return false
	}
	if p, ok := upgradegrant.ParsePending(raw); ok {
		if p != o.pending() || o.terminal.Valid() {
			return false
		}
		if first {
			if o.marker.Ino != 0 {
				return false
			}
			o.marker = stamp
		}
		return o.marker == stamp
	}
	t, ok := upgradegrant.ParseTerminal(raw)
	if !ok || first || o.generation == "" || t.Pending() != o.pending() ||
		o.marker.Ino == 0 || stamp.Dev != o.marker.Dev || stamp.Ino == o.marker.Ino {
		return false
	}
	canonical, err := json.Marshal(t)
	if err != nil || !bytes.Equal(canonical, raw) {
		return false
	}
	if !o.terminal.Valid() {
		o.terminal, o.terminalStamp = t, stamp
	}
	return t == o.terminal && stamp == o.terminalStamp
}

func (o *ins01ForwardObserver) matchesCompletion(j *upgradeJournalSnapshot, observed time.Time) bool {
	if !o.first(j) || o.generation == "" {
		return false
	}
	d := j.attempts[0]
	r := j.records[d]
	var receipt upgradeJournalReceipt
	if !canonicalUpgradeRecord(r["receipt.json"], &receipt) ||
		compareCompletionFiles(receipt, o.releases.target[1], o.forms, o.generation, o.in.TargetSHA256) != nil ||
		!receipt.Completion.StageTimes[0].Equal(o.proof.IntentTime) {
		return false
	}
	t := upgradegrant.Terminal{Plan: o.in.PlanSHA256, Authorization: o.plan.Binding.AuthorizationSHA256,
		Receipt: hash([]byte(r["receipt.json"])), Outcome: "completed"}
	if o.terminal.Valid() && o.terminal != t {
		return false
	}
	raw, err := json.Marshal(o.plan)
	return err == nil && j.matchesForwardReceipt(string(raw), upgradeReport(t), o.proof.upgradePlanEvidence, observed)
}
