package hostruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"reflect"
	"sort"
	"strings"
	"time"
)

// transitionProvenancePins is retained by a prepared transition session. It is
// neither a grant nor a terminal receipt, and closing it releases no accounting.
type transitionProvenancePins struct {
	root, lane                         *qualificationWorkspacePin
	source, target                     QualificationProvenance
	sourceAcceptance, targetAcceptance AcceptedQualificationProvenance
}

func (p *transitionProvenancePins) Close() {
	if p == nil {
		return
	}
	if p.lane != nil {
		p.lane.Close()
		p.lane = nil
	}
	if p.root != nil {
		p.root.Close()
		p.root = nil
	}
}

// resolveTransitionProvenanceLocked is called while the fleet lifecycle gate is
// held. The public key and observer come from helper configuration, never JSON.
// Source records may be historical; the target acceptance and environment must
// still be current. Fresh action authority remains a separate requirement.
func (f *PersistentFleet) resolveTransitionProvenanceLocked(ctx context.Context, c TransitionResumeCommand, public string, observe qualificationProvenanceObserver) (*transitionProvenancePins, error) {
	if f.closed || f.qualification == nil || observe == nil || !c.Valid() {
		return nil, ErrInvalid
	}
	p := &transitionProvenancePins{}
	failed := true
	defer func() {
		if failed {
			p.Close()
		}
	}()
	var err error
	// CKP-12: each refusal names its step with a host constant
	// (withHostDetail); the error text and errors.Is behavior are unchanged.
	p.root, err = pinQualificationWorkspace(f.p.Workspace)
	if err != nil {
		return nil, withHostDetail("root qualification pin", err)
	}
	p.lane, err = pinQualificationWorkspace(f.qualification.profile.Workspace)
	if err != nil {
		return nil, withHostDetail("lane qualification pin", err)
	}
	p.source, p.sourceAcceptance, err = f.resolveTransitionCaptureLocked(ctx, p.root, c.Evidence.Source, c.Evidence.NodeID, public)
	if err != nil {
		return nil, withHostDetail("source capture", err)
	}
	p.target, p.targetAcceptance, err = f.resolveTransitionCaptureLocked(ctx, p.root, c.Evidence.Target, c.Evidence.NodeID, public)
	if err != nil {
		return nil, withHostDetail("target capture", err)
	}
	if p.source.CompletedAt.After(c.Manifest.CreatedAt) || p.sourceAcceptance.Acceptance.AcceptedAt.After(c.Manifest.CreatedAt.Add(5*time.Second)) || p.targetAcceptance.Acceptance.Epoch <= p.sourceAcceptance.Acceptance.Epoch || !p.root.matches(p.source.Root) || !p.lane.matches(p.source.Lane) {
		return nil, withHostDetail("capture order", ErrRecoveryRequired)
	}
	if err = requireQualificationSourceWindow(ctx, p.root, c.Manifest, p.source); err != nil {
		return nil, withHostDetail("source window", err)
	}
	if err = p.revalidate(ctx, f.p, f.qualification.profile, c, observe); err != nil {
		return nil, err
	}
	failed = false
	return p, nil
}

func (p *transitionProvenancePins) revalidate(ctx context.Context, root, lane Profile, c TransitionResumeCommand, observe qualificationProvenanceObserver) error {
	now := time.Now().UTC()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if p == nil || p.root == nil || p.lane == nil || !c.Policy.ValidAt(now) {
		return withHostDetail("policy window", ErrRecoveryRequired)
	}
	if !now.Before(p.targetAcceptance.Acceptance.ValidUntil) || now.Before(p.targetAcceptance.Acceptance.AcceptedAt) {
		return withHostDetail("target acceptance window", ErrRecoveryRequired)
	}
	if !p.root.matches(p.target.Root) || !p.lane.matches(p.target.Lane) {
		return withHostDetail("qualification workspace changed", ErrRecoveryRequired)
	}
	rg, rc, err := observe(ctx, root)
	if err != nil {
		return withHostDetail("root host observation", err)
	}
	lg, lc, err := observe(ctx, lane)
	if err != nil {
		return withHostDetail("lane host observation", err)
	}
	// CKP-108: a mismatch also names the fields that differ, so a refused
	// launch says which part of the host moved.
	switch {
	case rg.hash() != p.target.Root.hash() || !p.root.matches(rg):
		return withHostDetail("root host generation changed", withHostDetail(transitionFieldDifference(p.target.Root, rg), ErrGenerationConflict))
	case lg.hash() != p.target.Lane.hash() || !p.lane.matches(lg):
		return withHostDetail("lane host generation changed", withHostDetail(transitionFieldDifference(p.target.Lane, lg), ErrGenerationConflict))
	case rc != p.target.RootCompatibility:
		return withHostDetail("root compatibility changed", withHostDetail(transitionFieldDifference(p.target.RootCompatibility, rc), ErrGenerationConflict))
	case lc != p.target.LaneCompatibility:
		return withHostDetail("lane compatibility changed", withHostDetail(transitionFieldDifference(p.target.LaneCompatibility, lc), ErrGenerationConflict))
	}
	return ctx.Err()
}

// transitionFieldDifference names, by JSON field and in order, the top-level
// fields that differ between a pinned observation and a fresh one, as a fixed
// host detail ("differs cgroup_inode resource_envelope"). Equal encodings
// (only the workspace pin moved) name the pin. Values are never copied.
func transitionFieldDifference(pinned, current any) string {
	var a, b map[string]json.RawMessage
	ra, ea := json.Marshal(pinned)
	rb, eb := json.Marshal(current)
	if ea != nil || eb != nil || json.Unmarshal(ra, &a) != nil || json.Unmarshal(rb, &b) != nil {
		return ""
	}
	keys := map[string]bool{}
	for k := range a {
		keys[k] = true
	}
	for k := range b {
		keys[k] = true
	}
	var differ []string
	for k := range keys {
		if !bytes.Equal(a[k], b[k]) {
			differ = append(differ, k)
		}
	}
	if len(differ) == 0 {
		return "workspace pin"
	}
	sort.Strings(differ)
	out := "differs"
	for _, k := range differ {
		if len(out)+1+len(k) > 60 {
			return out + " more"
		}
		out += " " + k
	}
	return out
}

// Resolve by the full immutable capture digest, not by a caller-selected path.
// The bounded protected directory is authoritative only together with the exact
// local smoke journal and control-plane signature.
func (f *PersistentFleet) resolveTransitionCaptureLocked(ctx context.Context, root *qualificationWorkspacePin, env CheckpointTransitionEnvironment, node, public string) (QualificationProvenance, AcceptedQualificationProvenance, error) {
	var zero QualificationProvenance
	var empty AcceptedQualificationProvenance
	fd, err := root.captureDirectory(false)
	if err != nil {
		return zero, empty, err
	}
	directory := os.NewFile(uintptr(fd), "transition provenance inventory")
	entries, err := directory.ReadDir(2*qualificationProvenanceMaxRecords + 1)
	directory.Close()
	if err != nil && err != io.EOF {
		return zero, empty, err
	}
	if len(entries) > 2*qualificationProvenanceMaxRecords {
		return zero, empty, ErrRecoveryRequired
	}
	var match QualificationProvenance
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return zero, empty, err
		}
		name := entry.Name()
		suffix := ".capture.json"
		if strings.HasSuffix(name, ".accepted.json") {
			suffix = ".accepted.json"
		}
		id := strings.TrimSuffix(name, suffix)
		if !operationPattern.MatchString(id) || entry.Type()&os.ModeType != 0 {
			return zero, empty, ErrRecoveryRequired
		}
		if suffix != ".capture.json" {
			continue
		}
		capture, err := readQualificationProvenanceData(root, id)
		if err != nil {
			return zero, empty, err
		}
		if capture.SHA256() != env.ProvenanceSHA256 {
			continue
		}
		if match.Version != 0 {
			return zero, empty, ErrRecoveryRequired
		}
		match = capture
	}
	if match.Version == 0 {
		return zero, empty, ErrNotFound
	}
	// One directory barrier for every capture read above (see scanJournal).
	if err := qualificationCaptureBarrier(root); err != nil {
		return zero, empty, err
	}
	actual, err := match.EnvironmentForCompatibility(env.Compatibility)
	if err != nil || !reflect.DeepEqual(actual, env) || match.Root.ProfileSHA256 != profileHash(f.p) || match.Lane.ProfileSHA256 != profileHash(f.qualification.profile) {
		return zero, empty, ErrRecoveryRequired
	}
	receipt, err := lookup(ctx, f.qualification.profile, match.Receipt.OperationID)
	if err != nil || snapshotHash(receipt) != match.ReceiptSHA256 {
		return zero, empty, ErrRecoveryRequired
	}
	accepted, found, err := readQualificationAcceptance(root, match, public)
	if err != nil {
		return zero, empty, err
	}
	if !found || accepted.Acceptance.NodeID != node {
		return zero, empty, ErrRecoveryRequired
	}
	return match, accepted, nil
}
