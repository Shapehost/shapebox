//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"context"
	"time"
)

// The private test relay never returns a launch decision from diagnostics.
// Only a child already provisioned with the reviewed plan may identify one
// of these failure points. There is no raw error text, path or signature.
func ins01ChildFailure(stage string) bool {
	switch stage {
	case "child-owner", "child-watch", "child-plan", "child-directories", "child-scope",
		"child-installation", "child-issuance", "child-grant", "child-source", "child-candidate",
		"child-pins", "child-trust", "child-continuity", "child-health", "child-freeze",
		"child-dirs", "child-open", "child-bind", "child-inherited", "child-exclusive",
		"child-worker", "child-preflight", "child-lock", "child-stage", "child-barrier", "child-close",
		"child-window", "child-qualification", "child-publication",
		"child-stop-agent-lock", "child-stop-agent-read", "child-stop-append", "child-stop-authority",
		"child-stop-canceled", "child-stop-cgroup", "child-stop-clock", "child-stop-confirm",
		"child-stop-control", "child-stop-early", "child-stop-first", "child-stop-helper",
		"child-stop-identity", "child-stop-job", "child-stop-memory", "child-stop-pin",
		"child-stop-process", "child-stop-properties", "child-stop-recheck", "child-stop-record",
		"child-stop-reopen", "child-stop-services", "child-stop-staged", "child-stop-stamps",
		"child-stop-timeout", "child-stop-timer", "child-stop-transition", "child-stop-units":
		return true
	}
	return false
}

// A failure consumes the existing turn on both sides, even if a peer
// incorrectly sends a positive response. No retry or retirement follows it.
func (x *ins01Exchange) refuse(ctx context.Context, reviewed, stage string) error {
	if x == nil {
		return ErrRecoveryRequired
	}
	defer x.lost.Store(true)
	if ctx == nil || !validHash(reviewed) || !ins01ChildFailure(stage) || x.lost.Load() || x.closed.Load() {
		return ErrRecoveryRequired
	}
	step, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	q := ins01LaunchChallenge{Role: stage, Reviewed: reviewed}
	_, _ = ins01Call(step, x, false, q, func(ins01LaunchAnswer) bool { return false })
	return ErrRecoveryRequired
}

// Call only after both session goroutines have joined. The serving
// goroutine owns phase. Other evidence is observed directly by the owner.
// A service failure is never upgraded to a positive terminal here.
func (s *ins01LaunchSession) refusal() string {
	if s == nil || s.timeline == nil {
		return "launch-installed"
	}
	t := s.timeline
	// A subsequent authenticated refusal confirms receipt of earlier
	// answers. Never use these counts to decide whether to proceed.
	if s.phase == "child-preflight" {
		switch s.replies {
		case "I":
			return "launch-child-issuer"
		case "IC":
			return "launch-child-inventory"
		case "ICC":
			return "launch-child-inventory-pair"
		case "ICCI":
			return "launch-child-witnesses"
		case "":
		default:
			return "launch-child-other-replies"
		}
	}
	if ins01ChildFailure(s.phase) {
		return "launch-" + s.phase
	}
	if b := s.barrier; b != nil && b.qualification != nil && b.qualification.gate != nil {
		if reason := b.qualification.gate.refusal.Load(); reason != nil {
			switch *reason {
			case "qualification-release", "qualification-window", "qualification-witness",
				"qualification-dispatch", "qualification-installer", "qualification-cancel", "qualification-data",
				"qualification-stage", "qualification-held", "qualification-recheck-owner", "qualification-context", "qualification-finish":
				return "launch-" + *reason
			}
		}
	}
	if t.failed.Load() {
		return "launch-stage-guard"
	}
	if t.record.Load() != nil {
		if s.barrier != nil && s.barrier.start != nil {
			if reason := s.barrier.start.refusal.Load(); reason != nil {
				return "launch-" + *reason
			}
		}
		return "launch-observed-intent"
	}
	if s.announced.Load() {
		return "launch-data-held"
	}
	if s.phase == "accept" && (t.pin.occupied == nil || !t.pin.occupied.Load()) {
		return "launch-unreserved"
	}
	switch s.phase {
	case "accept", "peer", "process", "begin", "instruction", "owner-pins", "issue", "delivery", "requests", "inventory", "issuer", "measurement", "retirement":
		return "launch-" + s.phase
	}
	return "launch-installed"
}
