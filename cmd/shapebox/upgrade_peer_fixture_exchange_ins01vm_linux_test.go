//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01rollback

package main

import (
	"context"
	"encoding/json"
	"net"
	"time"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Only the private media parent sees these reports. It already owns the
// authenticated client and captures the two maintenance GET responses.
// Keep the launcher independent of that client's session credentials.
type ins01FixtureReadings struct {
	Before, After json.RawMessage
	Runtime       serviceinstall.INS01RollbackRuntimeReport
}

type ins01FixturePlans struct {
	Before, After []byte
}

type ins01FixtureDigests struct {
	Before, After string
}

func ins01CheckedReadings(before, after []byte, out serviceinstall.INS01RollbackResult,
	r upgradegrant.RollbackHeartbeatRegistration, first ins01RestartRow) (*ins01FixtureReadings, error) {
	var b ins01FixtureSnapshot
	report := out.Runtime
	if report.Version != 1 || report.ReceiptSHA256 != out.Receipt || report.PlanSHA256 != out.Plan ||
		report.InventorySHA256 != out.Inventory || report.Source.GenerationSHA256 != r.SourceGeneration ||
		report.Restored.GenerationSHA256 != r.Generation || report.Restored.NodeInvocation != first.invocation ||
		!ins01FixturePair(before, after, r) || !ins01FixtureDecode(after, 4096, &b) ||
		!b.confirmed(r, first, out.Confirmation, out.VerifiedAt) || out.Plan != r.Binding.PlanSHA256 ||
		out.Generation != r.Generation || !ins01ExpectedPin(out.Receipt) || !ins01ExpectedPin(out.Inventory) {
		return nil, errINS01Peer
	}
	return &ins01FixtureReadings{Before: before, After: after, Runtime: report}, nil
}

// Only after the installed launch and its guest guard have both closed
// successfully can the parent send the two plan bodies. Never extend the
// launch or treat this report as permission to retry a transition.
func (r ins01ParentResult) returnToParent(parent, live context.Context, control net.Conn) error {
	if r.fixture == nil || control == nil || !ins01HealthActive(parent) || !ins01HealthActive(live) {
		return errINS01Peer
	}
	step, cancel := context.WithTimeout(live, 5*time.Second)
	defer cancel()
	until, _ := step.Deadline()
	original, _ := parent.Deadline()
	if control.SetDeadline(until) != nil || ins01Send(control, r.fixture) != nil {
		return errINS01Peer
	}
	var plans ins01FixturePlans
	if ins01Receive(control, &plans) != nil || !ins01HealthActive(step) {
		return errINS01Peer
	}
	a, err := ins01BindFixture(r.fixture.Before, plans.Before)
	if err != nil {
		return errINS01Peer
	}
	b, err := ins01BindFixture(r.fixture.After, plans.After)
	if err != nil || !ins01HealthActive(step) {
		return errINS01Peer
	}
	digests := ins01FixtureDigests{ins01Digest(a), ins01Digest(b)}
	if digests.Before == digests.After || ins01Send(control, digests) != nil ||
		!ins01HealthActive(step) || ins01Send(control, r) != nil || !ins01HealthActive(step) || control.SetDeadline(original) != nil {
		return errINS01Peer
	}
	return nil
}
