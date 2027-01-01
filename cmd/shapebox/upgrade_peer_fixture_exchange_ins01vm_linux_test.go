//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && (ins01rollback || ins01fleet)

package main

import (
	"context"
	"encoding/json"
	"net"
	"time"
)

type ins01FixtureOutcome struct {
	Capability, Report string
}

// The private parent captures the two authenticated maintenance plans.
// The launcher receives just their bodies. Keep the optional observation
// of the forward report out of the rollback protocol.
type ins01FixtureReadings struct {
	Before, After json.RawMessage
	Runtime       ins01FixtureRuntime
	Forward       *ins01FixtureOutcome `json:",omitempty"`
}

type ins01FixturePlans struct {
	Before, After []byte
}

type ins01FixtureDigests struct {
	Before, After string
}

// Only after the installed launch and its guest guard have both closed
// successfully can the parent send the two plan bodies. Never extend the
// launch or treat this report as permission to retry a transition.
func (r ins01ParentResult) returnToParent(parent, live context.Context, control net.Conn) error {
	if r.fixture == nil || (r.fixture.Forward != nil) != ins01ForwardInventory || control == nil || !ins01HealthActive(parent) || !ins01HealthActive(live) {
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
