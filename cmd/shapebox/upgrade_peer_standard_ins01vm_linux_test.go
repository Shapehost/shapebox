//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && !ins01interrupt

package main

import (
	"context"

	"github.com/shapehost/shapebox/internal/serviceinstall"
)

const ins01InterruptMode = false

// An issued intent is published once. Reservation, the stopped-node
// measurement, and the final heartbeat each challenge that same pin
// on both sides of their protected read.
const ins01IntentRequests = 1 + 2*3 + ins01ReportChallenges

func (l *ins01Link) reviewLaunch(ctx context.Context, scope ins01PeerScope, bundle serviceinstall.INS01ChildChannels) error {
	return l.reviewOperator(ctx, scope, bundle)
}
