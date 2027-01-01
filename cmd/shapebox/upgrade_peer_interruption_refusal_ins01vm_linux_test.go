//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01interrupt && !ins01rollback && !ins01fleet && !ins01crash

package main

import (
	"context"
	"github.com/shapehost/shapebox/internal/serviceinstall"
)

const (
	ins01LaunchAction  = "peer-interrupt-v1"
	ins01LaunchMessage = "verified installed interruption after swap and locked readback"
	ins01Signal        = 0
)

func ins01RunInterrupt(ctx context.Context, in serviceinstall.INS01LaunchInput, approved func(string) bool) (serviceinstall.INS01Interrupted, string) {
	return serviceinstall.INS01InterruptAtSwap(ctx, in, approved)
}
