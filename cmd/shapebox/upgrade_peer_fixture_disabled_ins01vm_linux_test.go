//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && !ins01rollback && !ins01fleet && !ins01interrupt

package main

import (
	"context"
	"net"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

type ins01ParentResult struct {
	Terminal upgradegrant.Terminal
	Review   string
}

func (r ins01ParentResult) returnToParent(_, _ context.Context, control net.Conn) error {
	return ins01Send(control, r)
}

func (w *ins01QualificationWitness) forwardLaunch(ctx context.Context, in serviceinstall.INS01LaunchInput) (ins01ParentResult, string) {
	out, why := serviceinstall.INS01Launch(ctx, in)
	return ins01ParentResult{Terminal: out}, why
}
