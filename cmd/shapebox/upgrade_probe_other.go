//go:build !linux

package main

import (
	"errors"
	"io"

	"github.com/shapehost/shapebox/internal/serviceinstall"
)

func runUpgradeProbeChild(_ []string, _ io.Writer, command serviceinstall.UpgradeProbeCommand) error {
	switch command {
	case serviceinstall.UpgradeProbeSnapshot:
		return errors.New("stopped helper observation requires Linux")
	case serviceinstall.UpgradeProbeGeneration:
		return errors.New("upgrade generation observation requires Linux")
	default:
		return errors.New("stopped stack observation requires Linux")
	}
}
