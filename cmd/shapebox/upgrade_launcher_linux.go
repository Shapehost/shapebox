package main

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/shapehost/shapebox/internal/serviceinstall"
)

func upgradeSupervisorCheck(args []string, out io.Writer) error {
	if len(args) != 2 || args[0] != "--plan-sha256" {
		return errors.New("usage: shapebox node upgrade-supervisor-check --plan-sha256 DIGEST")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if serviceinstall.CheckUpgradeLauncher(ctx, args[1]) != nil || ctx.Err() != nil {
		return errors.New("upgrade supervisor channel unavailable")
	}
	const response = "supervisor_channel_verified\n"
	n, err := io.WriteString(out, response)
	if err == nil && n != len(response) {
		return io.ErrShortWrite
	}
	return err
}
func upgradeSupervisorChild(args []string, out io.Writer) error {
	return serviceinstall.CheckUpgradeLauncherChild(args, out)
}
