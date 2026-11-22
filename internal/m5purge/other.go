//go:build !linux

package m5purge

import (
	"context"
	"errors"
)

var errLinux = errors.New("Linux lab host required")

func Production(t *Teardown) *Env { return &Env{Teardown: t, Root: "/"} }

func (e *Env) Plan(context.Context, PlanOptions) (string, *Plan, error) { return "", nil, errLinux }

func (e *Env) Apply(context.Context, string) (*Receipt, error) { return nil, errLinux }
