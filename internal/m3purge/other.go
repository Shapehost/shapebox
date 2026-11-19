//go:build !linux

package m3purge

import (
	"context"
	"errors"
)

var errLinux = errors.New("Linux lab host required")

func Production() *Env { return &Env{Root: "/"} }

func (e *Env) Plan(context.Context, PlanOptions) (string, *Plan, error) { return "", nil, errLinux }

func (e *Env) Apply(context.Context, string) (*Receipt, error) { return nil, errLinux }
