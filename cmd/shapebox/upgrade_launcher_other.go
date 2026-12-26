//go:build !linux

package main

import (
	"errors"
	"io"
)

func upgradeSupervisorCheck([]string, io.Writer) error {
	return errors.New("upgrade supervision requires Linux")
}
func upgradeSupervisorChild([]string, io.Writer) error {
	return errors.New("upgrade supervision requires Linux")
}
