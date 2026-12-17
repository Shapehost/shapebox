//go:build !linux

package main

import (
	"errors"
	"io"
)

func upgradeProbeChild([]string, io.Writer) error {
	return errors.New("stopped helper observation requires Linux")
}
