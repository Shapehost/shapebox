//go:build !linux && !darwin

package main

import (
	"errors"
	"io"
)

func userUpgradeOperatorCommand([]string, io.Writer) error {
	return errors.New("upgrade coordination requires Linux or macOS")
}
