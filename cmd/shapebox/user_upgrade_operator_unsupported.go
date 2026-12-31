//go:build !linux && !darwin

package main

import (
	"errors"
	"io"
)

func userUpgradeAuthorizeCommand([]string, io.Writer) error {
	return errors.New("upgrade authorization requires Linux or macOS")
}

func userUpgradeOperatorCommand([]string, io.Writer) error {
	return errors.New("upgrade coordination requires Linux or macOS")
}
