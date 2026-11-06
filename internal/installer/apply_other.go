//go:build !linux

package installer

import (
	"errors"
	"os"
)

func lockApplyDirectory(string) (*os.File, error) { return nil, errors.New("Linux apply required") }
func renameAbsent(string, string) error           { return errors.New("Linux apply required") }
func linkAbsent(string, string) error             { return errors.New("Linux apply required") }

func rootOwnedPath(string) error { return errors.New("Linux apply required") }
