//go:build !linux

package d03teardown

import "errors"

func renameNoReplace(string, string) error { return errors.New("Linux renameat2 required") }

func mountID(string) (uint64, error) { return 0, errors.New("Linux statx required") }
