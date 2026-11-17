//go:build !linux

package d03teardown

import "errors"

func renameNoReplace(string, string) error { return errors.New("Linux renameat2 required") }
