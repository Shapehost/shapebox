//go:build !linux

package main

import "os"

func previewOperatorCommand([]string, *os.File) error {
	return errPreviewOperator
}
