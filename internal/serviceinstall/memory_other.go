//go:build !linux

package serviceinstall

import "errors"

func memoryKernelBoundary() error { return errors.New("Linux required") }

func memoryProcBoundary() error { return errors.New("Linux required") }
