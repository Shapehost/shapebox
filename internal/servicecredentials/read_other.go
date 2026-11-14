//go:build !linux

package servicecredentials

import "errors"

func Read(string) ([]byte, error) { return nil, errors.New("service credentials require Linux") }
