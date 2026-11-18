//go:build !linux

package m3teardown

import "errors"

func NewHost() (Host, error) { return nil, errors.New("Linux lab host required") }
