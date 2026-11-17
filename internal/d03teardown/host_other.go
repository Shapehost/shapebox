//go:build !linux

package d03teardown

import "errors"

func NewHost() (Host, error) { return nil, errors.New("Linux lab host required") }
