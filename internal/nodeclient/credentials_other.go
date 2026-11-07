//go:build !linux

package nodeclient

import "errors"

func readCredential(string) ([]byte, error) {
	return nil, errors.New("service credentials require Linux")
}
