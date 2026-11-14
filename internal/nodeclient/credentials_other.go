//go:build !linux

package nodeclient

import "github.com/ccycv/agents-cloud/internal/servicecredentials"

func readCredential(path string) ([]byte, error) {
	return servicecredentials.Read(path)
}
