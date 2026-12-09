//go:build !linux

package nodeclient

import "github.com/shapehost/shapebox/internal/servicecredentials"

func readCredential(path string) ([]byte, error) {
	return servicecredentials.Read(path)
}
