//go:build !linux

package hostruntime

import (
	"context"
	"os"
)

func allocatePublicationPairAt(context.Context, *os.File, Profile, PublicationRestoreSpec, func(string) error) error {
	return ErrInvalid
}
func writePublicationChunk(context.Context, *os.File, Profile, PublicationRestoreSpec, string, int64, []byte) error {
	return ErrInvalid
}
func sealPublicationPair(context.Context, *os.File, Profile, PublicationRestoreSpec) error {
	return ErrInvalid
}
