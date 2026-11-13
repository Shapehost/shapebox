//go:build !linux

package hostruntime

import "context"

func allocatePublicationPair(context.Context, Profile, PublicationRestoreSpec) error {
	return ErrInvalid
}
func writePublicationChunk(context.Context, Profile, PublicationRestoreSpec, string, int64, []byte) error {
	return ErrInvalid
}
func sealPublicationPair(context.Context, Profile, PublicationRestoreSpec) error { return ErrInvalid }
