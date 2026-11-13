//go:build !linux

package hostruntime

import "context"

func publicationImportPairAbsent(Profile, PublicationRestoreSpec) error { return ErrInvalid }
func removePublicationImportPair(context.Context, Profile, PublicationRestoreSpec) error {
	return ErrInvalid
}
