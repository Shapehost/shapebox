//go:build !linux

package hostruntime

import (
	"context"
	"os"
)

func publicationImportPairAbsentAt(*os.File, Profile, PublicationRestoreSpec) error {
	return ErrInvalid
}
func removePublicationImportPair(context.Context, *os.File, Profile, PublicationRestoreSpec) error {
	return ErrInvalid
}
