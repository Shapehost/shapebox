//go:build !linux

package hostruntime

import "os"

func publicationAdmissionWriteAt(*os.File, string, any) error { return ErrInvalid }
