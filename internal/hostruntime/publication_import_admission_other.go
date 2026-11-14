//go:build !linux

package hostruntime

func publicationAdmissionWrite(string, string, any) error { return ErrInvalid }
