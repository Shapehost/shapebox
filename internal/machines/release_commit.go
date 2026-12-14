package machines

// confirmedRelease withholds both the receipt and replay flag on commit
// errors. The caller must retry the exact receipt to learn whether the
// release took effect, including when the commit acknowledgement was lost.
func confirmedRelease[T any](receipt T, replayed bool, err error) (T, bool, error) {
	if err != nil {
		var zero T
		return zero, false, err
	}
	return receipt, replayed, nil
}

// Withhold provisional results on both rollback and lost acknowledgement.
func confirmedResult[T any](value T, err error) (T, error) {
	if err != nil {
		var zero T
		return zero, err
	}
	return value, nil
}
