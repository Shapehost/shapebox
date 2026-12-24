//go:build unix

package machines

import "context"

// Hold the issuer's selector and its directory through the final witness
// reply. Replacing either invalidates custody even if the bytes match.
type qualifiedSelectorFile struct {
	*pairedPrivateFile
	selector qualifiedIssuerSelector
}

func openQualifiedSelector(ctx context.Context, path string, pin [32]byte) (*qualifiedSelectorFile, error) {
	if !pairedCustodyLive(ctx) || pin == [32]byte{} {
		return nil, ErrConflict
	}
	file, err := openPairedPrivate(ctx, path, int64(len(qualifiedIssuerSelectorDomain))+1, maxQualifiedSelectorSize)
	if err != nil {
		return nil, ErrConflict
	}
	raw := make([]byte, file.record.size)
	defer clear(raw)
	if n, err := file.file.ReadAt(raw, 0); err != nil || n != len(raw) {
		file.close()
		return nil, ErrConflict
	}
	selector, err := decodeQualifiedIssuerSelector(raw, pin)
	if err != nil || !file.intact() || !pairedCustodyLive(ctx) {
		file.close()
		return nil, ErrConflict
	}
	return &qualifiedSelectorFile{pairedPrivateFile: file, selector: selector}, nil
}
