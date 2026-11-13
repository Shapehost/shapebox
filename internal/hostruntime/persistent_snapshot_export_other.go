//go:build !linux

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
)

func exportBytesHash(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func readExportChunk(context.Context, string, ExportCommand, string, int64, int64) ([]byte, error) {
	return nil, ErrRecoveryRequired
}

func saveExportSeal(string, ExportCommand) error { return ErrRecoveryRequired }
