package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
)

// Open the running executable for each validation. Keep memory bounded
// independently of its size and count bytes even on rejected reads.
func generationHelperDigest(ctx context.Context, path string, limit int64) (digest string, err error) {
	finish := beginGenerationArtifact(generationArtifactContext(ctx, 6))
	var n int64
	defer func() { finish(n, err) }()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	digest, n, err = hashGenerationHelper(ctx, f, limit)
	return digest, err
}

func hashGenerationHelper(ctx context.Context, r io.Reader, limit int64) (string, int64, error) {
	hash := sha256.New()
	input := io.LimitReader(r, limit+1)
	var total int64
	buf := make([]byte, 64<<10)
	for {
		if err := ctx.Err(); err != nil {
			return "", total, err
		}
		n, err := input.Read(buf)
		total += int64(n)
		if err != nil && err != io.EOF {
			return "", total, err
		}
		if total > limit {
			return "", total, errors.New("host generation input exceeds bound")
		}
		hash.Write(buf[:n])
		if err == io.EOF {
			if err := ctx.Err(); err != nil {
				return "", total, err
			}
			return hex.EncodeToString(hash.Sum(nil)), total, nil
		}
	}
}
