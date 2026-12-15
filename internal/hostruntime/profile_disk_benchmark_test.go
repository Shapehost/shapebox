package hostruntime

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"testing"
)

// BenchmarkProfileDiskVerification measures warm file reads and full pinned
// digest checks only. It does not exercise profile trust or helper admission.
// Run with -cpu=2 -run='^$' -bench='^BenchmarkProfileDiskVerification$' -benchtime=5x -count=5.
func BenchmarkProfileDiskVerification(b *testing.B) {
	dir := b.TempDir()
	const unit = 128 << 20
	disk := func(name string, size int64) Artifact {
		f, err := os.Create(filepath.Join(dir, name))
		if err != nil {
			b.Fatal(err)
		}
		h := sha256.New()
		_, err = io.CopyN(io.MultiWriter(f, h), rand.New(rand.NewSource(size)), size)
		closeErr := f.Close()
		if err != nil {
			b.Fatal(err)
		}
		if closeErr != nil {
			b.Fatal(closeErr)
		}
		return Artifact{Path: f.Name(), SHA256: hex.EncodeToString(h.Sum(nil))}
	}
	p := Profile{RootFS: disk("root", 2*unit), DataDisk: disk("data", unit)}
	for _, mode := range []string{"serial", "two", "observation"} {
		b.Run(mode, func(b *testing.B) {
			ctx := b.Context()
			check := func(a Artifact) error { return verifyArtifact(ctx, a, artifactLimit(p, a)) }
			b.SetBytes(3 * unit)
			for b.Loop() {
				if mode == "observation" {
					if err := verifyObservationDisks(ctx, p); err != nil {
						b.Fatal(err)
					}
					continue
				}
				var rootErr, dataErr error
				if mode == "two" {
					done := make(chan error, 1)
					go func() { done <- check(p.DataDisk) }()
					rootErr = check(p.RootFS)
					dataErr = <-done
				} else {
					rootErr = check(p.RootFS)
					dataErr = check(p.DataDisk)
				}
				if rootErr != nil || dataErr != nil {
					b.Fatalf("root %v, data %v", rootErr, dataErr)
				}
			}
		})
	}
}
