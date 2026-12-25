package release

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(b []byte) (int, error) {
	if e := r.ctx.Err(); e != nil {
		return 0, e
	}
	return r.r.Read(b)
}
func verifiedManifest(ctx context.Context, mp, sp string, pub ed25519.PublicKey, want Expectation) (Manifest, Digests, error) {
	var zero Manifest
	if ctx == nil || len(pub) != ed25519.PublicKeySize || !validVersion(want.Version) || want.OS != "linux" || want.Arch != "amd64" || want.MinSecurityEpoch < 0 || want.MinSecurityEpoch > MaxSecurityEpoch {
		return zero, Digests{}, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return zero, Digests{}, e
	}
	b, e := readBounded(mp, MaxManifestBytes)
	if e != nil {
		return zero, Digests{}, e
	}
	m, e := decodeCanonical(b)
	if e != nil {
		return zero, Digests{}, e
	}
	sig, e := readBounded(sp, ed25519.SignatureSize)
	if e != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(pub, append([]byte(domain), b...), sig) {
		return zero, Digests{}, ErrInvalid
	}
	if m.KeyID != KeyID(pub) || m.Version != want.Version || m.OS != want.OS || m.Arch != want.Arch || !want.matchesReview(m) {
		return zero, Digests{}, ErrInvalid
	}
	mh, sh := sha256.Sum256(b), sha256.Sum256(sig)
	return m, Digests{ManifestSHA256: hex.EncodeToString(mh[:]), SignatureSHA256: hex.EncodeToString(sh[:])}, nil
}

func verifiedArchive(ctx context.Context, mp, sp, ap string, pub ed25519.PublicKey, want Expectation) (Manifest, *os.File, Digests, error) {
	var zero Manifest
	m, digests, e := verifiedManifest(ctx, mp, sp, pub, want)
	if e != nil {
		return zero, nil, Digests{}, e
	}
	if filepath.Base(ap) != m.Archive.Name {
		return zero, nil, Digests{}, ErrInvalid
	}
	f, e := openRegular(ap, MaxArchiveBytes)
	if e != nil {
		return zero, nil, Digests{}, e
	}
	h := sha256.New()
	n, e := io.CopyBuffer(h, contextReader{ctx, io.LimitReader(f, MaxArchiveBytes+1)}, make([]byte, 32<<10))
	if e != nil || n != m.Archive.Size || hex.EncodeToString(h.Sum(nil)) != m.Archive.SHA256 {
		f.Close()
		if e != nil {
			return zero, nil, Digests{}, e
		}
		return zero, nil, Digests{}, ErrInvalid
	}
	if _, e = f.Seek(0, 0); e != nil {
		f.Close()
		return zero, nil, Digests{}, e
	}
	return m, f, digests, nil
}

// Verify authenticates compressed bytes before decompressing and validates every
// regular file against the signed list. No files are written. A release that carries
// a compatibility record (CompatPath) verifies only if the record passes the strict
// reader; VerifyWithCompat also returns it. A release verifies only if every
// binary's SBOM is present and describes that binary (sbom.go). A manifest of a
// format other than Format is refused with a *FormatError.
func Verify(ctx context.Context, mp, sp, ap string, pub ed25519.PublicKey, want Expectation) (Manifest, error) {
	m, _, e := VerifyWithCompat(ctx, mp, sp, ap, pub, want)
	return m, e
}

// VerifyWithCompat is Verify that also returns the verified compatibility record, or
// nil for a release without one.
func VerifyWithCompat(ctx context.Context, mp, sp, ap string, pub ed25519.PublicKey, want Expectation) (Manifest, *CompatRecord, error) {
	m, record, _, err := VerifyWithDigests(ctx, mp, sp, ap, pub, want)
	return m, record, err
}

// Digests identifies the canonical manifest and raw detached signature.
type Digests struct {
	ManifestSHA256  string
	SignatureSHA256 string
}

// VerifyWithDigests returns the same results as VerifyWithCompat plus hashes
// of the exact bytes used in signature verification. No path is reopened to
// collect evidence, and a failed archive or policy check returns zero digests.
func VerifyWithDigests(ctx context.Context, mp, sp, ap string, pub ed25519.PublicKey, want Expectation) (Manifest, *CompatRecord, Digests, error) {
	m, f, digests, e := verifiedArchive(ctx, mp, sp, ap, pub, want)
	if e != nil {
		return Manifest{}, nil, Digests{}, e
	}
	defer f.Close()
	entry, e := compatEntry(m)
	if e != nil {
		return Manifest{}, nil, Digests{}, e
	}
	captured := map[string][]byte{}
	paths := capturedPaths(m, entry)
	// Without a record or required SBOMs, unpack keeps its own verify-only path.
	var put func(Entry, io.Reader) error
	if len(paths) != 0 {
		put = captureFiles(nil, paths, captured)
	}
	if e = unpack(ctx, f, m, put); e != nil {
		return Manifest{}, nil, Digests{}, e
	}
	record, e := decodeCaptured(m, entry, captured[CompatPath])
	if e != nil {
		return Manifest{}, nil, Digests{}, e
	}
	if e = checkCaptured(m, captured); e != nil {
		return Manifest{}, nil, Digests{}, e
	}
	if e = checkSecurityFloor(record, want); e != nil {
		return Manifest{}, nil, Digests{}, e
	}
	return m, record, digests, nil
}

// unpack requires canonical USTAR headers. Raw header validation rejects hidden
// PAX/GNU extension records that archive/tar otherwise transparently consumes.
func unpack(ctx context.Context, f *os.File, m Manifest, put func(Entry, io.Reader) error) error {
	compressedHash := sha256.New()
	br := bufio.NewReader(io.TeeReader(contextReader{ctx, f}, compressedHash))
	gz, e := gzip.NewReader(br)
	if e != nil {
		return ErrInvalid
	}
	defer gz.Close()
	gz.Multistream(false)
	if gz.Name != "" || gz.Comment != "" || len(gz.Extra) != 0 || !gz.ModTime.IsZero() || gz.OS != 255 {
		return ErrInvalid
	}
	for _, entry := range m.Files {
		header := make([]byte, 512)
		if _, e = io.ReadFull(gz, header); e != nil {
			return ErrInvalid
		}
		expected := &tar.Header{Name: entry.Path, Mode: int64(entry.Mode), Size: entry.Size, Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0), Format: tar.FormatUSTAR}
		// Generate the exact canonical header using the standard USTAR encoder.
		writer := &headerWriter{}
		tw := tar.NewWriter(writer)
		if e = tw.WriteHeader(expected); e != nil {
			return ErrInvalid
		}
		if len(writer.b) != 512 || !equalBytes(header, writer.b) {
			return ErrInvalid
		}
		h := sha256.New()
		limited := &io.LimitedReader{R: gz, N: entry.Size}
		reader := contextReader{ctx, io.TeeReader(limited, h)}
		if put != nil {
			e = put(entry, reader)
		} else {
			_, e = io.CopyBuffer(io.Discard, reader, make([]byte, 32<<10))
		}
		if e != nil {
			return e
		}
		// Check both the exact byte count and hash, including verify-only calls.
		if limited.N != 0 || hex.EncodeToString(h.Sum(nil)) != entry.SHA256 {
			return ErrInvalid
		}
		padding := (512 - entry.Size%512) % 512
		if padding > 0 {
			b := make([]byte, padding)
			if _, e = io.ReadFull(gz, b); e != nil || !allZero(b) {
				return ErrInvalid
			}
		}
	}
	end := make([]byte, 1024)
	if _, e = io.ReadFull(gz, end); e != nil || !allZero(end) {
		return ErrInvalid
	}
	var one [1]byte
	if n, e := gz.Read(one[:]); n != 0 || e != io.EOF {
		return ErrInvalid
	}
	if e = gz.Close(); e != nil {
		return ErrInvalid
	}
	if _, e = br.ReadByte(); e != io.EOF {
		return ErrInvalid
	}
	if hex.EncodeToString(compressedHash.Sum(nil)) != m.Archive.SHA256 {
		return ErrInvalid
	}
	return ctx.Err()
}

type headerWriter struct{ b []byte }

func (w *headerWriter) Write(b []byte) (int, error) { w.b = append(w.b, b...); return len(b), nil }
func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
func allZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

// Extract publishes a validated tree with 0755 directories. Every failure before
// publication, including a refused write (ENOSPC), a failed fsync and a failed
// rename, removes the private staging directory and publishes nothing, so the call
// can be retried. If the destination directory fsync fails after the rename, the
// tree is moved back and removed too; only if that move also fails is the complete
// tree left at the destination, reported as an ExtractError with Published set.
// A failed staging or publication step is reported as *ExtractError; refusals of the
// inputs or the destination parent keep their earlier errors.
func Extract(ctx context.Context, mp, sp, ap string, pub ed25519.PublicKey, want Expectation, dest string) (Manifest, error) {
	m, _, e := ExtractWithCompat(ctx, mp, sp, ap, pub, want, dest)
	return m, e
}

// ExtractWithCompat is Extract that also returns the verified compatibility record,
// or nil for a release without one. An invalid record publishes nothing.
func ExtractWithCompat(ctx context.Context, mp, sp, ap string, pub ed25519.PublicKey, want Expectation, dest string) (Manifest, *CompatRecord, error) {
	m, record, e := extract(ctx, mp, sp, ap, pub, want, dest)
	if e != nil {
		return Manifest{}, nil, e
	}
	return m, record, nil
}
func extract(ctx context.Context, mp, sp, ap string, pub ed25519.PublicKey, want Expectation, dest string) (Manifest, *CompatRecord, error) {
	m, f, _, e := verifiedArchive(ctx, mp, sp, ap, pub, want)
	if e != nil {
		return Manifest{}, nil, e
	}
	defer f.Close()
	if !filepath.IsAbs(dest) || filepath.Clean(dest) != dest || dest == "/" {
		return Manifest{}, nil, ErrInvalid
	}
	entry, e := compatEntry(m)
	if e != nil {
		return Manifest{}, nil, e
	}
	parent, e := openAbsolute(filepath.Dir(dest), unix.O_RDONLY|unix.O_DIRECTORY, true)
	if e != nil {
		return Manifest{}, nil, e
	}
	defer unix.Close(parent)
	var random [16]byte
	if _, e = rand.Read(random[:]); e != nil {
		return Manifest{}, nil, e
	}
	stage := ".release-" + hex.EncodeToString(random[:])
	if e = step("stage", stage, func() error { return unix.Mkdirat(parent, stage, 0700) }); e != nil {
		return Manifest{}, nil, e
	}
	fd, e := unix.Openat(parent, stage, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		unix.Unlinkat(parent, stage, unix.AT_REMOVEDIR)
		return Manifest{}, nil, &ExtractError{Op: "stage", Err: e}
	}
	defer unix.Close(fd)
	var files, dirs []string
	published := false
	// Cleanup works through the staging directory's own descriptor, so it removes only
	// what this invocation created, whatever name the directory has by then.
	defer func() {
		if !published {
			for i := len(files) - 1; i >= 0; i-- {
				unix.Unlinkat(fd, files[i], 0)
			}
			for i := len(dirs) - 1; i >= 0; i-- {
				unix.Unlinkat(fd, dirs[i], unix.AT_REMOVEDIR)
			}
			unix.Unlinkat(parent, stage, unix.AT_REMOVEDIR)
		}
	}()
	known := map[string]bool{}
	put := func(entry Entry, r io.Reader) error {
		parts := strings.Split(path.Dir(entry.Path), "/")
		prefix := ""
		for _, part := range parts {
			if part == "." {
				continue
			}
			prefix = path.Join(prefix, part)
			if !known[prefix] {
				if e := step("mkdir", prefix, func() error { return unix.Mkdirat(fd, prefix, 0700) }); e != nil {
					return e
				}
				dirs = append(dirs, prefix)
				known[prefix] = true
			}
		}
		var outfd int
		if e := step("create", entry.Path, func() (e error) {
			outfd, e = unix.Openat(fd, entry.Path, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
			return e
		}); e != nil {
			return e
		}
		files = append(files, entry.Path)
		out := os.NewFile(uintptr(outfd), entry.Path)
		n, e := io.CopyBuffer(extractWriter{out, entry.Path}, r, make([]byte, 32<<10))
		if e == nil && n != entry.Size {
			e = ErrInvalid
		}
		if e == nil {
			e = step("chmod", entry.Path, func() error { return out.Chmod(os.FileMode(entry.Mode)) })
		}
		if e == nil {
			e = step("sync", entry.Path, out.Sync)
		}
		ce := out.Close()
		if e == nil && ce != nil {
			e = &ExtractError{Op: "close", Err: ce}
		}
		return e
	}
	captured := map[string][]byte{}
	if e = unpack(ctx, f, m, captureFiles(put, capturedPaths(m, entry), captured)); e != nil {
		return Manifest{}, nil, e
	}
	record, e := decodeCaptured(m, entry, captured[CompatPath])
	if e != nil {
		return Manifest{}, nil, e
	}
	if e = checkCaptured(m, captured); e != nil {
		return Manifest{}, nil, e
	}
	// A release below the asserted floor publishes nothing.
	if e = checkSecurityFloor(record, want); e != nil {
		return Manifest{}, nil, e
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		if e = step("dirsync", dirs[i], func() error {
			d, e := unix.Openat(fd, dirs[i], unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
			if e != nil {
				return e
			}
			e = unix.Fchmod(d, 0755)
			if e == nil {
				e = unix.Fsync(d)
			}
			unix.Close(d)
			return e
		}); e != nil {
			return Manifest{}, nil, e
		}
	}
	if e = step("stagesync", stage, func() error {
		if e := unix.Fchmod(fd, 0755); e != nil {
			return e
		}
		return unix.Fsync(fd)
	}); e != nil {
		return Manifest{}, nil, e
	}
	if e = ctx.Err(); e != nil {
		return Manifest{}, nil, e
	}
	base := filepath.Base(dest)
	if e = step("rename", base, func() error { return renameExclusive(parent, stage, base) }); e != nil {
		return Manifest{}, nil, e
	}
	if e = step("parentsync", base, func() error { return unix.Fsync(parent) }); e != nil {
		// The rename may not be durable. Move the tree back under its private staging
		// name (never replacing anything) so the deferred cleanup removes it and the
		// call stays retryable; if that fails, the complete tree stays published.
		if re := step("unpublish", base, func() error { return renameExclusive(parent, base, stage) }); re != nil {
			published = true
			e.(*ExtractError).Published = true
		}
		return Manifest{}, nil, e
	}
	published = true
	return m, record, nil
}
