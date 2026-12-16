package release

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// MetadataReceipt identifies only the documents read and authenticated.
// It deliberately contains neither an installable manifest nor archive evidence.
type MetadataReceipt struct {
	Operation       string  `json:"operation"`
	ArchiveVerified bool    `json:"archive_verified"`
	Format          int     `json:"format"`
	Product         string  `json:"product"`
	Version         string  `json:"version"`
	OS              string  `json:"os"`
	Arch            string  `json:"arch"`
	SourceCommit    string  `json:"source_commit"`
	KeyID           string  `json:"key_id"`
	ManifestSHA256  string  `json:"manifest_sha256"`
	SignatureSHA256 string  `json:"signature_sha256"`
	SecurityEpoch   int     `json:"security_epoch"`
	Files           []Entry `json:"files"`
}

// VerifyMetadata checks a separate directory containing only the signed
// licence, notices, SBOMs and optional compatibility record. Binary subjects
// are matched to manifest entries. No binary or archive bytes are verified.
// As with Verify, use a protected staging area without concurrent writers.
func VerifyMetadata(ctx context.Context, mp, sp, directory string, pub ed25519.PublicKey, want Expectation) (MetadataReceipt, error) {
	var zero MetadataReceipt
	m, digests, err := verifiedManifest(ctx, mp, sp, pub, want)
	if err != nil {
		return zero, err
	}
	compat, err := compatEntry(m)
	if err != nil {
		return zero, err
	}
	covered, ok := sbomEntries(m)
	if !ok {
		return zero, ErrInvalid
	}
	var files []Entry
	for _, f := range m.Files {
		_, sbom := covered[f.Path]
		if sbom || f.Path == CompatPath || f.Path == LicensePath || f.Path == NoticePath || f.Path == ThirdPartyNoticesPath {
			files = append(files, f)
		}
	}
	fd, err := openAbsolute(directory, unix.O_RDONLY|unix.O_DIRECTORY, false)
	if err != nil {
		return zero, err
	}
	root := os.NewFile(uintptr(fd), directory)
	defer root.Close()
	var record *CompatRecord
	check := func(entry Entry, r io.Reader) error {
		// Keep only one bounded SPDX or compatibility document in memory.
		// Combined third-party notices can be much larger, so stream them.
		bin, sbom := covered[entry.Path]
		if sbom || entry.Path == CompatPath {
			data, err := io.ReadAll(r)
			if err != nil {
				return err
			}
			if sbom {
				if !checkSBOM(m, entry, bin, data) {
					return ErrInvalid
				}
				return nil
			}
			record, err = decodeCaptured(m, compat, data)
			return err
		}
		h := sha256.New()
		n, err := io.Copy(h, r)
		if err != nil {
			return err
		}
		if n != entry.Size || hex.EncodeToString(h.Sum(nil)) != entry.SHA256 {
			return ErrInvalid
		}
		return nil
	}
	if err := walkMetadata(ctx, root, "", files, check); err != nil {
		return zero, err
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if err := checkSecurityFloor(record, want); err != nil {
		return zero, err
	}
	return MetadataReceipt{Operation: "verify-metadata", ArchiveVerified: false,
		Format: m.Format, Product: m.Product, Version: m.Version, OS: m.OS, Arch: m.Arch,
		SourceCommit: m.SourceCommit, KeyID: m.KeyID, ManifestSHA256: digests.ManifestSHA256,
		SignatureSHA256: digests.SignatureSHA256, SecurityEpoch: record.Epoch(), Files: files}, nil
}

func safeMetadataMode(st *unix.Stat_t) bool {
	return (st.Uid == 0 || st.Uid == uint32(os.Geteuid())) && st.Mode&07022 == 0
}

// Descend only into directories required by the signed subset. Limit each
// inventory to one name beyond the expected count, including empty directories.
func walkMetadata(ctx context.Context, dir *os.File, prefix string, files []Entry, check func(Entry, io.Reader) error) error {
	var st unix.Stat_t
	if unix.Fstat(int(dir.Fd()), &st) != nil || !safeMetadataMode(&st) {
		return ErrInvalid
	}
	children := map[string][]Entry{}
	for _, entry := range files {
		name, _, _ := strings.Cut(strings.TrimPrefix(entry.Path, prefix), "/")
		children[name] = append(children[name], entry)
	}
	names, err := dir.Readdirnames(len(children) + 1)
	if err != nil || len(names) != len(children) {
		return ErrInvalid
	}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		entries, ok := children[name]
		if !ok {
			return ErrInvalid
		}
		delete(children, name)
		if err := checkMetadataChild(ctx, int(dir.Fd()), name, prefix+name, entries, check); err != nil {
			return err
		}
	}
	return nil
}

func checkMetadataChild(ctx context.Context, parent int, name, path string, entries []Entry, check func(Entry, io.Reader) error) error {
	flags := unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK | unix.O_NOFOLLOW
	directory := entries[0].Path != path
	if directory {
		flags |= unix.O_DIRECTORY
	} else {
		var st unix.Stat_t
		if unix.Fstatat(parent, name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
			return ErrInvalid
		}
	}
	fd, err := unix.Openat(parent, name, flags, 0)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	if directory {
		return walkMetadata(ctx, file, path+"/", entries, check)
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || !safeMetadataMode(&st) || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0111 != 0 || st.Nlink != 1 || st.Size != entries[0].Size {
		return ErrInvalid
	}
	return check(entries[0], contextReader{ctx, io.LimitReader(file, st.Size+1)})
}
