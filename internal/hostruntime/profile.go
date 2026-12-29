package hostruntime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	protected "github.com/shapehost/shapebox/internal/config"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
)

var digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

func decode(b []byte, out any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if e := d.Decode(out); e != nil {
		return e
	}
	if d.Decode(&struct{}{}) != io.EOF {
		return errors.New("trailing JSON")
	}
	return nil
}

// errUntrustedNamespace is trusted's refusal of a component that is not a
// root-owned, unwritable non-symlink (a planted link or a foreign root).
var errUntrustedNamespace = errors.New("root-owned protected namespace required")

func trusted(path string, dir bool) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("absolute clean path required")
	}
	for p := path; ; p = filepath.Dir(p) {
		s, e := os.Lstat(p)
		if e != nil {
			return e
		}
		st, ok := s.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 || s.Mode()&os.ModeSymlink != 0 || s.Mode().Perm()&0022 != 0 {
			return errUntrustedNamespace
		}
		if p != path || dir {
			if !s.IsDir() {
				return errors.New("directory required")
			}
		} else if !s.Mode().IsRegular() {
			return errors.New("regular file required")
		}
		if p == "/" {
			break
		}
	}
	return nil
}
func LoadProfile(path string) (Profile, error) {
	p, _, err := LoadProfileWithDigest(context.Background(), path)
	return p, err
}

// LoadProfileWithDigest validates the current artifacts and returns the SHA-256
// of the exact protected profile file, including its original JSON formatting.
func LoadProfileWithDigest(ctx context.Context, path string) (Profile, string, error) {
	var p Profile
	if e := trusted(path, false); e != nil {
		return p, "", e
	}
	b, e := protected.ReadSecret(path)
	if e != nil {
		return p, "", e
	}
	if e = decode(b, &p); e != nil {
		return p, "", e
	}
	if e = validateProfile(ctx, p); e != nil {
		return p, "", e
	}
	sum := sha256.Sum256(b)
	return p, hex.EncodeToString(sum[:]), nil
}

func validateProfile(ctx context.Context, p Profile) error {
	return validateProfileArtifacts(ctx, p, profileWorkspace, false)
}

// Manager construction and Start each re-read both disks in parallel.
// The fleet supplies a descriptor-based workspace check during construction
// (SEC-90 slice 5g). Start and standalone construction check by path.
func validateProfileWith(ctx context.Context, p Profile, workspace func(Profile) error) error {
	return validateProfileArtifacts(ctx, p, workspace, true)
}

// Profile loading, plain Run and initial fleet construction stay serial.
func validateProfileArtifacts(ctx context.Context, p Profile, workspace func(Profile) error, pairDisks bool) error {
	if !validAndroidBootProfile(p) {
		return ErrInvalid
	}
	if !validPreviewPorts(p.PreviewPorts) {
		return ErrInvalid
	}
	if !validRuntimeProfile(p.RuntimeProfile, p.RuntimeProfileSHA256) {
		return ErrInvalid
	}
	if !validCgroupProfile(p) {
		return ErrInvalid
	}
	if p.PersistentNetworkMode != "" && p.PersistentNetworkMode != "isolated_no_nic" && p.PersistentNetworkMode != "restricted_ipv4_egress" {
		return ErrInvalid
	}
	if p.PersistentNetworkMode == "restricted_ipv4_egress" && (!p.RestrictedNetwork || p.networkWorkspace == "") {
		return ErrInvalid
	}
	// The allow-probe retry exists only for the restricted network's probes.
	if p.QualificationAllowProbeRetry && !p.RestrictedNetwork {
		return ErrInvalid
	}
	if p.Version != 1 || p.UID == 0 || p.GID == 0 {
		return errors.New("version1 and reserved nonzero UID/GID required")
	}
	if e := workspace(p); e != nil {
		return e
	}
	return verifyProfileInputs(ctx, p, pairDisks, openProfileArtifact)
}

func verifyProfileInputs(ctx context.Context, p Profile, pairDisks bool, open func(string) (*os.File, error)) error {
	artifacts := profileArtifacts(p)
	if pairDisks && (len(artifacts) <= dataDiskRole || artifacts[rootDiskRole] != p.RootFS || artifacts[dataDiskRole] != p.DataDisk) {
		return ErrInvalid
	}
	// Keep the checked files (at most six) through the last size check.
	// Both disk workers finish before the next map entry is added.
	opened := make(map[string]*os.File, len(artifacts))
	verify := func(ctx context.Context, role int) error {
		a := artifacts[role]
		return verifyProfileArtifact(generationArtifactContext(ctx, role), a, opened[a.Path], artifactLimit(p, a))
	}
	for role, a := range artifacts {
		if !digestPattern.MatchString(a.SHA256) || opened[a.Path] != nil {
			return errors.New("distinct pinned artifact paths required")
		}
		f, e := open(a.Path)
		if e != nil {
			return e
		}
		defer f.Close()
		opened[a.Path] = f
		if p.AndroidBoot != nil && (role == rootDiskRole || role == dataDiskRole) {
			want := int64(4 << 30)
			if role == dataDiskRole {
				want = 8 << 30
			}
			if st, err := f.Stat(); err != nil || st.Size() != want {
				return ErrInvalid
			}
		}
		if pairDisks && role == rootDiskRole {
			// Check both paths and digest formats before either worker starts.
			continue
		}
		if pairDisks && role == dataDiskRole {
			if e := joinDiskChecks(ctx, verify); e != nil {
				return e
			}
			continue
		}
		if e := verify(ctx, role); e != nil {
			return e
		}
	}
	if p.RuntimeProfile != nil {
		if e := validateDiskArtifactBudget(p, func(path string) (os.FileInfo, error) {
			return opened[path].Stat()
		}); e != nil {
			return e
		}
	}
	// Pin the exact release exercised by the lab, not an arbitrary executable claiming a version.
	if p.Firecracker.SHA256 != "" && (p.Firecracker.SHA256 != firecrackerSHA || p.Jailer.SHA256 != jailerSHA) {
		return errors.New("Firecracker/jailer v1.16.0 pins required")
	}
	return nil
}

// errWorkspaceMode is validateProfile's refusal of a workspace whose
// permission bits are not 0700.
var errWorkspaceMode = errors.New("workspace must have mode0700")

// profileWorkspace is validateProfile's check of the workspace, by path:
// every component trusted, and the workspace's permission bits 0700.
func profileWorkspace(p Profile) error {
	if e := trusted(p.Workspace, true); e != nil {
		return e
	}
	s, e := os.Stat(p.Workspace)
	if e != nil {
		return e
	}
	if s.Mode().Perm() != 0700 {
		return errWorkspaceMode
	}
	return nil
}

const firecrackerSHA = "9b15fcdc63f95262c40c9eacfb510fca4353b567dd7624086f759982158efa61"
const jailerSHA = "86314fcb7754e21ab7c05704188985932c3688b2fe27976b1de4434373d8fc33"

func measureArtifactRead(ctx context.Context, read func(*int64) error) (resultErr error) {
	var total int64
	// An abnormal exit must not count as a successful verification.
	resultErr = errDiskCheckAborted
	finish := beginGenerationArtifact(ctx)
	defer func() { finish(total, resultErr) }()
	return read(&total)
}

func verifyProfileArtifact(ctx context.Context, a Artifact, f *os.File, limit int64) error {
	return measureArtifactRead(ctx, func(total *int64) error {
		maximum, e := artifactBound([]int64{limit})
		if e != nil {
			return e
		}
		return verifyArtifactFile(ctx, a, f, maximum, total)
	})
}

// verifyArtifact also serves copies owned by the runtime user. Protected
// profile inputs use openProfileArtifact and pass their held file directly.
func verifyArtifact(ctx context.Context, a Artifact, limits ...int64) error {
	return measureArtifactRead(ctx, func(total *int64) error {
		maximum, e := artifactBound(limits)
		if e != nil {
			return e
		}
		fd, e := syscall.Open(a.Path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
		if e != nil {
			return e
		}
		f := os.NewFile(uintptr(fd), a.Path)
		defer f.Close()
		return verifyArtifactFile(ctx, a, f, maximum, total)
	})
}

func verifyArtifactFile(ctx context.Context, a Artifact, f *os.File, maximum int64, total *int64) error {
	s, e := f.Stat()
	if e != nil {
		return e
	}
	if !s.Mode().IsRegular() || s.Size() < 1 || s.Size() > maximum {
		return errors.New("artifact size outside bounds")
	}
	h := sha256.New()
	buf := make([]byte, 128<<10)
	for {
		if e := ctx.Err(); e != nil {
			return e
		}
		n, e := f.Read(buf)
		*total += int64(n)
		if *total > maximum {
			return errors.New("artifact exceeds bound")
		}
		h.Write(buf[:n])
		if e == io.EOF {
			break
		}
		if e != nil {
			return e
		}
	}
	if hex.EncodeToString(h.Sum(nil)) != a.SHA256 {
		return errors.New("artifact digest mismatch")
	}
	return nil
}
func profileHash(p Profile) string {
	b, _ := json.Marshal(p)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func persistentNetworkMode(p Profile) string {
	if p.PersistentNetworkMode == "restricted_ipv4_egress" {
		return p.PersistentNetworkMode
	}
	return "isolated_no_nic"
}
