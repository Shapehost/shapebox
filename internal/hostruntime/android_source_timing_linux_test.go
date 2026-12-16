//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	protected "github.com/shapehost/shapebox/internal/config"
	"golang.org/x/sys/unix"
)

const androidTimingProfile = "/etc/shapebox-input/smoke-profile.json"
const androidTimingBase = "/var/lib/shapebox/inputs/"
const androidTimingWorkspace = "/var/lib/shapebox/workspace"

// The private format 4 input generator emits compact, sorted JSON with a
// final LF. Round trip the typed fields to reject duplicate keys, aliases
// and unexpected omissions before trusting any profile-supplied path.
func androidTimingBytes(p Profile) []byte {
	b, err := json.Marshal(p)
	var fields map[string]any
	if err != nil || json.Unmarshal(b, &fields) != nil {
		return nil
	}
	b, err = json.Marshal(fields)
	if err != nil {
		return nil
	}
	return append(b, '\n')
}

func androidTimingDecode(raw []byte, pin string) (Profile, bool) {
	var p Profile
	sum := sha256.Sum256(raw)
	if len(raw) == 0 || len(raw) > 16384 || hex.EncodeToString(sum[:]) != pin || decode(raw, &p) != nil ||
		!bytes.Equal(raw, androidTimingBytes(p)) || p.Version != 1 || p.UID != 61001 || p.GID != 61001 ||
		p.Workspace != androidTimingWorkspace || p.CgroupRoot != DelegatedCgroupRoot || !p.RestrictedNetwork ||
		p.PersistentNetworkMode != "" || p.AndroidBoot == nil || !validAndroidBootProfile(p) || p.Initrd == nil ||
		p.Firecracker.SHA256 != firecrackerSHA || p.Jailer.SHA256 != jailerSHA {
		return Profile{}, false
	}
	seen := map[string]bool{}
	for name, a := range map[string]Artifact{
		"firecracker": p.Firecracker, "jailer": p.Jailer, "kernel": p.Kernel,
		"rootfs": p.RootFS, "data_disk": p.DataDisk, "initrd": *p.Initrd,
	} {
		if a.Path != androidTimingBase+name || !digestPattern.MatchString(a.SHA256) || seen[a.SHA256] {
			return Profile{}, false
		}
		seen[a.SHA256] = true
	}
	return p, true
}

type androidTimingStamp struct {
	dev, ino          uint64
	size              int64
	mode              uint32
	modified, changed unix.Timespec
}

// Require the reviewed staging modes and a single protected name for every
// file. Snapshot identity, size and change times, excluding access times.
func androidTimingStat(path string, st unix.Stat_t) (androidTimingStamp, bool) {
	mode := uint32(unix.S_IFREG | 0600)
	minSize, maxSize := int64(1), int64(512<<20)
	switch path {
	case androidTimingWorkspace:
		mode = unix.S_IFDIR | 0700
	case androidTimingProfile:
		maxSize = 16384
	case androidTimingBase + "firecracker", androidTimingBase + "jailer":
		mode = unix.S_IFREG | 0755
	case androidTimingBase + "rootfs":
		minSize, maxSize = 4<<30, 4<<30
	case androidTimingBase + "data_disk":
		minSize, maxSize = 8<<30, 8<<30
	case androidTimingBase + "initrd", androidTimingBase + "kernel":
	default:
		return androidTimingStamp{}, false
	}
	if st.Uid != 0 || st.Gid != 0 || uint32(st.Mode) != mode || (path != androidTimingWorkspace && (st.Nlink != 1 || st.Size < minSize || st.Size > maxSize)) {
		return androidTimingStamp{}, false
	}
	return androidTimingStamp{uint64(st.Dev), st.Ino, st.Size, mode, st.Mtim, st.Ctim}, true
}

func androidTimingSnapshot(p Profile) ([8]androidTimingStamp, bool) {
	var stamps [8]androidTimingStamp
	paths := []string{androidTimingProfile, p.Workspace}
	for _, a := range profileArtifacts(p) {
		paths = append(paths, a.Path)
	}
	if len(paths) != len(stamps) {
		return stamps, false
	}
	for i, path := range paths {
		var st unix.Stat_t
		if trusted(path, path == androidTimingWorkspace) != nil || unix.Lstat(path, &st) != nil {
			return stamps, false
		}
		stamp, ok := androidTimingStat(path, st)
		if !ok {
			return stamps, false
		}
		stamps[i] = stamp
	}
	return stamps, true
}

func androidTimingReport(out io.Writer, mode string, validate func() error) bool {
	start := time.Now()
	err := validate()
	elapsed := time.Since(start)
	_, writeErr := fmt.Fprintf(out, "android_source_timing mode=%s elapsed_ns=%d success=%t\n", mode, elapsed.Nanoseconds(), err == nil)
	return err == nil && writeErr == nil
}

// TestAndroidSourceTiming is for an approved disposable, quiescent Linux
// installation only. Supply the profile digest independently. Keep the
// inputs immutable throughout. These two sequential passes include cache
// effects. Neither measures the whole qualification or grants admission.
func TestAndroidSourceTiming(t *testing.T) {
	enabled, set := os.LookupEnv("SHAPEBOX_ANDROID_SOURCE_TIMING")
	if !set {
		t.Skip("requires explicit disposable Android timing opt-in")
	}
	pin := os.Getenv("SHAPEBOX_ANDROID_PROFILE_SHA256")
	refuse := func() {
		fmt.Println("android_source_timing refused")
		t.FailNow()
	}
	if enabled != "1" || !digestPattern.MatchString(pin) || os.Geteuid() != 0 || trusted(androidTimingProfile, false) != nil {
		refuse()
	}
	raw, err := protected.ReadSecret(androidTimingProfile)
	p, ok := androidTimingDecode(raw, pin)
	if err != nil || !ok {
		refuse()
	}
	before, ok := androidTimingSnapshot(p)
	if !ok {
		refuse()
	}
	ctx := t.Context()
	for _, pass := range []struct {
		mode  string
		check func(context.Context, Profile) error
	}{
		// Exercise the exact loader used by service planning, including
		// its protected read and digest of the original profile bytes.
		{"serial", func(ctx context.Context, _ Profile) error {
			_, digest, err := LoadProfileWithDigest(ctx, androidTimingProfile)
			if err != nil {
				return err
			}
			if digest != pin {
				return ErrInvalid
			}
			return nil
		}},
		{"paired", func(ctx context.Context, p Profile) error { return validateProfileWith(ctx, p, profileWorkspace) }},
	} {
		if !androidTimingReport(os.Stdout, pass.mode, func() error { return pass.check(ctx, p) }) {
			t.Fail()
		}
		after, ok := androidTimingSnapshot(p)
		if !ok || after != before {
			refuse()
		}
	}
}

func androidTimingFixture() Profile {
	p := androidBootFixture()
	p.Version, p.UID, p.GID = 1, 61001, 61001
	p.CgroupRoot, p.Workspace = DelegatedCgroupRoot, androidTimingWorkspace
	p.RestrictedNetwork, p.QualificationAllowProbeRetry = true, true
	p.Firecracker = Artifact{Path: androidTimingBase + "firecracker", SHA256: firecrackerSHA}
	p.Jailer = Artifact{Path: androidTimingBase + "jailer", SHA256: jailerSHA}
	p.Kernel.Path = androidTimingBase + "kernel"
	p.RootFS.Path = androidTimingBase + "rootfs"
	p.DataDisk.Path = androidTimingBase + "data_disk"
	p.Initrd = &Artifact{Path: androidTimingBase + "initrd", SHA256: strings.Repeat("c", 64)}
	return p
}

func TestAndroidSourceTimingGuard(t *testing.T) {
	check := func(raw []byte, want bool) {
		t.Helper()
		sum := sha256.Sum256(raw)
		if _, ok := androidTimingDecode(raw, hex.EncodeToString(sum[:])); ok != want {
			t.Fatal("unexpected profile decision")
		}
	}
	raw := androidTimingBytes(androidTimingFixture())
	check(raw, true)
	check(nil, false)
	check(bytes.Repeat([]byte(" "), 16385), false)
	if _, ok := androidTimingDecode(raw, strings.Repeat("0", 64)); ok {
		t.Fatal("wrong pin accepted")
	}
	check(append([]byte(`{"version":1,`), raw[1:]...), false)
	check(append([]byte(`{"unknown":1,`), raw[1:]...), false)
	for _, change := range []func(*Profile){
		func(p *Profile) { p.Workspace += "/qualification" },
		func(p *Profile) { p.CgroupRoot = "" },
		func(p *Profile) { p.RestrictedNetwork = false },
		func(p *Profile) { p.PersistentNetworkMode = "restricted_ipv4_egress" },
		func(p *Profile) { p.UID++ },
		func(p *Profile) { p.GID++ },
		func(p *Profile) { p.AndroidBoot = nil },
		func(p *Profile) { p.RuntimeProfile.MemoryMiB++ },
		func(p *Profile) { p.AndroidBoot.GuestProfileSHA256 = p.RootFS.SHA256 },
		func(p *Profile) { p.Initrd = nil },
		func(p *Profile) { p.Initrd.SHA256 = p.DataDisk.SHA256 },
		func(p *Profile) { p.Initrd.Path = p.RootFS.Path },
		func(p *Profile) { p.Kernel.Path += ".new" },
		func(p *Profile) { p.Firecracker.SHA256 = p.Jailer.SHA256 },
		func(p *Profile) { p.Jailer.Path += "/.." },
		func(p *Profile) { p.RootFS.Path = p.DataDisk.Path },
		func(p *Profile) { p.DataDisk.Path += ".other" },
	} {
		p := androidTimingFixture()
		change(&p)
		check(androidTimingBytes(p), false)
	}
	for path, mode := range map[string]uint32{
		androidTimingWorkspace:            unix.S_IFDIR | 0700,
		androidTimingBase + "firecracker": unix.S_IFREG | 0755,
		androidTimingBase + "jailer":      unix.S_IFREG | 0755,
	} {
		st := unix.Stat_t{Nlink: 1, Size: 1, Mode: mode}
		if _, ok := androidTimingStat(path, st); !ok {
			t.Fatal("valid staging mode refused")
		}
		st.Mode = unix.S_IFREG | 0600
		if _, ok := androidTimingStat(path, st); ok {
			t.Fatal("invalid staging mode accepted")
		}
	}
	for path, limit := range map[string]int64{
		androidTimingProfile: 16384, androidTimingBase + "kernel": 512 << 20,
		androidTimingBase + "rootfs": 4 << 30, androidTimingBase + "data_disk": 8 << 30,
	} {
		st := unix.Stat_t{Nlink: 1, Mode: unix.S_IFREG | 0600, Size: limit}
		if _, ok := androidTimingStat(path, st); !ok {
			t.Fatal("valid size refused")
		}
		for _, change := range []func(*unix.Stat_t){
			func(s *unix.Stat_t) { s.Uid++ },
			func(s *unix.Stat_t) { s.Gid++ },
			func(s *unix.Stat_t) { s.Nlink++ },
			func(s *unix.Stat_t) { s.Mode |= 0020 },
			func(s *unix.Stat_t) { s.Mode = unix.S_IFLNK | 0600 },
			func(s *unix.Stat_t) { s.Size++ },
			func(s *unix.Stat_t) { s.Size = 0 },
		} {
			bad := st
			change(&bad)
			if _, ok := androidTimingStat(path, bad); ok {
				t.Fatal("invalid source accepted")
			}
		}
		st.Size--
		if _, ok := androidTimingStat(path, st); ok != (limit <= 512<<20) {
			t.Fatal("incorrect lower bound")
		}
	}
}

func TestAndroidSourceTimingReport(t *testing.T) {
	for _, err := range []error{nil, &os.PathError{Op: "open", Path: "private-path", Err: os.ErrNotExist}} {
		var out bytes.Buffer
		success := androidTimingReport(&out, "serial", func() error { return err })
		var ns int64
		var ok bool
		if _, e := fmt.Sscanf(out.String(), "android_source_timing mode=serial elapsed_ns=%d success=%t", &ns, &ok); e != nil || ns < 0 || success != (err == nil) || ok != success ||
			out.String() != fmt.Sprintf("android_source_timing mode=serial elapsed_ns=%d success=%t\n", ns, ok) {
			t.Fatal("invalid timing report")
		}
	}
}
