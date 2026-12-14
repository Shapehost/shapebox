//go:build linux

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"github.com/shapehost/shapebox/internal/fsidentity"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"runtime"
	"sort"
	"strings"
)

func generationRead(path string, limit int64) ([]byte, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil {
		return nil, e
	}
	if int64(len(b)) > limit {
		return nil, errors.New("host generation input exceeds bound")
	}
	return b, nil
}
func generationDigest(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// Dynamic MHz, bogomips and topology ordering must not invalidate a generation.
// Preserve each processor's stable identity/features, including heterogeneous CPUs.
func cpuIdentity(data []byte) (string, error) {
	var processors []string
	for _, block := range strings.Split(strings.TrimSpace(string(data)), "\n\n") {
		fields := map[string]string{}
		for _, line := range strings.Split(block, "\n") {
			k, v, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			k = strings.TrimSpace(k)
			v = strings.Join(strings.Fields(v), " ")
			switch k {
			case "vendor_id", "cpu family", "model", "stepping", "model name", "microcode", "flags":
				if _, exists := fields[k]; exists {
					return "", errors.New("duplicate CPU identity field")
				}
				if k == "flags" {
					flags := strings.Fields(v)
					sort.Strings(flags)
					v = strings.Join(flags, " ")
				}
				fields[k] = v
			}
		}
		if len(fields) == 0 {
			continue
		}
		if fields["vendor_id"] == "" || fields["flags"] == "" || fields["model"] == "" {
			return "", errors.New("incomplete x86 CPU identity")
		}
		var keys []string
		for k := range fields {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var stable strings.Builder
		for _, k := range keys {
			stable.WriteString(k + ":" + fields[k] + "\n")
		}
		processors = append(processors, stable.String())
	}
	if len(processors) == 0 {
		return "", errors.New("CPU identity missing")
	}
	sort.Strings(processors)
	return generationDigest([]byte(strings.Join(processors, "\n"))), nil
}
func observeHostGeneration(ctx context.Context, p Profile) (HostGeneration, error) {
	return observeHostGenerationWithCgroups(ctx, p, verifyDelegatedCgroups)
}
func observeHostGenerationWithCgroups(ctx context.Context, p Profile, verify func(context.Context, Profile) (uint64, uint64, error)) (HostGeneration, error) {
	var g HostGeneration
	if runtime.GOARCH != "amd64" {
		return g, errors.New("only qualified amd64 generation supported")
	}
	if e := ctx.Err(); e != nil {
		return g, e
	}
	boot, e := generationRead("/proc/sys/kernel/random/boot_id", 128)
	if e != nil {
		return g, e
	}
	machine, e := generationRead("/etc/machine-id", 128)
	if e != nil {
		return g, e
	}
	machineText := strings.TrimSpace(string(machine))
	if !operationPattern.MatchString(machineText) {
		return g, errors.New("invalid machine identity")
	}
	cpu, e := generationRead("/proc/cpuinfo", 4<<20)
	if e != nil {
		return g, e
	}
	cpuHash, e := cpuIdentity(cpu)
	if e != nil {
		return g, e
	}
	var uname unix.Utsname
	if e = unix.Uname(&uname); e != nil {
		return g, e
	}
	// /proc/self/exe deliberately pins the running executable, even after a path replacement.
	helperMetric := beginGenerationArtifact(generationArtifactContext(ctx, 6))
	executable, e := generationRead("/proc/self/exe", 128<<20)
	if e != nil {
		helperMetric(int64(len(executable)), e)
		return g, e
	}
	helperSHA := generationDigest(executable)
	helperMetric(int64(len(executable)), nil)
	var st unix.Stat_t
	if e = unix.Lstat(p.Workspace, &st); e != nil {
		return g, e
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return g, errors.New("workspace is not a directory")
	}
	var fs unix.Statfs_t
	if e = unix.Statfs(p.Workspace, &fs); e != nil {
		return g, e
	}
	captureGenerationProfile(&g, p)
	g.Version = 1
	g.BootID = strings.TrimSpace(string(boot))
	g.MachineIDHash = generationDigest([]byte(machineText))
	g.Architecture = runtime.GOARCH
	g.Kernel = unix.ByteSliceToString(uname.Release[:]) + " " + unix.ByteSliceToString(uname.Version[:])
	g.CPUIdentitySHA256 = cpuHash
	g.HelperSHA256 = helperSHA
	g.ProfileSHA256 = profileHash(p)
	g.WorkspaceDevice = uint64(st.Dev)
	g.WorkspaceInode = st.Ino
	g.FilesystemType = int64(fs.Type)
	stamp, e := fsidentity.ObservePath(p.Workspace, g.WorkspaceDevice, g.WorkspaceInode)
	if e != nil || stamp.BootID != "" && stamp.BootID != g.BootID {
		return HostGeneration{}, ErrRecoveryRequired
	}
	g.WorkspaceFilesystemUUID = stamp.FilesystemUUID
	return bindGenerationRuntime(ctx, p, g, verify)
}

func captureGenerationProfile(g *HostGeneration, p Profile) {
	g.RuntimeProfile = cloneRuntimeProfile(p.RuntimeProfile)
	g.RuntimeProfileSHA256 = p.RuntimeProfileSHA256
}

// Bind the delegated cgroup and runtime artifacts to the observed host facts.
// Callers still need a successful platform observation before use.
func bindGenerationRuntime(ctx context.Context, p Profile, g HostGeneration, verify func(context.Context, Profile) (uint64, uint64, error)) (HostGeneration, error) {
	var e error
	g.CgroupDevice, g.CgroupInode, e = verify(ctx, p)
	if e != nil {
		return HostGeneration{}, e
	}
	g.Artifacts = &RuntimeArtifacts{Initrd: profileInitrdHash(p), Architecture: g.Architecture, Helper: g.HelperSHA256, Firecracker: p.Firecracker.SHA256, Jailer: p.Jailer.SHA256, Kernel: p.Kernel.SHA256, RootFS: p.RootFS.SHA256, DataDisk: p.DataDisk.SHA256}
	if config, ok := ctx.Value(resourceEnvelopeKey{}).(resourceEnvelopeConfig); ok {
		g.ResourceEnvelope, e = observeResourceEnvelope(ctx, config, g.HelperSHA256)
		if e != nil {
			return HostGeneration{}, withHostDetail("resource envelope", e)
		}
	}
	if !g.valid() {
		return HostGeneration{}, errors.New("invalid host generation")
	}
	return g, ctx.Err()
}
