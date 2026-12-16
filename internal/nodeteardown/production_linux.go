//go:build linux

package nodeteardown

import (
	"context"
	"errors"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/serviceinstall"
)

// ProductionEnvironment observes the real host as root. All reads are
// read-only: installer observation, bounded systemctl show, the installer's
// drain verifier and the reboot inventory reader.
func ProductionEnvironment() Environment {
	return Environment{
		Root:       "/",
		RootUID:    0,
		RootGID:    0,
		ServiceUID: serviceinstall.UID,
		ServiceGID: serviceinstall.GID,
		Facts:      productionFacts,
		// The fd-based reader: the UUID of the DATA directory descriptor
		// the planner or the applier has just fstat'd (never by path).
		FilesystemUUID: installer.FilesystemUUIDOf,
		Units:          serviceinstall.InspectUnit,
		Lock: func(data string) (io.Closer, error) {
			return serviceinstall.LockInstallData(data)
		},
		Mounts:     mountPoints,
		Drain:      serviceinstall.VerifyRuntimeWorkspaceDrained,
		Inventory:  hostruntime.InspectRecoveryInventory,
		CgroupRoot: hostruntime.DelegatedCgroupRoot,
		NetnsDir:   "/run/netns",
		Systemctl:  serviceinstall.TeardownSystemctl,
		RecoverForwarding: func(ctx context.Context) error {
			return serviceinstall.RecoverIPv4Forwarding(ctx, serviceinstall.TeardownNetworkConfigPath)
		},
	}
}

func productionFacts(ctx context.Context, p serviceinstall.Plan) (HostFacts, error) {
	s, err := installer.Observe(ctx, p.Config.Installer)
	if err != nil {
		return HostFacts{}, err
	}
	boot, err := boundedRead("/proc/sys/kernel/random/boot_id", 64)
	if err != nil {
		return HostFacts{}, err
	}
	host, err := boundedRead("/proc/sys/kernel/hostname", 256)
	if err != nil {
		return HostFacts{}, err
	}
	return HostFacts{MachineIDHash: s.MachineIDHash, BootID: strings.TrimSpace(boot), Hostname: strings.TrimSpace(host), MountID: s.MountID}, nil
}

func boundedRead(path string, limit int64) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		return "", errors.New("bounded read failed")
	}
	return string(b), nil
}

// mountPoints parses /proc/self/mountinfo (field 5, octal escapes).
func mountPoints() ([]string, error) {
	text, err := boundedRead("/proc/self/mountinfo", 8<<20)
	if err != nil {
		return nil, err
	}
	return parseMountPoints(text)
}

func parseMountPoints(text string) ([]string, error) {
	var out []string
	for line := range strings.SplitSeq(strings.TrimSuffix(text, "\n"), "\n") {
		// mountinfo separates fields with ASCII spaces. Unicode whitespace
		// is literal path data in both the mount root and the mount point.
		fields := strings.SplitN(line, " ", 6)
		if len(fields) != 6 || slices.Contains(fields, "") {
			return nil, errors.New("invalid mountinfo")
		}
		point, err := unescapeMount(fields[4])
		if err != nil || !cleanAbs(point) {
			return nil, errors.New("invalid mountinfo")
		}
		out = append(out, point)
	}
	return out, nil
}

func unescapeMount(s string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' {
			if i+4 > len(s) {
				return "", errors.New("bad escape")
			}
			v, err := strconv.ParseUint(s[i+1:i+4], 8, 8)
			if err != nil {
				return "", err
			}
			b.WriteByte(byte(v))
			i += 3
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String(), nil
}
