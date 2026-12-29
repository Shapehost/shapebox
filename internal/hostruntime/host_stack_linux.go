//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"runtime"
	"strings"

	"github.com/shapehost/shapebox/internal/hoststack"
	"golang.org/x/sys/unix"
)

// ObserveHostStack is the root sanction command's observation. It verifies
// the pinned Firecracker and jailer files on disk exactly as a generation
// observation does (validateProfile) and reads the same host inputs, so its
// result equals HostStackOf of the helper's generation on an unchanged host.
func ObserveHostStack(ctx context.Context, p Profile) (hoststack.Stack, error) {
	if p.Firecracker.SHA256 != firecrackerSHA || p.Jailer.SHA256 != jailerSHA {
		return hoststack.Stack{}, errors.New("Firecracker/jailer v1.16.0 pins required")
	}
	for _, a := range []Artifact{p.Firecracker, p.Jailer} {
		f, e := openProfileArtifact(a.Path)
		if e != nil {
			return hoststack.Stack{}, e
		}
		defer f.Close()
		if e := verifyProfileArtifact(ctx, a, f, artifactLimit(p, a)); e != nil {
			return hoststack.Stack{}, e
		}
	}
	return observeHostStack(ctx, p)
}

// observeHostStack reads the inputs observeHostGenerationWithCgroups reads for
// the same fields, with the same parsing.
func observeHostStack(ctx context.Context, p Profile) (hoststack.Stack, error) {
	var s hoststack.Stack
	if runtime.GOARCH != "amd64" {
		return s, errors.New("only qualified amd64 generation supported")
	}
	if e := ctx.Err(); e != nil {
		return s, e
	}
	machine, e := generationRead("/etc/machine-id", 128)
	if e != nil {
		return s, e
	}
	machineText := strings.TrimSpace(string(machine))
	if !operationPattern.MatchString(machineText) {
		return s, errors.New("invalid machine identity")
	}
	cpu, e := generationRead("/proc/cpuinfo", 4<<20)
	if e != nil {
		return s, e
	}
	cpuHash, e := cpuIdentity(cpu)
	if e != nil {
		return s, e
	}
	var uname unix.Utsname
	if e = unix.Uname(&uname); e != nil {
		return s, e
	}
	s = hoststack.Stack{Version: 1, Architecture: runtime.GOARCH, HostIDSHA256: generationDigest([]byte(machineText)), Kernel: unix.ByteSliceToString(uname.Release[:]) + " " + unix.ByteSliceToString(uname.Version[:]), CPUFingerprintSHA256: cpuHash, FirecrackerSHA256: p.Firecracker.SHA256, JailerSHA256: p.Jailer.SHA256}
	if !s.Valid() {
		return hoststack.Stack{}, errors.New("invalid host stack")
	}
	return s, ctx.Err()
}
