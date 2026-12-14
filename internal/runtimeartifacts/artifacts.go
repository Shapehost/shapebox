// Package runtimeartifacts defines the artifact identity shared by host
// qualification and the upgrade authorization wire format.
package runtimeartifacts

import "regexp"

var digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// RuntimeArtifacts describes executable/image content, independent of host boot
// identity and installation paths. Approval is scoped to an explicit pool.
type RuntimeArtifacts struct {
	Initrd       string `json:"initrd,omitempty"`
	Architecture string `json:"architecture"`
	Helper       string `json:"helper"`
	Firecracker  string `json:"firecracker"`
	Jailer       string `json:"jailer"`
	Kernel       string `json:"kernel"`
	RootFS       string `json:"rootfs"`
	DataDisk     string `json:"data_disk"`
}

func (a *RuntimeArtifacts) Valid() bool {
	if a == nil || (a.Initrd != "" && !digestPattern.MatchString(a.Initrd)) || a.Architecture != "amd64" {
		return false
	}
	for _, h := range []string{a.Helper, a.Firecracker, a.Jailer, a.Kernel, a.RootFS, a.DataDisk} {
		if !digestPattern.MatchString(h) {
			return false
		}
	}
	return true
}
