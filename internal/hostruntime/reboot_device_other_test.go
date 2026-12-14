//go:build !linux

package hostruntime

import "testing"

func TestWorkspaceQualificationRequiresLinux(t *testing.T) {
	for _, uuid := range []string{"", "d41bfe7c-5ecf-4e31-b10e-cbdfe1c1a865"} {
		if workspaceMatchesFD(-1, HostGeneration{WorkspaceDevice: 7, WorkspaceFilesystemUUID: uuid}, 7) {
			t.Fatal("accepted a workspace without live Linux filesystem identity")
		}
	}
}
