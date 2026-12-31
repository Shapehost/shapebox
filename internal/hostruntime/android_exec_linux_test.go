//go:build linux

package hostruntime

import (
	"context"
	"github.com/shapehost/shapebox/internal/androidops"
	"github.com/shapehost/shapebox/internal/guestexec"
	fs "github.com/shapehost/shapebox/internal/guestfilestream"
	"github.com/shapehost/shapebox/internal/guestprotocol"
	"strings"
	"testing"
	"time"
)

func TestAndroidExecUnsupportedGuestNeverDispatchesOrReplays(t *testing.T) {
	m, backend, c, signer := execFixture(t)
	profile := androidBootFixture()
	m.p.AndroidBoot = profile.AndroidBoot
	m.p.RuntimeProfile = profile.RuntimeProfile
	m.p.RuntimeProfileSHA256 = profile.RuntimeProfileSHA256
	m.p.Kernel = profile.Kernel
	m.p.RootFS = profile.RootFS
	m.p.DataDisk = profile.DataDisk
	c.Version = 2
	c.AuthSessionID = c.ProjectID
	c.Argv = nil
	c.Env = nil
	c.Cwd = ""
	c.MaxOutputBytes = guestexec.MaxOutputBytes
	c.Android = &androidops.Request{Version: 1, DeviceID: c.MachineID, Action: "describe"}
	backend.run = func(context.Context) (guestprotocol.Response, error) {
		return guestprotocol.Response{Version: 1, ID: c.ExecID, Capabilities: []string{"exec-v1"}}, nil
	}
	grant := execGrant(t, c, signer)
	result, err := m.Exec(context.Background(), c, grant, signer.PublicKey())
	if err != nil || result.Status != "unknown" || backend.calls != 1 {
		t.Fatal(result, err, backend.calls)
	}
	replay, err := m.Exec(context.Background(), c, grant, signer.PublicKey())
	if err != nil || replay.Status != "unknown" || backend.calls != 1 {
		t.Fatal("unsupported action redispatched", replay, err, backend.calls)
	}
}

func TestAndroidInstallUnconfirmedProofNeverReinstalls(t *testing.T) {
	m, backend, c, signer := execFixture(t)
	profile := androidBootFixture()
	m.p.AndroidBoot = profile.AndroidBoot
	m.p.RuntimeProfile = profile.RuntimeProfile
	m.p.RuntimeProfileSHA256 = profile.RuntimeProfileSHA256
	m.p.Kernel = profile.Kernel
	m.p.RootFS = profile.RootFS
	m.p.DataDisk = profile.DataDisk
	binding := androidops.Binding{Version: 2, ContainerEpoch: strings.Repeat("e", 64), GuestBootID: "11111111-1111-1111-1111-111111111111", AgentEpoch: strings.Repeat("1", 32), ProfileSHA256: profile.AndroidBoot.GuestProfileSHA256, ContainerID: strings.Repeat("2", 64)}
	upload := fs.Command{Version: fs.Version, Runtime: fs.Runtime{GuestBootID: binding.GuestBootID, AgentEpoch: binding.AgentEpoch, ProjectID: c.ProjectID, MachineID: c.MachineID, AssignmentID: c.AssignmentID, StartOperationID: c.StartOperationID, StartCommandSHA256: c.StartCommandSHA256, NodeID: c.NodeID, NodeGenerationSHA256: c.NodeGenerationSHA256, MachineGeneration: c.MachineGeneration, AssignmentEpoch: c.AssignmentEpoch}, TransferID: strings.Repeat("3", 32), Action: fs.ActionPut, Name: "test.apk", Size: 3, ContentSHA256: strings.Repeat("4", 64), IssuedAt: c.IssuedAt, ExpiresAt: c.IssuedAt.Add(time.Minute)}
	uh, e := upload.SHA256()
	if e != nil {
		t.Fatal(e)
	}
	descriptor := fs.Descriptor{Version: fs.Version, TransferID: upload.TransferID, CommandSHA256: uh, Size: upload.Size, ContentSHA256: upload.ContentSHA256}
	dh, _ := descriptor.SHA256()
	receipt := fs.Receipt{Version: fs.Version, TransferID: upload.TransferID, CommandSHA256: uh, DescriptorSHA256: dh, State: "committed", CompletedAt: c.IssuedAt}
	c.Version = 2
	c.AuthSessionID = c.ProjectID
	c.Argv = nil
	c.Env = nil
	c.Cwd = ""
	c.MaxOutputBytes = guestexec.MaxOutputBytes
	c.Android = &androidops.Request{Version: 1, DeviceID: c.MachineID, Action: "install", Binding: &binding, Upload: &androidops.Upload{Command: upload, Descriptor: descriptor, Receipt: receipt}}
	backend.run = func(context.Context) (guestprotocol.Response, error) {
		if backend.calls == 1 {
			return guestprotocol.Response{Version: 1, ID: c.ExecID, Capabilities: []string{androidops.Capability}, AndroidBootID: binding.GuestBootID, PTYAgentEpoch: binding.AgentEpoch, AndroidProfileSHA256: binding.ProfileSHA256}, nil
		}
		return guestprotocol.Response{Version: 1, ID: c.ExecID, Error: "android_action_unconfirmed"}, nil
	}
	grant := execGrant(t, c, signer)
	result, e := m.Exec(context.Background(), c, grant, signer.PublicKey())
	if e != nil || result.Status != "unknown" || backend.calls != 2 {
		t.Fatal(result, e, backend.calls)
	}
	again, e := m.Exec(context.Background(), c, grant, signer.PublicKey())
	if e != nil || again.Status != "unknown" || backend.calls != 2 {
		t.Fatal("uncertain install replayed", again, e, backend.calls)
	}
}

func TestAndroidExecRefusalIsDurable(t *testing.T) {
	for _, action := range []string{"text", "orientation"} {
		t.Run(action, func(t *testing.T) {
			m, backend, c, signer := execFixture(t)
			profile := androidBootFixture()
			m.p.AndroidBoot = profile.AndroidBoot
			m.p.RuntimeProfile = profile.RuntimeProfile
			m.p.RuntimeProfileSHA256 = profile.RuntimeProfileSHA256
			m.p.Kernel = profile.Kernel
			m.p.RootFS = profile.RootFS
			m.p.DataDisk = profile.DataDisk
			c.Version = 2
			c.AuthSessionID = c.ProjectID
			c.Argv = nil
			c.Env = nil
			c.Cwd = ""
			c.MaxOutputBytes = guestexec.MaxOutputBytes
			binding := androidops.Binding{Version: 2, ContainerEpoch: strings.Repeat("e", 64), GuestBootID: "11111111-1111-1111-1111-111111111111", AgentEpoch: strings.Repeat("1", 32), ProfileSHA256: profile.AndroidBoot.GuestProfileSHA256, ContainerID: strings.Repeat("2", 64)}
			c.Android = &androidops.Request{Version: 1, DeviceID: c.MachineID, Binding: &binding, Action: action, DisplayEpoch: strings.Repeat("a", 32)}
			if action == "text" {
				c.Android.Text = "literal"
			} else {
				c.Android.Orientation = "portrait"
			}
			backend.run = func(context.Context) (guestprotocol.Response, error) {
				if backend.calls == 1 {
					return guestprotocol.Response{Version: 1, ID: c.ExecID, Capabilities: []string{androidops.Capability}, AndroidBootID: binding.GuestBootID, PTYAgentEpoch: binding.AgentEpoch, AndroidProfileSHA256: binding.ProfileSHA256}, nil
				}
				return guestprotocol.Response{Version: 1, ID: c.ExecID, Exec: &guestprotocol.ExecResult{ExitCode: 1}}, nil
			}
			grant := execGrant(t, c, signer)
			for i := 0; i < 2; i++ {
				out, err := m.Exec(t.Context(), c, grant, signer.PublicKey())
				if err != nil || out.ValidateFor(c) != nil || out.Status != "completed" || out.ExitCode == nil || *out.ExitCode != 1 || out.TimedOut || out.Canceled || out.Truncated || len(out.Stdout)+len(out.Stderr) != 0 || backend.calls != 2 {
					t.Fatal("lost or redispatched refusal", i, out, err, backend.calls)
				}
			}
		})
	}
}
