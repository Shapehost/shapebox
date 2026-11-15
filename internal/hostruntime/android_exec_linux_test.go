//go:build linux

package hostruntime

import (
	"context"
	"github.com/ccycv/agents-cloud/internal/androidops"
	"github.com/ccycv/agents-cloud/internal/guestexec"
	"github.com/ccycv/agents-cloud/internal/guestprotocol"
	"testing"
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
