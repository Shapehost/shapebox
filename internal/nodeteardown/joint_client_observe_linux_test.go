//go:build integration

package nodeteardown

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strconv"
	"testing"

	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/teardownproof/jointtest"
	"golang.org/x/sys/unix"
)

// Check the original boot's DATA and the service-owned state on each
// reviewer startup. No private identity bytes cross the fixture boundary.
func jointClientPin(t *testing.T, ctx context.Context, f *fixture, node string) jointtest.ClientPin {
	t.Helper()
	layout := serviceinstall.TeardownLayoutOf(f.ip)
	lock, err := f.env.Lock(layout.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := lock.Close(); err != nil {
			t.Fatal(err)
		}
	}()
	fs, err := openFS(f.env.Root, f.env.RootUID)
	if err != nil {
		t.Fatal(err)
	}
	defer fs.close()
	fs.owned = map[string]uint32{layout.State: serviceinstall.UID}
	p := planner{ctx: ctx, fs: fs, env: f.env, layout: layout}
	p.env.heldData = lock.(*os.File)
	s := f.ip.Snapshot
	host := Host{DataDir: s.DataDir, DataDevice: s.DataDevice, DataInode: s.DataInode, MountID: s.MountID}
	if !p.installationLockMatches(host) {
		t.Fatal("expected original DATA lock for client review")
	}

	readConfig := func(path string) []byte {
		t.Helper()
		o, err := fs.lookup(path)
		if err != nil {
			t.Fatal(err)
		}
		defer o.close()
		if o.st.Mode != unix.S_IFREG|0600 || o.st.Uid != 0 || o.st.Gid != 0 || o.st.Nlink != 1 {
			t.Fatal("unexpected client configuration ownership", path)
		}
		raw, err := o.readAll(maxConfigFile)
		if err != nil {
			t.Fatal("cannot read protected client configuration", path)
		}
		return raw
	}
	const config = serviceinstall.TeardownConfigRoot
	caPEM := readConfig(config + "/node-ca.pem")
	if sum(caPEM) != f.ip.NodeCA.SHA256 || sum(readConfig(config+"/server-ca.pem")) != f.ip.ServerCA.SHA256 {
		t.Fatal("installed CA differs from original plan")
	}
	source := readConfig(f.ip.NodeConfig.Path)
	derived, err := serviceinstall.DeriveTeardownFile(f.ip, config+"/node.json", source)
	var cfg nodeclient.Config
	if err != nil || !bytes.Equal(derived, readConfig(config+"/node.json")) ||
		json.Unmarshal(source, &cfg) != nil || cfg.ExpectedNodeID != node ||
		cfg.ServerCAFile != f.ip.ServerCA.Path || cfg.NodeCAFile != f.ip.NodeCA.Path {
		t.Fatal("client configuration differs from original installation")
	}

	path := layout.State + "/identity.json"
	observe := func() *observed {
		t.Helper()
		o, err := fs.lookup(path)
		if err != nil {
			t.Fatal(err)
		}
		var parent unix.Stat_t
		mount, e := statxMountID(o.fd, "")
		if e != nil || strconv.FormatUint(mount, 10) != host.MountID ||
			unix.Fstat(o.parent, &parent) != nil || parent.Mode != unix.S_IFDIR|0700 ||
			parent.Uid != serviceinstall.UID || parent.Gid != serviceinstall.GID ||
			o.st.Mode != unix.S_IFREG|0600 || o.st.Nlink != 1 || o.st.Uid != serviceinstall.UID || o.st.Gid != serviceinstall.GID {
			o.close()
			t.Fatal("unexpected service identity ownership or mount")
		}
		return o
	}
	o := observe()
	defer o.close()
	raw, err := o.readAll(maxIdentity)
	if err != nil {
		t.Fatal("cannot read installed client identity")
	}
	defer clear(raw)
	pin, ok := jointIdentityPin(raw, caPEM, node, cfg.ServerURL, f.ip.ServerCA.SHA256)
	after := observe()
	defer after.close()
	if !ok || !sameInventoryFleet(o.st, after.st) || !p.installationLockMatches(host) {
		t.Fatal("invalid or changed client identity")
	}
	return pin
}
