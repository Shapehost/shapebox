//go:build integration

package nodeteardown

import (
	"context"
	"os"
	"testing"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/teardownproof/jointtest"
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
	p := planner{ctx: ctx, ip: f.ip, fs: fs, env: f.env, layout: layout}
	p.env.heldData = lock.(*os.File)
	s := f.ip.Snapshot
	host := Host{DataDir: s.DataDir, DataDevice: s.DataDevice, DataInode: s.DataInode, MountID: s.MountID}
	var result jointtest.ClientPin
	err = p.withInitialClient(ctx, host, node, func(pin initialClientPin, _ func() bool) error {
		result = jointtest.ClientPin(pin)
		return nil
	})
	if err != nil {
		t.Fatal("locked enrollment comparison", err)
	}
	return result
}
