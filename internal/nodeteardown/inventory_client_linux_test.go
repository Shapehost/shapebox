package nodeteardown

import (
	"context"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"golang.org/x/sys/unix"
)

// Exercise the common descriptor lifetime independently of the two identity
// decoders. Use a disposable file and a real installation lock.
func TestPinnedClientReview(t *testing.T) {
	const node = "0123456789abcdef0123456789abcdef"
	for _, name := range []string{"stable", "first provenance", "before review", "during review", "after review", "configuration replaced", "identity replaced", "lock lost", "deadline cancelled", "pin changed", "bad identity", "review refused"} {
		t.Run(name, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			f := newFixture(t, fixtureOptions{})
			cfg, err := nodeclient.LoadConfig(f.host(f.ip.NodeConfig.Path))
			must(err)
			cfg.ExpectedNodeID = node
			source := dvJSON(t, cfg)
			f.write(f.ip.NodeConfig.Path, source, 0600, 0, 0)
			f.ip.NodeConfig.SHA256 = FileSHA256(source)
			f.ip = serviceinstall.SealPlan(f.ip)
			f.complete()
			f.enroll(node)
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			fs, err := openFS(f.root, 0)
			must(err)
			defer fs.close()
			lock, err := serviceinstall.LockInstallData(f.host(fxData))
			must(err)
			defer lock.Close()
			mount, err := statxMountID(int(lock.Fd()), "")
			must(err)
			p := planner{ctx: ctx, fs: fs, env: f.env, ip: f.ip, layout: serviceinstall.TeardownLayoutOf(f.ip)}
			p.env.heldData = lock
			s := f.ip.Snapshot
			host := Host{DataDir: s.DataDir, DataDevice: s.DataDevice, DataInode: s.DataInode, MountID: strconv.FormatUint(mount, 10)}
			var last []byte
			var reads, checks int
			decode := func(raw, ca []byte, url, serverHash string) (int, bool) {
				reads++
				if len(raw) == 0 || sha(ca) != f.ip.NodeCA.SHA256 || url != cfg.ServerURL || serverHash != f.ip.ServerCA.SHA256 {
					t.Fatal("wrong decoder inputs")
				}
				last = raw
				if name == "pin changed" && reads == 3 {
					return 2, true
				}
				return 1, name != "bad identity"
			}
			verify := func(ctx context.Context, pin int) bool {
				checks++
				if !checkpointLive(ctx) || pin != 1 || !p.installationLockMatches(host) {
					t.Fatal("invalid observation")
				}
				for _, b := range last {
					if b != 0 {
						t.Fatal("identity still in temporary buffer")
					}
				}
				switch checks {
				case 1:
					return name != "first provenance"
				case 2:
					return name != "before review"
				case 3:
					return name != "during review"
				case 4:
					switch name {
					case "after review":
						return false
					case "configuration replaced":
						old := f.host(f.ip.NodeConfig.Path)
						must(os.Rename(old, old+".old"))
						f.write(f.ip.NodeConfig.Path, source, 0600, 0, 0)
					case "identity replaced":
						old := f.host(p.layout.State + "/identity.json")
						must(os.Rename(old, old+".old"))
						f.enroll(node)
					case "lock lost":
						must(unix.Flock(int(lock.Fd()), unix.LOCK_UN))
					case "deadline cancelled":
						cancel()
					}
				}
				return true
			}
			reviewed := false
			review := func(pin int, current func() bool) error {
				if pin != 1 || checks != 2 {
					t.Fatal("missing initial verification")
				}
				reviewed = true
				if !current() || name == "review refused" {
					return errInventoryPreview
				}
				return nil
			}
			err = withPinnedClient(&p, ctx, host, node, decode, verify, review)
			if name == "stable" {
				if err != nil || !reviewed || reads != 4 || checks != 4 {
					t.Fatal("incomplete comparison", err, reads, checks)
				}
				return
			}
			wantReview := name != "first provenance" && name != "before review" && name != "bad identity"
			if err != errInventoryPreview || reviewed != wantReview {
				t.Fatal("wrong refusal boundary", err, reviewed, checks)
			}
		})
	}
}
