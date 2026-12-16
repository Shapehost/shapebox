package nodeteardown

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"golang.org/x/sys/unix"
)

func TestInventoryOutputRecovery(t *testing.T) {
	const out = "/exports/request"
	for _, tc := range []string{"legacy", "protected", "different reviewed plan", "invalid plan", "profile changed", "missing registry", "missing parent", "wrong device", "wrong inode", "wrong stamp", "wrong group", "replace registry", "chmod parent", "chown registry", "lost lock", "shared lock", "competing lock", "closed lock", "replaced data"} {
		t.Run(tc, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			requireRoot(t)
			root, err := os.MkdirTemp("/dev/shm", "inventory-recovery-")
			must(err)
			t.Cleanup(func() { must(os.RemoveAll(root)) })
			f := newFixtureAt(t, fixtureOptions{workspace: true}, root, fxData)
			f.mkdir(fxData+"/runtime", 0700, 0, 0)
			f.mkdir("/exports", 0700, 0, 0)
			fs, err := openFS(f.root, 0)
			must(err)
			defer fs.close()
			fd, err := fs.openDir(fxData)
			must(err)
			lock := os.NewFile(uintptr(fd), fxData)
			must(unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB))
			defer lock.Close()
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			p := planner{ctx: ctx, fs: fs, env: f.env, ip: f.ip, shape: ShapeComplete}
			p.env.heldData = lock
			paths := []string{"/registry", "/parent1", "/parent2"}
			if tc != "legacy" {
				f.mkdir("/registry", 0700, 0, int(serviceinstall.GID))
				for _, parent := range paths[1:] {
					f.mkdir(parent, 0755, 0, 0)
				}
				for _, path := range paths {
					f.mkdir(path+"/child", 0700, 0, 0)
				}
				p.ip.Config.Runtime = &serviceinstall.RuntimeConfig{TrustFile: "/etc/source/trust.json", Capacity: hostruntime.FleetLimits{UIDBase: 65536, GIDBase: 65536, VCPUs: 2, MemoryMiB: 1024, DiskMiB: 1024}}
				p.ip.RuntimeTrust = &serviceinstall.Pin{Path: "/etc/source/trust.json", SHA256: sha([]byte("trust"))}
				p.ip.Config.RebootRecovery = &serviceinstall.RebootRecoveryConfig{StateDirectory: paths[0], AllowedParents: paths[1:]}
				r := &serviceinstall.RebootRecoveryPlan{State: f.record("/registry", 0700, false), Parents: []serviceinstall.InstallRecord{f.record("/parent1", 0755, false), f.record("/parent2", 0755, false)}}
				p.ip.RebootRecovery = r
				switch tc {
				case "wrong device":
					r.State.Device++
				case "wrong inode":
					r.Parents[1].Inode += 10000
				case "wrong stamp":
					r.State.BootID = fxBoot
					r.State.FilesystemUUID = fxFSUUID
				case "wrong group":
					r.Parents[0].GID++
				}
				p.ip = serviceinstall.SealPlan(p.ip)
			}
			must(serviceinstall.ValidatePlan(p.ip))
			review := verifiedInventory{preview: inventoryPreview{Version: 2, InstallPlanSHA256: p.ip.Digest}}
			refuse := func(path string) {
				t.Helper()
				pin, err := p.pinInventoryOutputParent(path, review)
				if pin != nil {
					pin.close()
				}
				if pin != nil || err != errInventoryPreview {
					t.Fatalf("expected refusal for %q, got %v", path, err)
				}
			}
			switch tc {
			case "protected":
				for _, path := range paths {
					refuse(path)
					refuse(path + "/request")
					refuse(path + "/child/request")
				}
			case "different reviewed plan":
				p.ip = f.ip
			case "invalid plan":
				p.ip.Config.RebootRecovery = nil
				p.ip.RebootRecovery = nil
			case "profile changed":
				must(os.Remove(f.host(p.ip.SmokeProfile.Path)))
			case "missing registry":
				must(os.Rename(f.host("/registry"), f.host("/old")))
			case "missing parent":
				must(os.Rename(f.host("/parent2"), f.host("/old")))
			}
			switch tc {
			case "lost lock", "shared lock", "competing lock", "closed lock", "replaced data":
				pin, err := p.pinInventoryOutputParent(out, review)
				must(err)
				defer pin.close()
				other, err := fs.openDir(fxData)
				must(err)
				defer unix.Close(other)
				if unix.Flock(other, unix.LOCK_SH|unix.LOCK_NB) != unix.EWOULDBLOCK {
					t.Fatal("preflight dropped lock")
				}
				switch tc {
				case "lost lock":
					must(unix.Flock(fd, unix.LOCK_UN))
				case "shared lock":
					must(unix.Flock(fd, unix.LOCK_SH|unix.LOCK_NB))
				case "competing lock":
					must(unix.Flock(fd, unix.LOCK_UN))
					must(unix.Flock(other, unix.LOCK_EX|unix.LOCK_NB))
				case "closed lock":
					must(lock.Close())
				case "replaced data":
					must(os.Rename(f.host(fxData), f.host("/old")))
					f.mkdir(fxData, 0700, 0, 0)
					f.mkdir(fxData+"/runtime", 0700, 0, 0)
				}
				if pin.matches(ctx) {
					t.Fatal("accepted invalid lock on recheck")
				}
				refuse(out)
				switch tc {
				case "lost lock", "closed lock":
					must(unix.Flock(other, unix.LOCK_EX|unix.LOCK_NB))
				case "shared lock":
					if unix.Flock(other, unix.LOCK_EX|unix.LOCK_NB) != unix.EWOULDBLOCK {
						t.Fatal("shared lock lost")
					}
					must(unix.Flock(other, unix.LOCK_SH|unix.LOCK_NB))
				case "competing lock":
					must(unix.Flock(other, unix.LOCK_UN))
					must(unix.Flock(other, unix.LOCK_EX|unix.LOCK_NB))
				}
			case "legacy", "protected", "replace registry", "chmod parent", "chown registry":
				pin, err := p.pinInventoryOutputParent(out, review)
				must(err)
				defer pin.close()
				if !pin.matches(ctx) {
					t.Fatal("independent output refused")
				}
				switch tc {
				case "replace registry":
					must(os.Rename(f.host("/registry"), f.host("/old")))
					f.mkdir("/registry", 0700, 0, int(serviceinstall.GID))
				case "chmod parent":
					must(os.Chmod(f.host("/parent2"), 0700))
					p.ip.RebootRecovery.Parents[1].Mode = 0700 // Must retain the original record.
				case "chown registry":
					must(os.Chown(f.host("/registry"), 0, 0))
				}
				if pin.matches(ctx) != (tc == "legacy" || tc == "protected") {
					t.Fatal("unexpected recovery recheck")
				}
			default:
				refuse(out)
			}
			if _, err := os.Lstat(f.host(out)); !os.IsNotExist(err) {
				t.Fatal("preflight changed output", err)
			}
		})
	}
}
