//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"testing/synctest"

	"golang.org/x/sys/unix"
)

// Replace the kernel ioctl only. Source opens, exclusive destinations,
// digest checks, chown, mode and syncs still use reflinkPinned.
func TestSmokeBootPair(t *testing.T) {
	for _, name := range []string{"plain", "initrd", "kernel mismatch", "root mismatch", "data mismatch", "initrd mismatch", "cancel", "ioctl failure", "worker exit"} {
		t.Run(name, func(t *testing.T) {
			p, _ := smokeSourcePair(t)
			p.UID, p.GID = uint32(os.Getuid()), uint32(os.Getgid())
			jail := t.TempDir()
			image := func(value string) Artifact {
				path := filepath.Join(t.TempDir(), value)
				if err := os.WriteFile(path, []byte(value), 0600); err != nil {
					t.Fatal(err)
				}
				return Artifact{Path: path, SHA256: generationDigest([]byte(value))}
			}
			p.Kernel = image("kernel")
			if name != "plain" {
				initrd := image("ramdisk")
				p.Initrd = &initrd
			}
			switch name {
			case "kernel mismatch":
				p.Kernel.SHA256 = p.RootFS.SHA256
			case "initrd mismatch":
				p.Initrd.SHA256 = p.RootFS.SHA256
			}
			check := func(t *testing.T, file, want string) {
				t.Helper()
				got, err := os.ReadFile(filepath.Join(jail, file))
				if err != nil || string(got) != want {
					t.Fatalf("%s = %q, %v", file, got, err)
				}
			}
			absent := func(t *testing.T, file string) {
				t.Helper()
				if _, err := os.Lstat(filepath.Join(jail, file)); !os.IsNotExist(err) {
					t.Fatalf("unexpected %s: %v", file, err)
				}
			}
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				started := make(chan string, 2)
				release := make(chan struct{})
				result := make(chan error, 1)
				clone := func(out, in int) error {
					var buf [4]byte
					if n, err := unix.Pread(in, buf[:], 0); err != nil || n != len(buf) {
						return errors.New("short source")
					}
					src := string(buf[:])
					started <- src
					if src == "data" {
						if name == "ioctl failure" {
							return unix.EOPNOTSUPP
						}
						if name == "worker exit" {
							runtime.Goexit()
						}
					}
					<-release
					if name == src+" mismatch" {
						buf[0] ^= 1
					}
					_, err := unix.Pwrite(out, buf[:], 0)
					return err
				}
				go func() { result <- stageSmokeBoot(ctx, p, jail, clone) }()
				synctest.Wait()
				if name == "kernel mismatch" {
					if err := <-result; err == nil || len(started) != 0 {
						t.Fatal("started disk work after kernel failure", err)
					}
					absent(t, "root.ext4")
					absent(t, "data.ext4")
					return
				}
				if len(started) != 2 || <-started == <-started {
					close(release)
					t.Fatal("expected both disk workers")
				}
				check(t, "vmlinux", "kernel")
				absent(t, "initrd")
				if name == "cancel" {
					cancel()
					synctest.Wait()
				}
				select {
				case <-result:
					t.Fatal("returned before workers finished")
				default:
				}
				close(release)
				err := <-result
				switch name {
				case "plain", "initrd":
					if err != nil {
						t.Fatal(err)
					}
					check(t, "root.ext4", "root")
					check(t, "data.ext4", "data")
					if name == "initrd" {
						check(t, "initrd", "ramdisk")
						return
					}
				case "cancel":
					if !errors.Is(err, context.Canceled) {
						t.Fatal(err)
					}
				case "ioctl failure":
					if !errors.Is(err, unix.EOPNOTSUPP) {
						t.Fatal(err)
					}
				case "worker exit":
					var failure *GenerationDiskFailure
					if !errors.As(err, &failure) || !failure.Data || failure.Panicked {
						t.Fatal(err)
					}
				case "initrd mismatch":
					if err == nil {
						t.Fatal("accepted changed initrd")
					}
					return
				default:
					if err == nil || err.Error() != "artifact digest mismatch" {
						t.Fatal(err)
					}
				}
				absent(t, "initrd")
			})
		})
	}
}
