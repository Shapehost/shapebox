package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/synctest"
)

func TestJoinDiskChecks(t *testing.T) {
	t.Run("data first", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rootFail, dataFail := errors.New("root"), errors.New("data")
			releaseRoot := make(chan struct{})
			result := make(chan error, 1)
			go func() {
				result <- joinDiskChecks(t.Context(), func(ctx context.Context, role int) error {
					if role == dataDiskRole {
						return dataFail
					}
					<-releaseRoot
					if ctx.Err() != nil {
						return ctx.Err()
					}
					return rootFail
				})
			}()
			synctest.Wait()
			select {
			case <-result:
				t.Fatal("returned before root")
			default:
			}
			close(releaseRoot)
			if err := <-result; err != rootFail {
				t.Fatal(err)
			}
		})
	})
	t.Run("canceled while running", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			started := make(chan int, 2)
			release := make(chan struct{})
			result := make(chan error, 1)
			go func() {
				result <- joinDiskChecks(ctx, func(ctx context.Context, role int) error {
					started <- role
					<-ctx.Done()
					<-release
					return nil
				})
			}()
			if a, b := <-started, <-started; a == b {
				t.Fatal("duplicate worker")
			}
			cancel()
			synctest.Wait()
			select {
			case <-result:
				t.Fatal("returned before workers drained")
			default:
			}
			close(release)
			if err := <-result; err != context.Canceled {
				t.Fatal(err)
			}
		})
	})
	t.Run("two abnormal exits", func(t *testing.T) {
		err := joinDiskChecks(t.Context(), func(ctx context.Context, r int) error {
			if r == rootDiskRole {
				runtime.Goexit()
			}
			panic("private")
		})
		var failure *GenerationDiskFailure
		if !errors.As(err, &failure) || failure.Data || failure.Panicked {
			t.Fatal(err)
		}
	})
	for _, role := range []int{rootDiskRole, dataDiskRole} {
		for name, abort := range map[string]func(){"panic": func() { panic("private") }, "goexit": runtime.Goexit} {
			t.Run(name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					err := joinDiskChecks(t.Context(), func(ctx context.Context, r int) error {
						if r == role {
							abort()
						}
						if r == dataDiskRole {
							<-ctx.Done()
						}
						return errors.New("ordinary sibling failure")
					})
					var failure *GenerationDiskFailure
					if !errors.As(err, &failure) || failure.Data != (role == dataDiskRole) || failure.Panicked != (name == "panic") {
						t.Fatal(err)
					}
					stack := string(failure.Stack)
					if !strings.Contains(stack, "TestJoinDiskChecks") || strings.Contains(stack, "private") || strings.Contains(stack, "0x") || err.Error() != errDiskCheckAborted.Error() {
						t.Fatalf("unexpected worker diagnostic %q", stack)
					}
				})
			})
		}
	}
}

func TestVerifyObservationDisksMetrics(t *testing.T) {
	dir := t.TempDir()
	disk := func(name string) Artifact {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
		h := sha256.Sum256([]byte(name))
		return Artifact{Path: path, SHA256: hex.EncodeToString(h[:])}
	}
	p := Profile{RootFS: disk("rootfs"), DataDisk: disk("data")}
	m := new(GenerationMetrics)
	run := func() error {
		_, err := m.Measure(t.Context(), "observation", func(ctx context.Context) (GenerationObservation, error) {
			return GenerationObservation{}, verifyObservationDisks(ctx, p)
		})
		return err
	}
	if err := run(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.DataDisk.Path, []byte("DATA"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run(); err == nil || err.Error() != "artifact digest mismatch" {
		t.Fatal(err)
	}
	s := m.Snapshot()
	root, data := s.Artifacts[0][3], s.Artifacts[0][4]
	if s.Active != 0 || s.MaxActive != 1 || s.Operations[0].Outcomes != [4]uint64{1, 1} || root.Bytes != 12 || data.Bytes != 8 || root.Outcomes != [4]uint64{2} || data.Outcomes != [4]uint64{1, 1} {
		t.Fatal(s)
	}
}
