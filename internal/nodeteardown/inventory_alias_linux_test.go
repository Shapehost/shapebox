package nodeteardown

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"golang.org/x/sys/unix"
)

// The external fixture mounts subdirectories of the same volume a second
// time. No mount privileges or output creation are needed by the test.
func TestInventoryOutputBindAliases(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_INVENTORY_ALIASES") != "1" {
		t.Skip("requires isolated alias fixture")
	}
	fs, err := openFS("/fixture", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer fs.close()
	for _, pair := range [][2]string{{"/data", "/original"}, {"/opt", "/optional"}, {"/extra/nested", "/outside\u00a0/sub"}} {
		a, err := fs.openDir(pair[0])
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(a)
		b, err := fs.openDir(pair[1])
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(b)
		ma, e1 := statxMountID(a, "")
		mb, e2 := statxMountID(b, "")
		sa, ea := os.Stat("/fixture" + pair[0])
		sb, eb := os.Stat("/fixture" + pair[1])
		if e1 != nil || e2 != nil || ma == mb || ea != nil || eb != nil || !os.SameFile(sa, sb) {
			t.Fatal("expected same inode on distinct mounts", pair)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	t.Run("recovery parent", func(t *testing.T) {
		// The optional installation root under /opt is absent. Its alias
		// /optional/child is safe below, until /opt itself is protected.
		var st unix.Stat_t
		if err := unix.Stat("/fixture/opt", &st); err != nil {
			t.Fatal(err)
		}
		recovery := []serviceinstall.InstallRecord{{Path: "/opt", Device: st.Dev, Inode: st.Ino, UID: st.Uid, GID: st.Gid, Mode: st.Mode & 0777}}
		independent, err := pinInventoryOutputDirectories(ctx, fs, "/outside/request", "/data", "/workspace", recovery, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer independent.close()
		pin, err := pinInventoryOutputDirectories(ctx, fs, "/optional/child/request", "/data", "/workspace", recovery, nil)
		if pin != nil {
			pin.close()
		}
		if pin != nil || err != errInventoryPreview {
			t.Fatal("recovery alias accepted")
		}
	})
	t.Run("nested", func(t *testing.T) {
		pin, err := pinInventoryOutputDirectories(ctx, fs, "/outside\u00a0/sub/request", "/extra", "/workspace", nil, nil)
		if pin != nil {
			pin.close()
		}
		if pin != nil || err != errInventoryPreview {
			t.Fatal("nested mount under protected tree went undetected")
		}
	})
	for _, tc := range []struct {
		name  string
		allow bool
	}{
		{"/outside/request", true},
		{"/original/request", false},
		{"/original/child/request", false},
		{"/optional/shapebox-services", false},
		{"/optional/sibling", false},
		{"/optional/child/request", true},
		{"/opt/child/request", false},
	} {
		t.Run(tc.name[1:], func(t *testing.T) {
			pin, err := pinInventoryOutputDirectories(ctx, fs, tc.name, "/data", "/workspace", nil, nil)
			if pin != nil {
				defer pin.close()
			}
			if tc.allow {
				if err != nil || pin == nil || !pin.matches(ctx) {
					t.Fatal("independent directory refused", err)
				}
			} else if pin != nil || err != errInventoryPreview {
				t.Fatal("expected refusal", err)
			}
		})
	}
}
