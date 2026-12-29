//go:build linux

package guestprotocol

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/androidruntime"
)

// Two stable reads of the 29 December pilot. Container, overlay layer,
// lower directory, Docker namespace and network namespace IDs are anonymized.
// Repeated overlay options are expanded here to keep the fixtures readable.
//
//go:embed testdata/android-installed-guest.txt
var installedGuest string

//go:embed testdata/android-installed-container.txt
var installedContainer string

func installedAndroidMounts(t *testing.T) (AndroidProfile, AndroidObserveRequest, androidContainer, string, string) {
	t.Helper()
	p, q := androidFixture()
	p.ImageID = androidruntime.ImageID
	q.ProfileSHA256 = p.SHA256()
	q.ContainerID = strings.Repeat("a", 64)
	c := androidTestContainer(q, p)
	layer := strings.Repeat("b", 64)
	base := "/data/runtime/docker/overlay2/"
	lower := base + "l/" + strings.Repeat("L", 26)
	for k, dir := range map[string]string{"UpperDir": "diff", "WorkDir": "work", "MergedDir": "merged"} {
		c.GraphDriver.Data[k] = base + layer + "/" + dir
	}
	options := "rw,lowerdir=" + lower + ":" + lower + ",upperdir=" + c.GraphDriver.Data["UpperDir"] + ",workdir=" + c.GraphDriver.Data["WorkDir"]
	expand := strings.NewReplacer("@container@", c.ID, "@layer@", layer, "@overlay-options@", options)
	guest, container := expand.Replace(installedGuest), expand.Replace(installedContainer)
	if fmt.Sprintf("%x", sha256.Sum256([]byte(guest))) != "dcfc76ca46ca3c0afbfbb1060ed4c787a922b21e97bba8818fc062d53e912f7c" ||
		fmt.Sprintf("%x", sha256.Sum256([]byte(container))) != "47f040140356aead281e19db1436ad83502f61e121897996f521c8fbf8306263" {
		t.Fatal("installed mount inventories changed")
	}
	return p, q, c, guest, container
}

// Exercise the installed readiness path through the first Android check.
// The block-node and directory checks have separate Linux tests. The
// runtime here has an observed mount table, not a running Android system.
func TestAndroidInstalledStorageStage(t *testing.T) {
	p, q, c, guest, container := installedAndroidMounts(t)
	verified, inspected, queried := false, false, false
	// During cold boot the container exists before all user storage views.
	var live string
	for line := range strings.SplitAfterSeq(container, "\n") {
		if !strings.Contains(line, " /storage/emulated/0/Android/obb ") {
			live += line
		}
	}
	b := linuxAndroidBackend{
		paths: func(got androidContainer) error {
			if got.ID != c.ID || got.State.Pid != c.State.Pid {
				t.Fatal("different runtime")
			}
			return nil
		},
		storage: func(raw []byte) error {
			if !bytes.Equal(raw, []byte(guest)) {
				t.Fatal("different guest inventory")
			}
			verified = true
			return nil
		},
		read: func(path string) ([]byte, error) {
			switch path {
			case "/proc/self/mountinfo":
				return []byte(guest), nil
			case "/proc/42/mountinfo":
				inspected = true
				return []byte(live), nil
			default:
				t.Fatalf("unexpected read %s", path)
				return nil, errAndroid
			}
		},
		run: func(_ context.Context, binary string, args ...string) ([]byte, error) {
			if binary == "/usr/bin/docker" {
				switch strings.Join(args, " ") {
				case "inspect --type container " + p.Container:
					return json.Marshal([]androidContainer{c})
				case "exec " + c.ID + " /system/bin/getprop sys.boot_completed":
					queried = true
					return []byte("0"), nil
				}
			}
			t.Fatalf("unexpected command %s %v", binary, args)
			return nil, errAndroid
		},
	}
	r, e := b.Observe(context.Background(), p, q)
	if e != nil || r.Stage != "storage" || queried || !verified || !inspected {
		t.Fatalf("partial inventory reached %s, error %v, boot queried %t", r.Stage, e, queried)
	}
	live, verified, inspected = container, false, false
	r, e = b.Observe(context.Background(), p, q)
	if e != nil || r.Stage != "android" || !queried || !verified || !inspected {
		t.Fatalf("got stage %s, error %v, guest verified %t, container read %t, boot queried %t", r.Stage, e, verified, inspected, queried)
	}
}

func TestAndroidInstalledMountViews(t *testing.T) {
	p, _, c, guest, container := installedAndroidMounts(t)
	verify := func(g, r string, c androidContainer, p AndroidProfile) bool {
		return androidContainerMounts([]byte(g), []byte(r), c, p) == nil
	}
	reverse := func(raw string) string {
		lines := strings.Split(strings.TrimSuffix(raw, "\n"), "\n")
		slices.Reverse(lines)
		return strings.Join(lines, "\n") + "\n"
	}
	if !verify(guest, container, c, p) || !verify(reverse(guest), reverse(container), c, p) {
		t.Fatal("legitimate stacked mounts must not depend on mountinfo line order")
	}
	t.Run("fresh_namespace_ids", func(t *testing.T) {
		shift := func(raw string, offset int) string {
			lines := strings.Split(strings.TrimSuffix(raw, "\n"), "\n")
			for i, line := range lines {
				fields := strings.SplitN(line, " ", 3)
				for j := range 2 {
					id, err := strconv.Atoi(fields[j])
					if err != nil {
						t.Fatal(err)
					}
					fields[j] = strconv.Itoa(id + offset)
				}
				lines[i] = strings.Join(fields, " ")
			}
			return strings.Join(lines, "\n") + "\n"
		}
		if !verify(shift(guest, 5000), shift(container, 9000), c, p) {
			t.Fatal("guest and container mount IDs vary across boots")
		}
	})
	t.Run("unpinned_image", func(t *testing.T) {
		p, c := p, c
		p.ImageID = "sha256:" + strings.Repeat("d", 64)
		c.Image = p.ImageID
		if verify(guest, container, c, p) {
			t.Fatal("extended layout used for another image")
		}
	})
	t.Run("different_container", func(t *testing.T) {
		c := c
		c.ID = strings.Repeat("d", 64)
		if verify(guest, container, c, p) {
			t.Fatal("generated files from another container")
		}
	})
	t.Run("different_image", func(t *testing.T) {
		c := c
		c.Image = "sha256:" + strings.Repeat("d", 64)
		if verify(guest, container, c, p) {
			t.Fatal("unreviewed container image")
		}
	})
	t.Run("private_bind_required", func(t *testing.T) {
		c := c
		c.Mounts = slices.Clone(c.Mounts)
		for _, propagation := range []string{"", "shared", "private", "rshared"} {
			c.Mounts[0].Propagation = propagation
			if androidStorage(c, []byte(guest), p, func([]byte) error { return nil }) == nil {
				t.Fatal("accepted propagation", propagation)
			}
		}
	})
	for _, tc := range []struct{ name, before, after string }{
		{"etc_root", "/system/etc /etc", "/system/bin /etc"},
		{"etc_device", "0:32 /system/etc", "0:33 /system/etc"},
		{"etc_parent", "48 96 0:32", "48 104 0:32"},
		{"apex_source", "/system/apex/com.android.art ", "/system/apex/com.android.adbd "},
		{"apex_name", " /apex/com.android.art ", " /apex/com.android.unreviewed "},
		{"apex_vndk", " /apex/com.android.vndk.v34 ", " /apex/com.android.vndk.current "},
		{"apex_parent", "/apex rw,nosuid", "/apex2 rw,nosuid"},
		{"data_device", "254:16 /android /data", "254:32 /android /data"},
		{"bind_source", "/android/data /data/user/0", "/android/other /data/user/0"},
		{"mirror_parent", "141 134 ", "141 133 "},
		{"masked_file", "/android/.empty /proc/vmallocinfo", "/android/data /proc/vmallocinfo"},
		{"data_alias_superblock", "254:16 /android/user ", "254:32 /android/user "},
		{"binfmt_source", "binfmt_misc binfmt_misc rw", "binfmt_misc systemd-1 rw"},
		{"binfmt_target", "/proc/sys/fs/binfmt_misc ", "/proc/binfmt_misc "},
		{"fuse_owner", "user_id=0", "user_id=1"},
		{"fuse_mode", "noexec,noatime", "exec,noatime"},
		{"fuse_mirror", "0:89 / /storage/emulated", "0:91 / /storage/emulated"},
		{"fuse_source", "- fuse /dev/fuse", "- fuse /dev/other"},
		{"media_target", "/storage/emulated/0/Android/data ", "/storage/emulated/1/Android/data "},
		{"media_backing", "/android/media /mnt/pass_through", "/android/other /mnt/pass_through"},
		{"media_parent", "2209 1264 ", "2209 1236 "},
		{"extra_disk", "/android/.empty /sys/power/state rw,relatime shared:57 - ext4 /dev/vdb", "/android/.empty /sys/power/state rw,relatime shared:57 - ext4 /dev/vdc"},
		{"overlay_superblock", "/system/etc /etc rw,relatime shared:61 - overlay overlay rw,", "/system/etc /etc rw,relatime shared:61 - overlay overlay ro,"},
		{"device_options", "/android/user /data_mirror/data_ce/null rw,", "/android/user /data_mirror/data_ce/null ro,"},
		{"duplicate_id", "48 96 0:32", "96 96 0:32"},
		{"unlinked_proc", "50 97 0:35", "50 96 0:35"},
		{"different_file_device", "254:16 /runtime/docker/containers/", "254:32 /runtime/docker/containers/"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := strings.Replace(container, tc.before, tc.after, 1)
			if changed == container || verify(guest, changed, c, p) {
				t.Fatal("substitution accepted or fixture mismatch")
			}
		})
	}
	for i, change := range []string{
		"",
		strings.Replace(guest, "0:32 / /data/runtime/docker/", "0:82 / /data/runtime/docker/", 1),
		strings.Replace(guest, "254:16 / /data", "254:32 / /data", 1),
		strings.Replace(guest, "/merged ", "/other ", 1),
		strings.Replace(guest, "workdir=", "wrongdir=", 1),
		strings.Replace(guest, "45 40 0:32", "45 23 0:32", 1),
	} {
		if change == guest || verify(change, container, c, p) {
			t.Errorf("unmatched guest inventory %d", i)
		}
	}
	for _, suffix := range []string{
		"3000 104 254:16 /android/data /data/user/1 rw - ext4 /dev/vdb rw",
		"3000 96 0:32 /system/etc /etc rw - overlay overlay rw",
		"3000 55 0:99 / /apex/extra ro - tmpfs tmpfs ro",
		"3000 104 0:99 / /data/user/0 ro - tmpfs tmpfs ro",
		"3000 96 0:99 / /mnt/unexpected rw - fuse /dev/fuse rw",
		"3000 96 254:32 / /new rw - ext4 /dev/vdc rw",
		"3000 96 0:99 / /data_mirror/extra rw - tmpfs tmpfs rw",
	} {
		if verify(guest, container+suffix+"\n", c, p) {
			t.Error("accepted extra mount", suffix)
		}
	}
	// Select by the captured filesystem, independently of the production
	// list. A missing or duplicated bind cannot prove the complete layout.
	count := 0
	for _, line := range strings.Split(strings.TrimSpace(container), "\n") {
		f := strings.Split(line, " ")
		switch f[slices.Index(f, "-")+1] {
		case "overlay", "ext4", "fuse", "binfmt_misc":
		default:
			continue
		}
		count++
		if verify(guest, strings.Replace(container, line+"\n", "", 1), c, p) {
			t.Errorf("missing %s accepted", f[4])
		}
		if verify(guest, container+"4000 "+strings.SplitN(line, " ", 2)[1]+"\n", c, p) {
			t.Errorf("duplicate %s accepted", f[4])
		}
	}
	if count != 60 {
		t.Fatalf("fixture has %d storage and binfmt mounts", count)
	}
}
