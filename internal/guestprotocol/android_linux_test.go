//go:build linux

package guestprotocol

import (
	"bytes"
	"context"
	"encoding/json"
	"image"
	"image/png"
	"strings"
	"testing"
)

const androidTestMounts = "1 0 8:0 / / rw - ext4 /dev/vda rw\n2 1 8:16 / /data rw - ext4 /dev/vdb rw\n3 1 0:1 / /proc rw - proc proc rw\n"

func androidTestContainer(q AndroidObserveRequest, p AndroidProfile) androidContainer {
	c := androidContainer{ID: q.ContainerID, Image: p.ImageID}
	c.State.Running = true
	c.State.Pid = 42
	c.HostConfig.NetworkMode = "bridge"
	_ = json.Unmarshal([]byte(`{"5555/tcp":[{"HostIp":"127.0.0.1","HostPort":"5555"}]}`), &c.HostConfig.PortBindings)
	_ = json.Unmarshal([]byte(`[{"Type":"bind","Source":"/data/android","Destination":"/data","RW":true}]`), &c.Mounts)
	c.GraphDriver.Name = "overlay2"
	c.GraphDriver.Data = map[string]string{"UpperDir": "/data/runtime/docker/overlay2/a/diff", "WorkDir": "/data/runtime/docker/overlay2/a/work", "MergedDir": "/data/runtime/docker/overlay2/a/merged"}
	return c
}
func TestAndroidLinuxReadinessStages(t *testing.T) {
	p, q := androidFixture()
	c := androidTestContainer(q, p)
	var shot bytes.Buffer
	png.Encode(&shot, image.NewRGBA(image.Rect(0, 0, 2, 3)))
	for _, fail := range []string{"", "container", "storage", "android", "binder", "adb", "adb_server", "display"} {
		t.Run(fail, func(t *testing.T) {
			b := &linuxAndroidBackend{read: func(path string) ([]byte, error) {
				if strings.HasPrefix(path, "/proc/42/") {
					return []byte("1 0 0:1 / / rw - overlay overlay rw,upperdir=/data/runtime/docker/overlay2/a/diff,workdir=/data/runtime/docker/overlay2/a/work\n2 1 8:16 /android /data rw - ext4 /dev/vdb rw\n"), nil
				}
				if fail == "storage" {
					return []byte("bad"), nil
				}
				return []byte(androidTestMounts), nil
			}, screen: func(context.Context) ([]byte, error) { return shot.Bytes(), nil }}
			b.run = func(_ context.Context, binary string, args ...string) ([]byte, error) {
				if fail == "adb_server" && binary == "/usr/bin/adb" {
					t.Fatal("absent ADB server invoked")
				}
				cmd := strings.Join(args, " ")
				switch {
				case strings.HasPrefix(cmd, "inspect"):
					if fail == "container" {
						return nil, errAndroid
					}
					return json.Marshal([]androidContainer{c})
				case strings.Contains(cmd, "getprop"):
					if fail == "android" {
						return []byte("0"), nil
					}
					return []byte("1"), nil
				case strings.Contains(cmd, "service check"):
					if fail == "binder" {
						return []byte("not found"), nil
					}
					return []byte("Service activity: found"), nil
				case binary == "/usr/bin/ss":
					if fail == "adb" {
						return []byte("LISTEN 0 128 0.0.0.0:5555 0.0.0.0:*"), nil
					}
					if fail == "adb_server" {
						return []byte("LISTEN 0 128 127.0.0.1:5555 0.0.0.0:*"), nil
					}
					return []byte("LISTEN 0 128 127.0.0.1:5555 0.0.0.0:*\nLISTEN 0 128 127.0.0.1:5037 0.0.0.0:*"), nil
				case strings.Contains(cmd, "wm size"):
					if fail == "display" {
						return []byte("bad"), nil
					}
					return []byte("Physical size: 2x3"), nil
				}
				t.Fatal(binary, args)
				return nil, errAndroid
			}
			r, e := b.Observe(context.Background(), p, q)
			if e != nil {
				t.Fatal(e)
			}
			want := fail
			if want == "adb_server" {
				want = "adb"
			}
			if want == "" {
				want = "ready"
			}
			if r.Stage != want || r.Ready != (fail == "") {
				t.Fatal(r)
			}
		})
	}
}
func TestAndroidMountAndADBEscapesRefused(t *testing.T) {
	p, q := androidFixture()
	c := androidTestContainer(q, p)
	if androidStorage(c, []byte(androidTestMounts), p) != nil {
		t.Fatal("valid storage")
	}
	for _, extra := range []string{"4 1 8:32 / /extra rw - ext4 /dev/vdc rw\n", "4 1 0:5 / /data/runtime/docker/netns/abcdef123456 rw - nsfs nsfs rw\n", "4 1 8:32 / /data/runtime/docker/overlay2/a/diff ro - ext4 /dev/vdc ro\n", "4 1 0:5 / /data/runtime/docker/overlay2/x/merged rw - overlay overlay rw\n", "4 1 0:5 / /data/android rw - tmpfs tmpfs rw\n", "4 1 8:0 /else /data/android ro - ext4 /dev/vda ro\n", "4 1 0:5 / /data/runtime/containerd/x rw - tmpfs tmpfs rw\n"} {
		if androidStorage(c, []byte(androidTestMounts+extra), p) == nil {
			t.Fatal("accepted extra mount", extra)
		}
	}
	c.Mounts[0].Source = "/data/android/../escape"
	if androidStorage(c, []byte(androidTestMounts), p) == nil {
		t.Fatal("path escape")
	}
	c = androidTestContainer(q, p)
	c.GraphDriver.Data["UpperDir"] = "/tmp/upper"
	if androidStorage(c, []byte(androidTestMounts), p) == nil {
		t.Fatal("uncovered overlay")
	}
	c = androidTestContainer(q, p)
	for _, socket := range []string{"0.0.0.0:5555", "[::]:5555", "*:5037"} {
		if androidLoopback(c, []byte("LISTEN 0 128 127.0.0.1:5555 *:*\nLISTEN 0 128 "+socket+" *:*")) {
			t.Fatal("wildcard ADB")
		}
	}
}

func TestAndroidContainerMountCoverage(t *testing.T) {
	p, q := androidFixture()
	c := androidTestContainer(q, p)
	base := "1 0 0:1 / / rw - overlay overlay rw,upperdir=" + c.GraphDriver.Data["UpperDir"] + ",workdir=" + c.GraphDriver.Data["WorkDir"] + "\n2 1 8:16 /android /data rw - ext4 /dev/vdb rw\n"
	if androidContainerMounts([]byte(base), c, p) != nil {
		t.Fatal("valid mounts")
	}
	for _, extra := range []string{"3 1 8:0 /secret /secret rw - ext4 /dev/vda rw\n", "3 1 0:2 / /data/hidden rw - tmpfs tmpfs rw\n", "3 1 8:16 /wrong /etc/hosts rw - ext4 /dev/vdb rw\n"} {
		if androidContainerMounts([]byte(base+extra), c, p) == nil {
			t.Fatal("uncovered container mount")
		}
	}
	if androidContainerMounts([]byte(strings.Replace(base, "upperdir=/data", "upperdir=/foreign", 1)), c, p) == nil {
		t.Fatal("foreign overlay")
	}
}

func TestAndroidDockerNetworkNamespaceIsExplicitlyVolatile(t *testing.T) {
	p, _ := androidFixture()
	if androidMountCoverage([]byte(androidTestMounts+"4 1 0:5 net:[123] /run/docker/netns/abcdef123456 rw - nsfs nsfs rw\n"), p) != nil {
		t.Fatal("fixed Docker network namespace refused")
	}
}
