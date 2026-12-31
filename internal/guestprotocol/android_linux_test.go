//go:build linux

package guestprotocol

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/androidruntime"
	"image"
	"image/png"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

const androidTestMounts = "1 0 8:0 / / rw - ext4 /dev/vda rw\n2 1 8:16 / /data rw - ext4 /dev/vdb rw\n3 1 0:1 / /proc rw - proc proc rw\n"

func androidTestContainer(q AndroidObserveRequest, p AndroidProfile) androidContainer {
	c := androidContainer{ID: q.ContainerID, Image: p.ImageID}
	c.State.Running = true
	c.State.Pid = 42
	c.HostConfig.NetworkMode = "bridge"
	c.HostConfig.Privileged = true
	_ = json.Unmarshal([]byte(`{"5555/tcp":[{"HostIp":"127.0.0.1","HostPort":"5555"}]}`), &c.HostConfig.PortBindings)
	_ = json.Unmarshal([]byte(`{"5555/tcp":[{"HostIp":"127.0.0.1","HostPort":"5555"}]}`), &c.NetworkSettings.Ports)
	_ = json.Unmarshal([]byte(`[{"Type":"bind","Source":"/data/android","Destination":"/data","Propagation":"rprivate","RW":true}]`), &c.Mounts)
	c.GraphDriver.Name = "overlay2"
	c.GraphDriver.Data = map[string]string{"UpperDir": "/data/runtime/docker/overlay2/a/diff", "WorkDir": "/data/runtime/docker/overlay2/a/work", "MergedDir": "/data/runtime/docker/overlay2/a/merged"}
	return c
}

const androidTestListeners = "LISTEN 0 128 127.0.0.1:5555 0.0.0.0:*\nLISTEN 0 128 127.0.0.1:5037 0.0.0.0:*"

func TestAndroidScreenOutputCopyLimit(t *testing.T) {
	const limit = 4 << 20
	var out androidScreenOutput
	if n, err := out.Write(make([]byte, limit)); n != limit || err != nil || out.overflow {
		t.Fatal("rejected exact screen capture limit")
	}
	// Hide WriterTo so io.Copy can choose a promoted ReaderFrom, if present.
	n, err := io.Copy(&out, io.LimitReader(strings.NewReader("x"), 1))
	if err != errAndroid || n != 0 || !out.overflow || len(out.Bytes()) != limit {
		t.Fatal("screen capture escaped the output limit")
	}
}

// Use real stdout and stderr pipes without inspecting guest or host sockets.
func TestAndroidListenerCapture(t *testing.T) {
	for _, tc := range []struct {
		name, diagnostic string
		extra            int
		allowDiagnostics bool
		want             bool
	}{
		{name: "exact_limit", want: true},
		{name: "over_limit", extra: 1},
		{name: "warning", diagnostic: "interrupted dump"},
		{name: "unrelated_command", diagnostic: "warning", allowDiagnostics: true, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			padding := MaxFrame - len(androidTestListeners) + tc.extra
			script := `printf '%s%` + strconv.Itoa(padding) + `s' "$1" ''; printf '%s' "$2" >&2`
			cmd := exec.CommandContext(ctx, "/bin/sh", "-c", script, "fixture", androidTestListeners, tc.diagnostic)
			got, err := captureNetworkCommand(cmd, !tc.allowDiagnostics)
			if tc.want {
				if err != nil || len(got) != MaxFrame || strings.TrimRight(string(got), " ") != androidTestListeners {
					t.Fatal("lost complete listener scan", err)
				}
			} else if err != errNetworkState || got != nil {
				t.Fatal("released incomplete listener scan")
			}
		})
	}
}

func TestAndroidInspectRequiresExplicitPublicationPolicy(t *testing.T) {
	p, q := androidFixture()
	raw, err := json.Marshal([]androidContainer{androidTestContainer(q, p)})
	if err != nil {
		t.Fatal(err)
	}
	// Mutate the wire reply before decoding. Marshaling a typed bool would
	// restore an omitted false and discard ambiguous keys.
	const policy = `"PublishAllPorts":false`
	const host = `"HostConfig":{`
	base := strings.Replace(string(raw), host, `"Other":{},"HostConfig":{"Other":{"PublishAllPorts":true},`, 1)
	if strings.Count(base, policy) != 1 || strings.Count(base, host) != 1 {
		t.Fatal("unexpected inspect fixture")
	}
	// Include trailing whitespace in the raw limit before JSON decoding.
	exact := base + strings.Repeat(" ", MaxFrame-len(base))
	for name, reply := range map[string]string{
		"explicit-false":   base,
		"exact-limit":      exact,
		"over-limit":       exact + " ",
		"missing":          strings.Replace(base, policy, `"Unused":false`, 1),
		"null":             strings.Replace(base, policy, `"PublishAllPorts":null`, 1),
		"string":           strings.Replace(base, policy, `"PublishAllPorts":"false"`, 1),
		"number":           strings.Replace(base, policy, `"PublishAllPorts":0`, 1),
		"true":             strings.Replace(base, policy, `"PublishAllPorts":true`, 1),
		"duplicate":        strings.Replace(base, policy, policy+","+policy, 1),
		"masked":           strings.Replace(base, policy, `"PublishAllPorts":true,`+policy, 1),
		"alias":            strings.Replace(base, policy, `"publishAllPorts":false`, 1),
		"extra-alias":      strings.Replace(base, policy, `"publishallports":true,`+policy, 1),
		"host-alias":       strings.Replace(base, host, `"hostConfig":{`, 1),
		"host-duplicate":   strings.Replace(base, host, `"HostConfig":{},`+host, 1),
		"host-extra-alias": strings.Replace(base, host, `"hostconfig":{},`+host, 1),
	} {
		t.Run(name, func(t *testing.T) {
			if !json.Valid([]byte(reply)) {
				t.Fatal("malformed fixture")
			}
			b := &linuxAndroidBackend{run: func(_ context.Context, binary string, args ...string) ([]byte, error) {
				if binary != "/usr/bin/docker" || strings.Join(args, " ") != "inspect --type container "+p.Container {
					t.Fatalf("unexpected command %s %v", binary, args)
				}
				return []byte(reply), nil
			}}
			_, err := b.container(t.Context(), p, q)
			if name == "explicit-false" || name == "exact-limit" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err != errAndroid {
				t.Fatalf("expected refusal, got %v", err)
			}
		})
	}
}

func TestAndroidLinuxReadinessStages(t *testing.T) {
	p, q := androidFixture()
	c := androidTestContainer(q, p)
	var shot bytes.Buffer
	png.Encode(&shot, image.NewRGBA(image.Rect(0, 0, 720, 1280)))
	for _, fail := range []string{"", "container", "storage", "storage_identity", "storage_verifier_missing", "android", "binder", "adb", "adb_server", "adb_error", "display"} {
		t.Run(fail, func(t *testing.T) {
			b := &linuxAndroidBackend{storage: func([]byte) error { return nil }, read: func(path string) ([]byte, error) {
				if strings.HasPrefix(path, "/proc/42/") {
					return []byte("1 0 0:1 / / rw - overlay overlay rw,upperdir=/data/runtime/docker/overlay2/a/diff,workdir=/data/runtime/docker/overlay2/a/work\n2 1 8:16 /android /data rw - ext4 /dev/vdb rw\n"), nil
				}
				if fail == "storage" {
					return []byte("bad"), nil
				}
				return []byte(androidTestMounts), nil
			}, screen: func(context.Context) ([]byte, error) { return shot.Bytes(), nil }}
			if fail == "storage_identity" {
				b.storage = func([]byte) error { return errAndroid }
			}
			if fail == "storage_verifier_missing" {
				b.storage = nil
			}
			b.run = func(_ context.Context, binary string, args ...string) ([]byte, error) {
				if strings.HasPrefix(fail, "adb_") && binary == "/usr/bin/adb" {
					t.Fatal("ADB invoked without a complete listener scan")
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
					if fail == "adb_error" {
						return []byte(androidTestListeners), errNetworkState
					}
					if fail == "adb" {
						return []byte("LISTEN 0 128 0.0.0.0:5555 0.0.0.0:*"), nil
					}
					if fail == "adb_server" {
						return []byte("LISTEN 0 128 127.0.0.1:5555 0.0.0.0:*"), nil
					}
					return []byte(androidTestListeners), nil
				case strings.Contains(cmd, "wm size"):
					if fail == "display" {
						return []byte("bad"), nil
					}
					return []byte("Physical size: 720x1280"), nil
				}
				t.Fatal(binary, args)
				return nil, errAndroid
			}
			r, e := b.Observe(context.Background(), p, q)
			if e != nil {
				t.Fatal(e)
			}
			want := fail
			if strings.HasPrefix(want, "storage_") {
				want = "storage"
			}
			if strings.HasPrefix(want, "adb_") {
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
	if androidStorage(c, []byte(androidTestMounts), p, func([]byte) error { return nil }) != nil {
		t.Fatal("valid storage")
	}
	for _, extra := range []string{"4 1 8:32 / /extra rw - ext4 /dev/vdc rw\n", "4 1 0:5 / /data/runtime/docker/netns/abcdef123456 rw - nsfs nsfs rw\n", "4 1 8:32 / /data/runtime/docker/overlay2/a/diff ro - ext4 /dev/vdc ro\n", "4 1 0:5 / /data/runtime/docker/overlay2/x/merged rw - overlay overlay rw\n", "4 1 0:5 / /data/android rw - tmpfs tmpfs rw\n", "4 1 8:0 /else /data/android ro - ext4 /dev/vda ro\n", "4 1 0:5 / /data/runtime/containerd/x rw - tmpfs tmpfs rw\n"} {
		if androidStorage(c, []byte(androidTestMounts+extra), p, func([]byte) error { return nil }) == nil {
			t.Fatal("accepted extra mount", extra)
		}
	}
	c.Mounts[0].Source = "/data/android/../escape"
	if androidStorage(c, []byte(androidTestMounts), p, func([]byte) error { return nil }) == nil {
		t.Fatal("path escape")
	}
	c = androidTestContainer(q, p)
	c.GraphDriver.Data["UpperDir"] = "/tmp/upper"
	if androidStorage(c, []byte(androidTestMounts), p, func([]byte) error { return nil }) == nil {
		t.Fatal("uncovered overlay")
	}
	c = androidTestContainer(q, p)
	for _, socket := range []string{"0.0.0.0:5555", "[::]:5555", "*:5037"} {
		if androidLoopback(c, []byte("LISTEN 0 128 127.0.0.1:5555 *:*\nLISTEN 0 128 "+socket+" *:*")) {
			t.Fatal("wildcard ADB")
		}
	}
}

func TestAndroidMountRootWhitespace(t *testing.T) {
	p, _ := androidFixture()
	extra := "4 1 8:0 /other\u00a0/sub /data/android ro - ext4 /dev/vda ro\n"
	if androidMountCoverage([]byte(androidTestMounts+extra), p) == nil {
		t.Fatal("unobserved bind over Android data")
	}
}

func TestAndroidContainerMountCoverage(t *testing.T) {
	p, q := androidFixture()
	c := androidTestContainer(q, p)
	base := "1 0 0:1 / / rw - overlay overlay rw,upperdir=" + c.GraphDriver.Data["UpperDir"] + ",workdir=" + c.GraphDriver.Data["WorkDir"] + "\n2 1 8:16 /android /data rw - ext4 /dev/vdb rw\n"
	if androidContainerMounts([]byte(androidTestMounts), []byte(base), c, p) != nil {
		t.Fatal("valid mounts")
	}
	for _, extra := range []string{"3 1 8:0 /other\u00a0/sub /data/hidden ro - ext4 /dev/vda ro\n", "3 1 8:0 /secret /secret rw - ext4 /dev/vda rw\n", "3 1 0:2 / /data/hidden rw - tmpfs tmpfs rw\n", "3 1 8:16 /wrong /etc/hosts rw - ext4 /dev/vdb rw\n"} {
		if androidContainerMounts([]byte(androidTestMounts), []byte(base+extra), c, p) == nil {
			t.Fatal("uncovered container mount")
		}
	}
	if androidContainerMounts([]byte(androidTestMounts), []byte(strings.Replace(base, "upperdir=/data", "upperdir=/foreign", 1)), c, p) == nil {
		t.Fatal("foreign overlay")
	}
}

func TestAndroidDockerNetworkNamespaceIsExplicitlyVolatile(t *testing.T) {
	p, _ := androidFixture()
	if androidMountCoverage([]byte(androidTestMounts+"4 1 0:5 net:[123] /run/docker/netns/abcdef123456 rw - nsfs nsfs rw\n"), p) != nil {
		t.Fatal("fixed Docker network namespace refused")
	}
}

func TestAndroidStorageAliasRequiresIndependentIdentity(t *testing.T) {
	p, q := androidFixture()
	c := androidTestContainer(q, p)
	// Kernel root-alias form captured from the failed guest startup, with virtio
	// block identities. The test verifier models independent fstat/Rdev evidence.
	raw := []byte("18 0 254:0 / / rw,relatime - ext4 /dev/root rw\n30 18 254:16 / /data rw,relatime - ext4 /dev/vdb rw\n")
	called := false
	verified := func(got []byte) error {
		called = true
		if !bytes.Equal(got, raw) {
			return errAndroid
		}
		return nil
	}
	if androidStorage(c, raw, p, verified) != nil || !called {
		t.Fatal("verified kernel alias refused")
	}
	if androidStorage(c, raw, p, nil) == nil {
		t.Fatal("missing identity verifier accepted")
	}
	if androidStorage(c, raw, p, func([]byte) error { return errAndroid }) == nil {
		t.Fatal("wrong block identity accepted")
	}
	for _, bad := range []string{strings.Replace(string(raw), "ext4", "xfs", 1), strings.Replace(string(raw), " / / ", " /foreign / ", 1), string(raw) + "40 18 254:32 / /foreign rw - ext4 /dev/vdc rw\n"} {
		if androidStorage(c, []byte(bad), p, func([]byte) error { return nil }) == nil {
			t.Fatal("foreign mount accepted")
		}
	}
}

func TestAndroidFixedKernelPseudoMounts(t *testing.T) {
	p, _ := androidFixture()
	for fs, target := range map[string]string{"securityfs": "/sys/kernel/security", "selinuxfs": "/sys/fs/selinux", "hugetlbfs": "/dev/hugepages", "debugfs": "/sys/kernel/debug", "fusectl": "/sys/fs/fuse/connections", "pstore": "/sys/fs/pstore", "bpf": "/sys/fs/bpf", "autofs": "/proc/sys/fs/binfmt_misc"} {
		t.Run(fs, func(t *testing.T) {
			source := fs
			if fs == "autofs" {
				source = "systemd-1"
			}
			extra := "40 18 0:33 / " + target + " rw - " + fs + " " + source + " rw\n"
			if androidMountCoverage([]byte(androidTestMounts+extra), p) != nil {
				t.Fatal("fixed pseudo mount refused")
			}
			for _, bad := range []string{strings.Replace(extra, target, "/arbitrary", 1), strings.Replace(extra, " / ", " /subtree ", 1), strings.Replace(extra, " "+source+" rw\n", " /dev/vdc rw\n", 1)} {
				if androidMountCoverage([]byte(androidTestMounts+bad), p) == nil {
					t.Fatal("foreign pseudo mount accepted")
				}
			}
		})
	}
}

//go:embed testdata/android-captured-mountinfo.txt
var androidCapturedMountInfo []byte

func TestAndroidCapturedGuestMountCoverage(t *testing.T) {
	p, q := androidFixture()
	raw := androidCapturedMountInfo
	c := androidTestContainer(q, p)
	called := false
	// Device-node verification is exercised independently by androidruntime's
	// Linux tests. This fixture checks coverage of the actual guest mount table.
	verify := func(got []byte) error {
		called = true
		if !bytes.Equal(got, raw) {
			return errAndroid
		}
		return nil
	}
	if androidStorage(c, raw, p, verify) != nil || !called {
		t.Fatal("captured guest mounts refused")
	}
	if androidStorage(c, raw, p, func([]byte) error { return errAndroid }) == nil {
		t.Fatal("unverified captured device identity accepted")
	}
	for _, foreign := range []string{
		string(raw) + "50 21 254:32 / /extra rw - ext4 /dev/vdc rw\n",
		strings.Replace(string(raw), "/sys/fs/bpf rw,", "/foreign rw,", 1),
		strings.Replace(string(raw), "- bpf bpf rw,", "- bpf foreign rw,", 1),
	} {
		if androidStorage(c, []byte(foreign), p, func([]byte) error { return nil }) == nil {
			t.Fatal("foreign writable mount accepted")
		}
	}
}

func TestAndroidReadinessFixedPrivilegedSecurityOptions(t *testing.T) {
	p, q := androidFixture()
	c := androidTestContainer(q, p)
	verify := func([]byte) error { return nil }
	for _, options := range [][]string{nil, {"label=disable"}} {
		c.HostConfig.SecurityOpt = options
		if androidStorage(c, []byte(androidTestMounts), p, verify) != nil {
			t.Fatal("fixed security profile refused")
		}
	}
	for _, options := range [][]string{{"label=disable", "label=disable"}, {"label=disable", "seccomp=unconfined"}, {"apparmor=unconfined"}, {"label=type:foreign"}} {
		c.HostConfig.SecurityOpt = options
		if androidStorage(c, []byte(androidTestMounts), p, verify) == nil {
			t.Fatal("foreign security profile accepted")
		}
	}
	c.HostConfig.SecurityOpt = []string{"label=disable"}
	c.HostConfig.Privileged = false
	if androidStorage(c, []byte(androidTestMounts), p, verify) == nil {
		t.Fatal("different privilege profile accepted")
	}
}

func TestAndroidADBExposureRefusesNonLoopback(t *testing.T) {
	p, q := androidFixture()
	good := "LISTEN 0 4096 127.0.0.1:5555 0.0.0.0:*\nLISTEN 0 4096 127.0.0.1:5037 0.0.0.0:*\nLISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:*\nLISTEN 0 4096 [::]:8080 [::]:*"
	if !androidLoopback(androidTestContainer(q, p), []byte(good)) {
		t.Fatal("loopback-only ADB refused")
	}
	for name, socket := range map[string]string{
		"ipv4-wildcard-device": "0.0.0.0:5555", "ipv6-wildcard-device": "[::]:5555", "ipv6-loopback-device": "[::1]:5555",
		"any-device": "*:5555", "mapped-device": "[::ffff:127.0.0.1]:5555", "scoped-device": "127.0.0.1%eth0:5555",
		"other-loopback-device": "127.0.0.2:5555", "guest-address-device": "172.17.0.1:5555",
		"ipv4-wildcard-server": "0.0.0.0:5037", "ipv6-wildcard-server": "[::]:5037", "any-server": "*:5037",
		"unparseable": "garbage", "missing-port": "127.0.0.1:",
	} {
		t.Run(name, func(t *testing.T) {
			if androidLoopback(androidTestContainer(q, p), []byte(good+"\nLISTEN 0 4096 "+socket+" *:*")) {
				t.Fatal("non-loopback ADB listener accepted", socket)
			}
		})
	}
	for name, mutate := range map[string]func(*androidContainer){
		"host-network":    func(c *androidContainer) { c.HostConfig.NetworkMode = "host" },
		"publish-all":     func(c *androidContainer) { c.HostConfig.PublishAllPorts = true },
		"wildcard-config": func(c *androidContainer) { c.HostConfig.PortBindings["5555/tcp"][0].HostIP = "" },
		"ipv4-any-config": func(c *androidContainer) { c.HostConfig.PortBindings["5555/tcp"][0].HostIP = "0.0.0.0" },
		"ipv6-config":     func(c *androidContainer) { c.HostConfig.PortBindings["5555/tcp"][0].HostIP = "::" },
		"dual-stack-config": func(c *androidContainer) {
			c.HostConfig.PortBindings["5555/tcp"] = append(c.HostConfig.PortBindings["5555/tcp"], androidruntime.PortBinding{HostIP: "::", HostPort: "5555"})
		},
		"other-host-port": func(c *androidContainer) { c.HostConfig.PortBindings["5555/tcp"][0].HostPort = "15555" },
		"extra-config-port": func(c *androidContainer) {
			c.HostConfig.PortBindings["8080/tcp"] = []androidruntime.PortBinding{{HostIP: "127.0.0.1", HostPort: "8080"}}
		},
		"extra-udp-port": func(c *androidContainer) {
			c.HostConfig.PortBindings["5555/udp"] = []androidruntime.PortBinding{{HostIP: "127.0.0.1", HostPort: "5555"}}
		},
		"live-ipv6": func(c *androidContainer) {
			c.NetworkSettings.Ports["5555/tcp"] = append(c.NetworkSettings.Ports["5555/tcp"], androidruntime.PortBinding{HostIP: "::", HostPort: "5555"})
		},
		"live-wildcard": func(c *androidContainer) { c.NetworkSettings.Ports["5555/tcp"][0].HostIP = "0.0.0.0" },
		"live-extra-port": func(c *androidContainer) {
			c.NetworkSettings.Ports["9000/tcp"] = []androidruntime.PortBinding{{HostIP: "127.0.0.1", HostPort: "9000"}}
		},
		"live-missing": func(c *androidContainer) { c.NetworkSettings.Ports = nil },
	} {
		t.Run(name, func(t *testing.T) {
			c := androidTestContainer(q, p)
			mutate(&c)
			if androidLoopback(c, []byte(good)) {
				t.Fatal("foreign ADB publication accepted")
			}
		})
	}
	c := androidTestContainer(q, p)
	c.NetworkSettings.Ports["8080/tcp"] = nil
	if !androidLoopback(c, []byte(good)) {
		t.Fatal("image-exposed unpublished port refused")
	}
}

func TestAndroidReadinessRefusesExtraContainerStorage(t *testing.T) {
	p, q := androidFixture()
	verify := func([]byte) error { return nil }
	for name, mutate := range map[string]func(*androidContainer){
		"bind":         func(c *androidContainer) { c.HostConfig.Binds = []string{"/srv:/srv"} },
		"tmpfs":        func(c *androidContainer) { c.HostConfig.Tmpfs = map[string]string{"/data/local/tmp": ""} },
		"volumes-from": func(c *androidContainer) { c.HostConfig.VolumesFrom = []string{"other"} },
		"wrong-target": func(c *androidContainer) { c.Mounts[0].Destination = "/data/media" },
		"volume": func(c *androidContainer) {
			c.Mounts = append(c.Mounts, c.Mounts[0])
			c.Mounts[1].Type, c.Mounts[1].Source, c.Mounts[1].Destination = "volume", "/var/lib/docker/volumes/x/_data", "/cache"
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := androidTestContainer(q, p)
			mutate(&c)
			if androidStorage(c, []byte(androidTestMounts), p, verify) == nil {
				t.Fatal("container storage outside snapshot set accepted")
			}
		})
	}
}
