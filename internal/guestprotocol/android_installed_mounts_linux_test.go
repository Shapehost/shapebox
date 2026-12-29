//go:build linux

package guestprotocol

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"fmt"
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
				return []byte(container), nil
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
	if e != nil || r.Stage != "android" || !queried || !verified || !inspected {
		t.Fatalf("got stage %s, error %v, guest verified %t, container read %t, boot queried %t", r.Stage, e, verified, inspected, queried)
	}
}
