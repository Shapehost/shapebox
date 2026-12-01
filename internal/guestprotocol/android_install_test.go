package guestprotocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	fs "github.com/ccycv/agents-cloud/internal/guestfilestream"

	"github.com/ccycv/agents-cloud/internal/androidops"
)

func apkFixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, e := os.ReadFile(filepath.Join("..", "androidops", "testdata", "apk", name))
	if e != nil {
		t.Fatal(e)
	}
	return raw
}

// An APK with native libraries but no x86_64 build never reaches the package
// manager; an x86_64 or ABI-neutral APK does, from the start of the file.
func TestInstallSealedAPKRefusesBeforePackageManager(t *testing.T) {
	for _, c := range []struct {
		file    string
		install bool
		abis    []string
	}{
		{"arm-only.apk", false, []string{"arm64-v8a", "armeabi-v7a"}},
		{"arm-only-deflated.apk", false, []string{"arm64-v8a", "armeabi-v7a"}},
		{"arm64-only.apk", false, []string{"arm64-v8a"}},
		{"x86-only.apk", false, []string{"x86"}},
		{"unknown-abi.apk", false, []string{androidops.OtherABI}},
		{"nested-x86_64.apk", false, []string{androidops.OtherABI}},
		{"arm-with-x86_64-asset.apk", false, []string{"arm64-v8a"}},
		{"x86_64.apk", true, []string{"x86_64"}},
		{"fat.apk", true, []string{"arm64-v8a", "armeabi-v7a", "x86", "x86_64"}},
		{"neutral.apk", true, nil},
		{"lib-dir-without-libraries.apk", true, nil},
	} {
		t.Run(c.file, func(t *testing.T) {
			raw := apkFixture(t, c.file)
			apk := bytes.NewReader(raw)
			if _, e := apk.Seek(int64(len(raw)/2), io.SeekStart); e != nil {
				t.Fatal(e)
			}
			calls := 0
			info, e := installSealedAPK(apk, int64(len(raw)), func(name string) error {
				calls++
				if name != "org.example.abi" {
					t.Fatalf("install called for %q", name)
				}
				if position, _ := apk.Seek(0, io.SeekCurrent); position != 0 {
					t.Fatalf("install reads from offset %d", position)
				}
				return nil
			})
			if e != nil || info.Package != "org.example.abi" || !slices.Equal(info.NativeABIs, c.abis) || info.Installable() != c.install {
				t.Fatalf("got %+v %v", info, e)
			}
			if want := map[bool]int{true: 1, false: 0}[c.install]; calls != want {
				t.Fatalf("package manager reached %d times, want %d", calls, want)
			}
		})
	}
}

func TestInstallSealedAPKErrorsInstallNothing(t *testing.T) {
	failed := errors.New("package manager failed")
	raw := apkFixture(t, "x86_64.apk")
	info, e := installSealedAPK(bytes.NewReader(raw), int64(len(raw)), func(string) error { return failed })
	if !errors.Is(e, failed) || info.Package != "" || info.NativeABIs != nil {
		t.Fatalf("install failure: %+v %v", info, e)
	}
	for name, raw := range map[string][]byte{"truncated": raw[:len(raw)-10], "not an archive": []byte("not an APK at all, just bytes")} {
		info, e = installSealedAPK(bytes.NewReader(raw), int64(len(raw)), func(string) error {
			t.Fatalf("%s reached the package manager", name)
			return nil
		})
		if e == nil || info.Package != "" {
			t.Fatalf("%s: %+v %v", name, info, e)
		}
	}
	// The managed text input method is never a tenant install, and the
	// reserved package is refused before the ABI decision is reported.
	raw = apkFixture(t, "reserved-package-arm.apk")
	info, e = installSealedAPK(bytes.NewReader(raw), int64(len(raw)), func(string) error {
		t.Fatal("reserved package reached the package manager")
		return nil
	})
	if e == nil || info.Package != "" || info.NativeABIs != nil {
		t.Fatalf("reserved package: %+v %v", info, e)
	}
}

func installRequestFixture(t *testing.T) (androidops.Request, androidops.Binding) {
	t.Helper()
	b := androidops.Binding{Version: 2, GuestBootID: "11111111-2222-3333-4444-555555555555", AgentEpoch: strings.Repeat("b", 32), ProfileSHA256: strings.Repeat("c", 64), ContainerID: strings.Repeat("d", 64), ContainerEpoch: strings.Repeat("e", 64)}
	now := time.Now().UTC()
	c := fs.Command{Version: fs.Version, Runtime: fs.Runtime{GuestBootID: b.GuestBootID, AgentEpoch: strings.Repeat("f", 32), ProjectID: strings.Repeat("a", 32), MachineID: strings.Repeat("b", 32), AssignmentID: strings.Repeat("c", 32), StartOperationID: strings.Repeat("d", 32), StartCommandSHA256: strings.Repeat("e", 64), NodeID: "node-1", NodeGenerationSHA256: strings.Repeat("f", 64), MachineGeneration: 1, AssignmentEpoch: 1}, TransferID: strings.Repeat("1", 32), Action: fs.ActionPut, Name: "app.apk", Size: 3, ContentSHA256: strings.Repeat("2", 64), IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	h, e := c.SHA256()
	if e != nil {
		t.Fatal(e)
	}
	d := fs.Descriptor{Version: fs.Version, TransferID: c.TransferID, CommandSHA256: h, Size: c.Size, ContentSHA256: c.ContentSHA256}
	dh, e := d.SHA256()
	if e != nil {
		t.Fatal(e)
	}
	q := androidops.Request{Version: 1, DeviceID: c.MachineID, Action: "install", Binding: &b, Upload: &androidops.Upload{Command: c, Descriptor: d, Receipt: fs.Receipt{Version: fs.Version, TransferID: c.TransferID, CommandSHA256: h, DescriptorSHA256: dh, State: "committed", CompletedAt: now}}}
	if !q.Valid() {
		t.Fatal("install request fixture invalid")
	}
	return q, b
}

// The guest's install result for each fixture is the typed result the node,
// the result recorder and the control plane accept: a refusal with the APK's
// ABIs and no installed hash, or the verified install.
func TestInstallOutcomeIsAValidTypedResult(t *testing.T) {
	q, b := installRequestFixture(t)
	op := strings.Repeat("9", 32)
	for _, c := range []struct {
		file    string
		refused bool
	}{{"arm-only.apk", true}, {"unknown-abi.apk", true}, {"x86_64.apk", false}, {"neutral.apk", false}} {
		raw := apkFixture(t, c.file)
		info, e := installSealedAPK(bytes.NewReader(raw), int64(len(raw)), func(string) error { return nil })
		if e != nil {
			t.Fatal(e)
		}
		info.Package = "org.example.app"
		result := androidops.Result{Version: 1, OperationID: op, DeviceID: q.DeviceID, Action: "install", Binding: b}
		installOutcome(&result, info, q.Upload.Descriptor.ContentSHA256)
		encoded, _ := json.Marshal(result)
		decoded, e := androidops.DecodeResult(encoded, q, op)
		if e != nil {
			t.Fatalf("%s: result %s rejected", c.file, encoded)
		}
		refusal := androidops.RefusalOf(decoded)
		if (refusal != nil) != c.refused || decoded.Package != "org.example.app" {
			t.Fatalf("%s: %+v", c.file, decoded)
		}
		if c.refused && (decoded.InstalledSHA256 != "" || !slices.Equal(decoded.APKNativeABIs, info.NativeABIs)) {
			t.Fatalf("%s: refusal %+v", c.file, decoded)
		}
		if !c.refused && (decoded.InstalledSHA256 != q.Upload.Descriptor.ContentSHA256 || decoded.Refusal != "" || decoded.APKNativeABIs != nil) {
			t.Fatalf("%s: install %+v", c.file, decoded)
		}
	}
}
