package guestprotocol

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"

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
