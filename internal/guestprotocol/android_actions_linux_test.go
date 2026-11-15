//go:build linux

package guestprotocol

import (
	"context"
	"strings"
	"testing"
)

func TestAndroidPackageListBounds(t *testing.T) {
	got, err := parseAndroidPackages([]byte("package:org.example.second\npackage:org.example.first\n"))
	if err != nil || len(got) != 2 || got[0] != "org.example.first" {
		t.Fatal(got, err)
	}
	for _, bad := range []string{"package:--user", "package:org.example;id", "other:org.example.app", "package:org.example.app\npackage:org.example.app\n", strings.Repeat("package:org.example.app\n", 129)} {
		if _, err := parseAndroidPackages([]byte(bad)); err == nil {
			t.Fatal("invalid package list accepted")
		}
	}
}

func TestAndroidInstalledAPKProof(t *testing.T) {
	container := strings.Repeat("a", 64)
	digest := strings.Repeat("b", 64)
	pkg := "org.example.application"
	path := "/data/app/~~random/" + pkg + "-random/base.apk"
	for _, failure := range []string{"", "missing", "foreign-package", "split", "hash", "hash-path", "substitution"} {
		t.Run(failure, func(t *testing.T) {
			resolves := 0
			hashes := 0
			run := func(_ context.Context, binary string, args ...string) ([]byte, error) {
				if binary != "/usr/bin/docker" || len(args) < 4 || args[0] != "exec" || args[1] != container {
					t.Fatal(binary, args)
				}
				if args[2] == "/system/bin/pm" {
					resolves++
					if strings.Join(args[3:], " ") != "path --user 0 "+pkg {
						t.Fatal(args)
					}
					value := path
					switch failure {
					case "missing":
						return []byte(""), nil
					case "foreign-package":
						value = "/data/app/org.other.app-token/base.apk"
					case "split":
						return []byte("package:" + path + "\npackage:/data/app/split.apk\n"), nil
					case "substitution":
						if resolves > 1 {
							value = "/data/app/~~other/" + pkg + "-random/base.apk"
						}
					}
					return []byte("package:" + value + "\n"), nil
				}
				if args[2] != "/system/bin/toybox" || args[3] != "sha256sum" || len(args) != 5 || args[4] != path {
					t.Fatal(args)
				}
				hashes++
				sha := digest
				name := path
				if failure == "hash" {
					sha = strings.Repeat("c", 64)
				}
				if failure == "hash-path" {
					name = "/other"
				}
				return []byte(sha + "  " + name + "\n"), nil
			}
			e := verifyInstalledAndroidAPK(context.Background(), run, container, pkg, digest)
			if (e == nil) != (failure == "") {
				t.Fatal(failure, e)
			}
			if failure == "" && (resolves != 2 || hashes != 1) {
				t.Fatal("incomplete proof", resolves, hashes)
			}
		})
	}
}
