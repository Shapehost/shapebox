//go:build linux

package guestprotocol

import (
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
