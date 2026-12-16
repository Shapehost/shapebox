//go:build linux

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestInspectionLoaderDoesNotRequireArtifactFiles(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned protected namespace required")
	}
	dir, e := os.MkdirTemp("/run", "shapebox-inspection-test-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	p := Profile{Version: 1, Workspace: dir, UID: 61001, GID: 61001}
	for i, a := range []*Artifact{&p.Firecracker, &p.Jailer, &p.Kernel, &p.RootFS, &p.DataDisk} {
		a.Path = filepath.Join(dir, []string{"fc", "jailer", "kernel", "root", "data"}[i])
		a.SHA256 = profileHash(Profile{})
	}
	data, e := json.Marshal(p)
	if e != nil {
		t.Fatal(e)
	}
	file := filepath.Join(dir, "profile.json")
	if e = os.WriteFile(file, data, 0600); e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256(data)
	pin := hex.EncodeToString(sum[:])
	if got, err := LoadPinnedProfileForInspection(file, pin); err != nil || got.Workspace != dir {
		t.Fatal("matching pin", err)
	}
	if _, err := LoadPinnedProfileForInspection(file, ""); err == nil {
		t.Fatal("missing pin accepted")
	}
	if e = os.WriteFile(file, append(data, '\n'), 0600); e != nil {
		t.Fatal(e)
	}
	if got, err := LoadPinnedProfileForInspection(file, pin); err == nil || got.Workspace != "" {
		t.Fatal("changed bytes returned inspection metadata", err)
	}
	loaded, e := LoadProfileForInspection(file)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = Lookup(context.Background(), loaded, testID); !errors.Is(e, ErrNotFound) {
		t.Fatal(e)
	}
	if _, e = LoadProfile(file); e == nil {
		t.Fatal("inspection profile incorrectly authorized execution")
	}
	if e = os.Chmod(dir, 0755); e != nil {
		t.Fatal(e)
	}
	if _, e = LoadProfileForInspection(file); e == nil {
		t.Fatal("nonprivate workspace accepted")
	}
}
