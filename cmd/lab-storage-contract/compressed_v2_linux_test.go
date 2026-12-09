//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestCompressedOwnedPlanIsDeterministicAndDisjoint(t *testing.T) {
	run := strings.Repeat("a", 32)
	a, err := compressedOwnedPlan(context.Background(), run)
	if err != nil {
		t.Fatal(err)
	}
	b, err := compressedOwnedPlan(context.Background(), run)
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Publications) != 3 || len(a.OwnedKeys) != 8 || strings.Join(a.OwnedKeys, "\n") != strings.Join(b.OwnedKeys, "\n") {
		t.Fatal("unstable bounded plan", len(a.OwnedKeys))
	}
	seen := map[string]bool{}
	for _, key := range a.OwnedKeys {
		if seen[key] {
			t.Fatal("duplicate")
		}
		seen[key] = true
		if !strings.HasPrefix(key, "projects/lab-contract-v2-positive/") && !strings.HasPrefix(key, "projects/lab-contract-v2-negative/") {
			t.Fatal("foreign key")
		}
	}
	if a.Publications[0].Source != a.Publications[1].Source || a.Publications[2].Source.ProjectID == a.Publications[0].Source.ProjectID {
		t.Fatal("source/keyspace isolation")
	}
	if a.Publications[0].Source.Root.Bytes != 16<<20 || a.Publications[0].Source.Data.Bytes != 8<<20 {
		t.Fatal("logical sizes changed")
	}
	for _, p := range a.Publications {
		if !seen[compressedManifestKey(p)] || len(p.ManifestSHA256) != 64 {
			t.Fatal("unpinned plan")
		}
	}
}

type neverBackend struct{ calls int }

func (b *neverBackend) PutIfAbsent(context.Context, string, io.Reader, int64) error {
	b.calls++
	return nil
}
func (b *neverBackend) Open(context.Context, string) (io.ReadCloser, error) {
	b.calls++
	return nil, snapshotpublication.ErrNotFound
}
func TestCompressedPlannedBackendRejectsUnknownKeysBeforeIO(t *testing.T) {
	b := &neverBackend{}
	p := plannedCompressedBackend{Backend: b, allowed: map[string]bool{"owned": true}}
	if err := p.PutIfAbsent(context.Background(), "foreign", bytes.NewReader([]byte{1}), 1); err == nil {
		t.Fatal("foreign write")
	}
	if _, err := p.Open(context.Background(), "foreign"); err == nil {
		t.Fatal("foreign read")
	}
	if b.calls != 0 {
		t.Fatal("foreign I/O")
	}
	if err := p.PutIfAbsent(context.Background(), "owned", bytes.NewReader([]byte{1}), 1); err != nil {
		t.Fatal(err)
	}
	if b.calls != 1 {
		t.Fatal(b.calls)
	}
}

func compressedPrivateTestDirectory(t *testing.T) string {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("protected record tests require Linux root")
	}
	dir := t.TempDir()
	fd, _, err := openParent(filepath.Join(dir, "record.json"))
	if err != nil {
		t.Skip("protected record tests require TMPDIR under root-owned non-writable ancestors")
	}
	unix.Close(fd)
	return dir
}

func TestCompressedProtectedRecordReplayAndFailClosed(t *testing.T) {
	dir := compressedPrivateTestDirectory(t)
	ctx := context.Background()
	path := filepath.Join(dir, "record.json")
	initial, err := loadCompressedRecord(ctx, path, true)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("record permissions", err)
	}
	for _, create := range []bool{false, true} {
		got, err := loadCompressedRecord(ctx, path, create)
		if err != nil || !reflect.DeepEqual(initial, got) {
			t.Fatal("durable exact replay", err)
		}
	}
	if _, err := loadRecord(path, false); err == nil {
		t.Fatal("v1 accepted v2 record")
	}
	legacy := filepath.Join(dir, "legacy.json")
	if _, err := loadRecord(legacy, true); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCompressedRecord(ctx, legacy, false); err == nil {
		t.Fatal("v2 accepted v1 record")
	}
	for _, kind := range []string{"altered-key", "partial", "symlink", "hardlink", "public-mode"} {
		t.Run(kind, func(t *testing.T) {
			target := filepath.Join(dir, kind+".json")
			switch kind {
			case "altered-key":
				altered := initial
				altered.OwnedKeys = append([]string(nil), initial.OwnedKeys...)
				altered.OwnedKeys[0] = "projects/foreign/chunks/raw/" + strings.Repeat("f", 64)
				content, _ := json.Marshal(altered)
				if err := os.WriteFile(target, append(content, '\n'), 0600); err != nil {
					t.Fatal(err)
				}
			case "partial":
				if err := os.WriteFile(target, []byte(`{"version":2,`), 0600); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Symlink(path, target); err != nil {
					t.Fatal(err)
				}
			case "hardlink":
				if err := os.Link(path, target); err != nil {
					t.Fatal(err)
				}
				defer os.Remove(target)
			case "public-mode":
				if err := os.WriteFile(target, raw, 0644); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(target, 0644); err != nil {
					t.Fatal(err)
				}
			}
			before, err := os.ReadFile(target)
			if err != nil {
				t.Fatal(err)
			}
			for _, create := range []bool{false, true} {
				if _, err := loadCompressedRecord(ctx, target, create); err == nil {
					t.Fatal("unsafe record adopted", kind, create)
				}
			}
			after, err := os.ReadFile(target)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("rejected record evidence changed", kind, err)
			}
		})
	}
	if _, err := loadCompressedRecord(ctx, path, false); err != nil {
		t.Fatal("original record damaged", err)
	}
}
