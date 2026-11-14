//go:build linux

package main

import (
	"bytes"
	"context"
	"github.com/ccycv/agents-cloud/internal/snapshotpublication"
	"io"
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
