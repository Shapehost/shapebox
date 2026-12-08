package main

import (
	"github.com/shapehost/shapebox/internal/hostruntime"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStrictDecodeRefusesDuplicateUnknownAndTrailing(t *testing.T) {
	for _, raw := range []string{`{"node_id":"a","node_id":"b"}`, `{"unknown":true}`, `{} {}`, `{"challenge":{"id":"a","id":"b"}}`} {
		var out expected
		if decode([]byte(raw), &out) == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
}
func TestProtectedReadRefusesLinksModesAndOversize(t *testing.T) {
	home, e := os.UserHomeDir()
	if e != nil {
		t.Fatal(e)
	}
	path, e := os.MkdirTemp(home, ".provenance-observer-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(path)
	dir, e := directory(path, uint32(os.Geteuid()))
	if e != nil {
		t.Fatal(e)
	}
	defer dir.Close()
	file := filepath.Join(path, "capture")
	os.WriteFile(file, []byte(`{}`), 0600)
	if _, e := readAt(dir, "capture", uint32(os.Geteuid())); e != nil {
		t.Fatal(e)
	}
	os.Symlink(file, filepath.Join(path, "link"))
	if _, e := readAt(dir, "link", uint32(os.Geteuid())); e == nil {
		t.Fatal("symlink accepted")
	}
	os.Chmod(file, 0644)
	if _, e := readAt(dir, "capture", uint32(os.Geteuid())); e == nil {
		t.Fatal("public accepted")
	}
	os.Chmod(file, 0600)
	os.WriteFile(file, []byte(strings.Repeat("x", 65537)), 0600)
	if _, e := readAt(dir, "capture", uint32(os.Geteuid())); e == nil {
		t.Fatal("oversize accepted")
	}
	if _, e := readAt(dir, "missing", uint32(os.Geteuid())); e == nil {
		t.Fatal("missing historical capture accepted")
	}
}
func TestAcceptedBindingRefusesIndependentMismatch(t *testing.T) {
	// Tests only accepted metadata matching. Full observe additionally requires
	// production QualificationProvenance.Valid and actual root/lane identities.
	now := time.Now().UTC()
	p := hostruntime.QualificationProvenance{StartedAt: now.Add(-time.Minute), CompletedAt: now.Add(-time.Second), ReceiptSHA256: strings.Repeat("a", 64)}
	p.Receipt = hostruntime.Receipt{OperationID: strings.Repeat("b", 32), GenerationSHA256: strings.Repeat("c", 64), CompletedAt: p.CompletedAt}
	x := expected{NodeID: strings.Repeat("d", 32), Generation: p.Receipt.GenerationSHA256, Receipt: p.Receipt}
	x.Challenge = challenge{p.Receipt.OperationID, x.NodeID, 1, x.Generation, now.Add(-2 * time.Minute), now.Add(time.Minute)}
	x.Accepted = accepted{p.Receipt.OperationID, 1, x.Generation, p.ReceiptSHA256, now, now.Add(time.Minute), "linux_smoke_only", false}
	if !match(p, x, now) {
		t.Fatal("matching metadata refused")
	}
	for _, mutate := range []func(*expected){func(x *expected) { x.NodeID = strings.Repeat("e", 32) }, func(x *expected) { x.Challenge.ID = strings.Repeat("e", 32) }, func(x *expected) { x.Accepted.Epoch++ }, func(x *expected) { x.Accepted.Generation = strings.Repeat("e", 64) }, func(x *expected) { x.Accepted.ReceiptSHA256 = strings.Repeat("e", 64) }, func(x *expected) { x.Receipt.Success = true }, func(x *expected) { x.Accepted.ValidUntil = now }, func(x *expected) { x.Accepted.Ready = true }} {
		changed := x
		mutate(&changed)
		if match(p, changed, now) {
			t.Fatal("accepted changed binding")
		}
	}
	if p.Valid() {
		t.Fatal("metadata fixture must not be full acceptance")
	}
}
