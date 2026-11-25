package serviceinstall

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/hoststack"
)

func sanctionStack() hoststack.Stack {
	return hoststack.Stack{Version: 1, Architecture: "amd64", HostIDSHA256: strings.Repeat("a", 64), Kernel: "6.8.0 #1", CPUFingerprintSHA256: strings.Repeat("b", 64), FirecrackerSHA256: strings.Repeat("c", 64), JailerSHA256: strings.Repeat("d", 64)}
}

func TestHostStackSanctionRules(t *testing.T) {
	path := filepath.Join(t.TempDir(), hoststack.BaselineFileName)
	uid, gid := os.Getuid(), os.Getgid()
	current := sanctionStack()
	var observeErr, drainErr error
	drains, writes := 0, 0
	run := func() (HostStackSanction, error) {
		t.Helper()
		return sanctionHostStack(context.Background(), path, uid, time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC),
			func(context.Context) (hoststack.Stack, error) { return current, observeErr },
			func(context.Context) error { drains++; return drainErr },
			func(p string, b hoststack.Baseline) error { writes++; return hoststack.WriteBaseline(p, b, uid, gid) })
	}
	baseline := func() *hoststack.Baseline {
		t.Helper()
		b, e := hoststack.ReadBaseline(path, uid)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}

	// First arming records the observed stack without a drain.
	r, e := run()
	if e != nil || r.Status != sanctionArmed || drains != 0 || writes != 1 || r.StackSHA256 != current.SHA256() || r.PreviousStackSHA256 != "" || len(r.ChangedFields) != 0 {
		t.Fatal("arm", r, e, drains, writes)
	}
	if b := baseline(); b == nil || b.StackSHA256 != current.SHA256() || !b.SanctionedAt.Equal(r.SanctionedAt) {
		t.Fatal("armed baseline", b)
	}
	// Confirming an unchanged stack writes nothing.
	if r, e = run(); e != nil || r.Status != sanctionUnchanged || drains != 0 || writes != 1 || r.PreviousStackSHA256 != current.SHA256() {
		t.Fatal("unchanged", r, e)
	}
	// A changed stack is re-qualified only after the installer's drain
	// check; a refusal leaves the old baseline in place.
	old := current
	current.Kernel = "6.9.0 #2"
	drainErr = ErrUpgradeCheckpointDependency
	if r, e = run(); !errors.Is(e, ErrUpgradeCheckpointDependency) || drains != 1 || writes != 1 || !slices.Equal(r.ChangedFields, []string{hoststack.FieldKernel}) {
		t.Fatal("undrained re-qualification", r, e)
	}
	if b := baseline(); b.StackSHA256 != old.SHA256() {
		t.Fatal("refused re-qualification replaced the baseline")
	}
	drainErr = nil
	if r, e = run(); e != nil || r.Status != sanctionReplaced || drains != 2 || writes != 2 || r.PreviousStackSHA256 != old.SHA256() || r.StackSHA256 != current.SHA256() {
		t.Fatal("drained re-qualification", r, e)
	}
	if b := baseline(); b.StackSHA256 != current.SHA256() {
		t.Fatal("baseline not replaced")
	}
	// An unreadable baseline is never "no baseline": it needs the drain.
	if e = os.Chmod(path, 0644); e != nil {
		t.Fatal(e)
	}
	drainErr = ErrUpgradeRuntimeNotDrained
	if _, e = run(); !errors.Is(e, ErrUpgradeRuntimeNotDrained) || drains != 3 || writes != 2 {
		t.Fatal("unsafe baseline replaced without drain", e)
	}
	drainErr = nil
	if r, e = run(); e != nil || r.Status != sanctionReplaced || r.PreviousStackSHA256 != "" || drains != 4 || writes != 3 {
		t.Fatal("unsafe baseline replacement", r, e)
	}
	if info, _ := os.Lstat(path); info.Mode().Perm() != hoststack.BaselineMode {
		t.Fatal("replacement mode", info.Mode())
	}
	// A failed or invalid observation writes nothing.
	observeErr = errors.New("pinned Firecracker verification failed")
	if _, e = run(); e == nil || writes != 3 || drains != 4 {
		t.Fatal("unobserved stack sanctioned", e)
	}
	observeErr = nil
	current.Version = 0
	if _, e = run(); e == nil || writes != 3 {
		t.Fatal("invalid stack sanctioned", e)
	}
}

func TestDecideSanction(t *testing.T) {
	s := sanctionStack()
	b, _ := hoststack.NewBaseline(s, time.Now())
	other := s
	other.FirecrackerSHA256 = strings.Repeat("e", 64)
	for name, c := range map[string]struct {
		existing *hoststack.Baseline
		err      error
		current  hoststack.Stack
		status   string
		fields   []string
	}{
		"none":       {nil, nil, s, sanctionArmed, []string{}},
		"same":       {&b, nil, s, sanctionUnchanged, []string{}},
		"changed":    {&b, nil, other, sanctionReplaced, []string{hoststack.FieldFirecracker}},
		"unreadable": {nil, errors.New("unsafe"), s, sanctionReplaced, []string{}},
	} {
		status, fields := decideSanction(c.existing, c.err, c.current)
		if status != c.status || !slices.Equal(fields, c.fields) {
			t.Fatal(name, status, fields)
		}
	}
}
