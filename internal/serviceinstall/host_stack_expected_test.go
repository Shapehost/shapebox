package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hoststack"
)

func TestHostStackExpectedInputs(t *testing.T) {
	for _, pin := range []string{"", strings.Repeat("a", 63), strings.Repeat("A", 64), strings.Repeat("x", 64)} {
		if _, err := SanctionHostStackExpected(context.Background(), Plan{}, sanctionArmed, pin); err == nil || err.Error() != "invalid host stack sanction expectation" {
			t.Fatal("invalid arm pin reached installation", err)
		}
		if _, err := DisarmHostStackExpected(Plan{}, pin); err == nil || err.Error() != "invalid host stack disarm expectation" {
			t.Fatal("invalid disarm pin reached installation", err)
		}
	}
	for _, action := range []string{"", sanctionReplaced, sanctionDisarmed, sanctionUnbaselined} {
		if _, err := SanctionHostStackExpected(context.Background(), Plan{}, action, sanctionStack().SHA256()); err == nil || err.Error() != "invalid host stack sanction expectation" {
			t.Fatal("unsupported action reached installation", action, err)
		}
	}
}

func TestHostStackExpectedSanction(t *testing.T) {
	path := filepath.Join(t.TempDir(), hoststack.BaselineFileName)
	uid, gid := os.Getuid(), os.Getgid()
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	current := sanctionStack()
	pin := current.SHA256()
	drains, writes := 0, 0
	var duringDrain func()
	run := func(action, stack string) (HostStackSanction, error) {
		return sanctionHostStack(context.Background(), path, uid, now, &sanctionExpectation{action, stack},
			func(context.Context) (hoststack.Stack, error) { return current, nil },
			func(context.Context) error {
				drains++
				if duringDrain != nil {
					duringDrain()
				}
				return nil
			},
			func(path string, b hoststack.Baseline) error {
				writes++
				return hoststack.WriteBaseline(path, b, uid, gid)
			})
	}
	refuse := func(action, stack string) {
		t.Helper()
		d, w := drains, writes
		if _, err := run(action, stack); err == nil || drains != d || writes != w {
			t.Fatal("expectation mismatch reached drain or write", action, err, drains, writes)
		}
	}
	refuse(sanctionUnchanged, pin)
	refuse(sanctionArmed, strings.Repeat("e", 64))
	duringDrain = func() {
		if err := os.WriteFile(path, []byte("unexpected"), 0400); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := run(sanctionArmed, pin); err == nil || drains != 1 || writes != 0 {
		t.Fatal("arm replaced baseline that appeared during drain", err, drains, writes)
	}
	refuse(sanctionArmed, pin)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	duringDrain = nil
	if r, err := run(sanctionArmed, pin); err != nil || r.Status != sanctionArmed || drains != 2 || writes != 1 {
		t.Fatal("arm", r, err, drains, writes)
	}
	refuse(sanctionArmed, pin)
	refuse(sanctionUnchanged, strings.Repeat("e", 64))
	if r, err := run(sanctionUnchanged, pin); err != nil || r.Status != sanctionUnchanged || drains != 2 || writes != 1 {
		t.Fatal("confirm", r, err, drains, writes)
	}
	current.Kernel += " changed"
	refuse(sanctionUnchanged, pin)
	refuse(sanctionUnchanged, current.SHA256())
	refuse(sanctionArmed, current.SHA256())
}

func TestHostStackExpectedDisarm(t *testing.T) {
	path := filepath.Join(t.TempDir(), hoststack.BaselineFileName)
	uid, gid := os.Getuid(), os.Getgid()
	b, err := hoststack.NewBaseline(sanctionStack(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	refuse := func(pin string) {
		t.Helper()
		if _, err := disarmHostStack(path, uid, pin, func(string) (bool, error) {
			t.Fatal("unexpected removal")
			return false, nil
		}); err == nil {
			t.Fatal("disarm unexpectedly succeeded")
		}
	}
	refuse(b.StackSHA256)
	if err := hoststack.WriteBaseline(path, b, uid, gid); err != nil {
		t.Fatal(err)
	}
	refuse(strings.Repeat("e", 64))
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	refuse(b.StackSHA256)
	if err := os.Chmod(path, hoststack.BaselineMode); err != nil {
		t.Fatal(err)
	}
	if _, err := disarmHostStack(path, uid, b.StackSHA256, func(string) (bool, error) { return false, nil }); err == nil {
		t.Fatal("baseline disappeared but disarm reported success")
	}
	r, err := disarmHostStack(path, uid, b.StackSHA256, hoststack.RemoveBaseline)
	if err != nil || r.Status != sanctionDisarmed || r.PreviousStackSHA256 != b.StackSHA256 {
		t.Fatal("disarm", r, err)
	}
	refuse(b.StackSHA256)
}
