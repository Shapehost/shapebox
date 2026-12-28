package serviceinstall

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestUpgradeFreezeWindow(t *testing.T) {
	const (
		prepared  = "check intent check"
		attempted = prepared + " freeze"
		inspected = attempted + " inventory"
		released  = inspected + " owner thaw"
		complete  = released + " drained revalidate"
	)
	for _, tc := range []struct {
		name, action, at, want string
		err                    error
	}{
		{"success", "", "", complete, nil},
		{"already canceled", "cancel", "start", "", ErrRecoveryRequired},
		{"existing freeze", "error", "check", "check", ErrRecoveryRequired},
		{"intent failure", "error", "intent", "check intent", ErrRecoveryRequired},
		{"cancel after intent", "cancel", "intent", "check intent", ErrRecoveryRequired},
		{"changed after intent", "error", "recheck", prepared, ErrRecoveryRequired},
		{"cancel before write", "cancel", "recheck", prepared, ErrRecoveryRequired},
		{"ambiguous write", "error", "freeze", attempted + " owner thaw", ErrRecoveryRequired},
		{"cancel during write", "cancel", "freeze", attempted + " owner thaw", ErrRecoveryRequired},
		{"panic during write", "panic", "freeze", attempted + " owner thaw", nil},
		{"inventory failure", "error", "inventory", released, ErrRecoveryRequired},
		{"cancel during inventory", "cancel", "inventory", released, ErrRecoveryRequired},
		{"panic during inventory", "panic", "inventory", released, nil},
		{"lost ownership", "error", "owner", inspected + " owner", ErrRecoveryRequired},
		{"cancel during ownership check", "cancel", "owner", released, ErrRecoveryRequired},
		{"thaw failure", "error", "thaw", released, ErrRecoveryRequired},
		{"cancel during thaw", "cancel", "thaw", released, ErrRecoveryRequired},
		{"drain failure", "error", "drained", released + " drained", ErrRecoveryRequired},
		{"checkpoint", "refuse", "drained", released + " drained", ErrUpgradeCheckpointDependency},
		{"runtime", "refuse", "drained", released + " drained", ErrUpgradeRuntimeNotDrained},
		{"cancel after drain", "cancel", "drained", released + " drained", ErrRecoveryRequired},
		{"revalidation failure", "error", "revalidate", complete, ErrRecoveryRequired},
		{"cancel after revalidation", "cancel", "revalidate", complete, ErrRecoveryRequired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.at == "start" {
				cancel()
			}
			var calls []string
			failure := errors.New("fixture failure")
			step := func(name string) func(context.Context) error {
				return func(current context.Context) error {
					t.Helper()
					at := name
					if name == "check" && len(calls) > 0 {
						at = "recheck"
					}
					calls = append(calls, name)
					if current.Err() != nil {
						t.Fatalf("%s received canceled context", name)
					}
					cleanup := name == "owner" || name == "thaw"
					if (current.Value(upgradeThawOnly{}) == true) != cleanup {
						t.Fatalf("incorrect cleanup scope at %s", name)
					}
					if cleanup {
						deadline, ok := current.Deadline()
						if !ok || !deadline.After(time.Now()) {
							t.Fatalf("%s needs independent bounded cleanup", name)
						}
					}
					if at == tc.at {
						switch tc.action {
						case "error":
							return failure
						case "cancel":
							cancel()
						case "panic":
							panic(failure)
						case "refuse":
							return fmt.Errorf("drain: %w", tc.err)
						}
					}
					return nil
				}
			}
			w := upgradeFreezeWindow{
				check: step("check"), intent: step("intent"), freeze: step("freeze"), inventory: step("inventory"),
				owner: step("owner"), thaw: step("thaw"), drained: step("drained"), revalidate: step("revalidate"),
			}
			var got error
			var caught any
			func() {
				defer func() { caught = recover() }()
				got = w.runChecked(ctx, func() bool { return true })
			}()
			if (tc.action == "panic" && caught != failure) || (tc.action != "panic" && caught != nil) {
				t.Fatalf("unexpected panic result %v", caught)
			}
			if !errors.Is(got, tc.err) || strings.Join(calls, " ") != tc.want {
				t.Fatalf("got %v and %v, want %v and %q", got, calls, tc.err, tc.want)
			}
		})
	}
	for _, name := range []string{"check", "intent", "freeze", "inventory", "owner", "thaw", "drained", "revalidate"} {
		t.Run("missing "+name, func(t *testing.T) {
			unexpected := func(context.Context) error { t.Fatal("incomplete window started"); return nil }
			w := upgradeFreezeWindow{
				check: unexpected, intent: unexpected, freeze: unexpected, inventory: unexpected,
				owner: unexpected, thaw: unexpected, drained: unexpected, revalidate: unexpected,
			}
			fields := map[string]*func(context.Context) error{
				"check": &w.check, "intent": &w.intent, "freeze": &w.freeze, "inventory": &w.inventory,
				"owner": &w.owner, "thaw": &w.thaw, "drained": &w.drained, "revalidate": &w.revalidate,
			}
			*fields[name] = nil
			if err := w.runChecked(t.Context(), func() bool { return true }); !errors.Is(err, ErrRecoveryRequired) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestUpgradeUnissuedFreeze(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	unexpected := func(context.Context) error { t.Fatal("unissued request reached freezer or cleanup"); return nil }
	w := upgradeFreezeWindow{freeze: unexpected, inventory: unexpected, owner: unexpected, thaw: unexpected}
	if w.inspect(ctx, func() bool { cancel(); return true }) != ErrRecoveryRequired {
		t.Fatal("cancellation during the final pre-write lock check was ignored")
	}
}

func TestUpgradeThawLimit(t *testing.T) {
	for _, tc := range []struct {
		name      string
		remaining time.Duration
		calls     int
	}{
		{"partial", 20 * time.Second, 2}, {"spent", -time.Second, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			limit := time.Now().Add(tc.remaining)
			ctx, cancel := context.WithCancel(context.WithValue(t.Context(), upgradeThawLimit{}, limit))
			defer cancel()
			calls := 0
			cleanup := func(step context.Context) error {
				deadline, ok := step.Deadline()
				if !ok || !deadline.Equal(limit) || upgradeReviewExpired(step) || step.Value(upgradeThawOnly{}) != true {
					t.Fatal("cleanup exceeded supervision or inherited cancellation")
				}
				calls++
				return nil
			}
			w := upgradeFreezeWindow{
				freeze:    func(context.Context) error { cancel(); return ErrRecoveryRequired },
				inventory: func(context.Context) error { t.Fatal("continued after canceled freeze"); return nil },
				owner:     cleanup, thaw: cleanup,
			}
			if w.inspect(ctx, func() bool { return true }) != ErrRecoveryRequired || calls != tc.calls {
				t.Fatal("unexpected cleanup calls", calls)
			}
		})
	}
}
