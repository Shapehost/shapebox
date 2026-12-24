package serviceinstall

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Simulate the request and event separately. A failed write can change the
// request while the event still describes the old state.
func TestUpgradeFreezerControl(t *testing.T) {
	for _, tc := range []struct {
		name, writes string
		inventoried  bool
	}{
		{"success", "10", true},
		{"delayed events", "10", true},
		{"existing request", "", false},
		{"inherited freeze", "", false},
		{"already frozen", "", false},
		{"initial read failed", "", false},
		{"initial ownership lost", "", false},
		{"cancel in initial read", "", false},
		{"freeze rejected", "1", false},
		{"ambiguous freeze pending", "10", false},
		{"ambiguous freeze complete", "10", false},
		{"ambiguous freeze ownership lost", "1", false},
		{"cancel in write", "10", false},
		{"cancel while waiting", "10", false},
		{"cancel during ownership check", "1", false},
		{"freeze timed out", "10", false},
		{"ownership lost while waiting", "1", false},
		{"transient ownership loss while waiting", "1", false},
		{"transient state read failure", "1", false},
		{"request disappears and returns while waiting", "1", false},
		{"inventory failed", "10", true},
		{"canceled in inventory", "10", true},
		{"DATA lost in inventory", "1", true},
		{"ownership lost in inventory", "1", true},
		{"request lost in inventory", "1", true},
		{"owner read failed", "1", true},
		{"thaw rejected", "10", true},
		{"ambiguous thaw", "10", true},
		{"thaw read failed", "10", true},
		{"ownership lost after thaw", "10", true},
		{"request replaced after thaw", "10", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			limit := time.Second
			if tc.name == "freeze timed out" {
				limit = 50 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(t.Context(), limit)
			defer cancel()
			fault := errors.New("fixture failure")
			request := tc.name == "existing request" || tc.name == "already frozen"
			frozen := tc.name == "inherited freeze" || tc.name == "already frozen"
			owned := tc.name != "initial ownership lost"
			intact := true
			var writes string
			var inventory, cleanupVerified, transientLoss bool
			var freezePolls, thawPolls int
			c := upgradeFreezerControl{}
			c.verify = func(step context.Context) error {
				if tc.name == "cancel during ownership check" && writes == "1" && ctx.Err() == nil {
					cancel()
					return step.Err()
				}
				// Fail once after reading a pending request. All subsequent
				// ownership checks would pass, including during cleanup.
				if tc.name == "transient ownership loss while waiting" && freezePolls > 0 && !transientLoss {
					transientLoss = true
					return fault
				}
				if !owned {
					return fault
				}
				// The deadline can pass before the context timer signals Done.
				// Recognize expiry exactly when the freezer stops waiting.
				if upgradeReviewExpired(ctx) && !upgradeReviewExpired(step) {
					deadline, ok := step.Deadline()
					if !ok || !deadline.After(time.Now()) || time.Until(deadline) > 30*time.Second {
						t.Fatal("cleanup needs an independent bounded deadline")
					}
					cleanupVerified = true
				}
				return nil
			}
			c.state = func() (bool, bool, error) {
				switch writes {
				case "":
					switch tc.name {
					case "initial read failed":
						return false, false, fault
					case "cancel in initial read":
						cancel()
					}
				case "1":
					freezePolls++
					switch tc.name {
					case "delayed events":
						frozen = freezePolls > 1
					case "cancel while waiting":
						cancel()
					case "ownership lost while waiting":
						owned = false
					case "transient state read failure":
						// Return matching bits with the error to isolate the
						// failed read from a contradictory request.
						if freezePolls == 2 {
							transientLoss = true
							frozen = true
							return request, frozen, fault
						}
					case "request disappears and returns while waiting":
						// The second poll observes the request cleared. A
						// subsequent read would see a new pending request.
						if freezePolls == 2 {
							transientLoss = true
							return false, false, nil
						}
					case "owner read failed":
						if inventory {
							return false, false, fault
						}
					}
				case "10":
					thawPolls++
					switch tc.name {
					case "delayed events":
						frozen = thawPolls == 1
					case "thaw read failed":
						return false, false, fault
					case "request replaced after thaw":
						request = true
					}
				}
				return request, frozen, nil
			}
			c.write = func(freeze bool) error {
				if !owned || !intact {
					t.Fatal("write without ownership")
				}
				if freeze {
					if writes != "" || request || frozen || ctx.Err() != nil {
						t.Fatal("unexpected freeze")
					}
					writes += "1"
					if tc.name == "freeze rejected" {
						return fault
					}
					request = true
					switch tc.name {
					case "ambiguous freeze pending":
						return fault
					case "ambiguous freeze complete":
						frozen = true
						return fault
					case "ambiguous freeze ownership lost":
						owned = false
						return fault
					case "cancel in write":
						cancel()
					case "delayed events", "cancel while waiting", "ownership lost while waiting", "freeze timed out",
						"transient ownership loss while waiting", "transient state read failure", "request disappears and returns while waiting":
					default:
						frozen = true
					}
				} else {
					if writes != "1" || !request {
						t.Fatal("unexpected thaw")
					}
					switch tc.name {
					case "freeze timed out", "cancel in write", "cancel while waiting", "canceled in inventory":
						if !cleanupVerified {
							t.Fatal("cleanup did not verify ownership independently before thaw")
						}
					}
					writes += "0"
					if tc.name == "thaw rejected" {
						return fault
					}
					request = false
					frozen = tc.name == "delayed events"
					if tc.name == "ambiguous thaw" {
						return fault
					}
					if tc.name == "ownership lost after thaw" {
						owned = false
					}
				}
				return nil
			}
			w := c.window()
			w.inventory = func(step context.Context) error {
				if inventory || !request || !frozen || !owned || step.Err() != nil {
					t.Fatal("inventory outside owned frozen interval")
				}
				inventory = true
				switch tc.name {
				case "inventory failed":
					return fault
				case "canceled in inventory":
					cancel()
				case "DATA lost in inventory":
					intact = false
				case "ownership lost in inventory":
					owned = false
				case "request lost in inventory":
					request = false
				}
				return nil
			}
			err := w.inspect(ctx, func() bool { return intact })
			success := tc.name == "success" || tc.name == "delayed events"
			if success && (err != nil || request || frozen) || !success && !errors.Is(err, ErrRecoveryRequired) || writes != tc.writes || inventory != tc.inventoried {
				t.Fatalf("writes=%q inventory=%t request=%t frozen=%t err=%v", writes, inventory, request, frozen, err)
			}
			switch tc.name {
			case "transient ownership loss while waiting", "transient state read failure", "request disappears and returns while waiting":
				if !transientLoss || !request || !owned || ctx.Err() != nil {
					t.Fatal("expected a transient loss followed by an apparently owned request")
				}
				if w.owner(ctx) == nil || w.thaw(ctx) == nil || writes != "1" {
					t.Fatal("a later observation restored thaw authority")
				}
			}
			if tc.name == "cancel during ownership check" {
				// A fresh context would now pass verification. The interrupted
				// check already ended this attempt's authority to thaw.
				if ctx.Err() != context.Canceled || !request || !frozen ||
					w.owner(t.Context()) == nil || w.thaw(t.Context()) == nil || writes != "1" {
					t.Fatal("interrupted ownership check must leave the request for recovery")
				}
			}
			if tc.name == "delayed events" && (freezePolls < 2 || thawPolls < 2) {
				t.Fatal("returned before event transition")
			}
			if deadline, _ := ctx.Deadline(); tc.name == "freeze timed out" && time.Now().Before(deadline) {
				t.Fatal("did not wait through the freeze deadline")
			}
			if success && w.freeze(ctx) == nil {
				t.Fatal("reused a completed attempt")
			}
		})
	}
}
