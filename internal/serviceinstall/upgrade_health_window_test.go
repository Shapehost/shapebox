package serviceinstall

import (
	"context"
	"testing"
)

func TestUpgradeHealthWindow(t *testing.T) {
	for _, name := range []string{"stable", "new_anchor_message", "wrong_plan_hash", "cancel", "clock_reversed", "deadline", "late_row", "before_start", "no_anchor", "read_failure"} {
		t.Run(name, func(t *testing.T) {
			w, rows := healthJournalFixture()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			now := w.from
			r := nodeHealthReader{clock: func() (uint64, error) { return now, nil }, read: func(ctx context.Context, cursor string) ([]byte, error) {
				if cursor == "" {
					if name == "no_anchor" {
						return nil, nil
					}
					return encodeHealthJournal(t, rows[:1]), nil
				}
				if cursor != w.cursor {
					t.Fatal("wrong cursor")
				}
				switch name {
				case "new_anchor_message":
					rows[0]["MESSAGE"] = "another stop"
				case "cancel":
					cancel()
				case "read_failure":
					return encodeHealthJournal(t, rows), context.DeadlineExceeded
				}
				return encodeHealthJournal(t, rows), nil
			}}
			plan := hash([]byte("plan"))
			if name == "wrong_plan_hash" {
				plan = "bad"
			}
			b, err := r.capture(ctx, w.bootID, plan)
			if name == "wrong_plan_hash" || name == "no_anchor" {
				if err != ErrRecoveryRequired || b != (nodeHealthBaseline{}) {
					t.Fatal("bad baseline", err)
				}
				return
			}
			if err != nil || b.from != now || b.plan != plan {
				t.Fatal("capture", err)
			}
			now = w.until
			switch name {
			case "deadline":
				now = w.from + nodeHealthLimit
			case "clock_reversed":
				now--
			case "late_row":
				rows[3]["__MONOTONIC_TIMESTAMP"] = "62000001"
			case "before_start":
				w.started = w.from - 1
			}
			end, err := r.check(ctx, b, w)
			if name == "stable" {
				if err != nil || end != now {
					t.Fatal("valid journal", err)
				}
			} else if err != ErrRecoveryRequired || end != 0 {
				t.Fatal("unexpected observation", end, err)
			}
		})
	}
}

// A clock callback may reuse the storage from the preceding journal read.
// Capture must own the anchor and the complete window before sampling time.
func TestUpgradeHealthWindowOwnsJournal(t *testing.T) {
	w, rows := healthJournalFixture()
	var borrowed []byte
	now := w.from
	r := nodeHealthReader{
		read: func(_ context.Context, cursor string) ([]byte, error) {
			if cursor == "" {
				borrowed = encodeHealthJournal(t, rows[:1])
			} else {
				borrowed = encodeHealthJournal(t, rows)
			}
			return borrowed, nil
		},
		clock: func() (uint64, error) { clear(borrowed); return now, nil },
	}
	b, err := r.capture(t.Context(), w.bootID, hash([]byte("plan")))
	if err != nil || b.digest != anchorDigest(encodeHealthJournal(t, rows[:1])) {
		t.Fatal("lost anchor", err)
	}
	now = w.until
	if end, err := r.check(t.Context(), b, w); err != nil || end != now {
		t.Fatal("lost journal", err)
	}
}
