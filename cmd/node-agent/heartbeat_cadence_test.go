package main

import (
	"testing"
	"time"
)

func TestAcceptedHeartbeatDelay(t *testing.T) {
	const interval = 30 * time.Second
	for _, tc := range []struct {
		name          string
		elapsed, want time.Duration
	}{
		{"instant", 0, interval},
		{"ordinary", 125 * time.Millisecond, interval - 125*time.Millisecond},
		{"slow qualification", 25 * time.Second, 5 * time.Second},
		{"near deadline", interval - time.Millisecond, time.Second},
		{"at deadline", interval, time.Second},
		{"multiple missed ticks", 3*interval + time.Second, time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := acceptedHeartbeatDelay(interval, tc.elapsed)
			if got != tc.want {
				t.Fatalf("after %v work, delay = %v, want %v", tc.elapsed, got, tc.want)
			}
		})
	}
}
