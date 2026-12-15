package nodeclient

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"testing"
	"time"
)

func TestHeartbeatSpacingBreakdown(t *testing.T) {
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	defer slog.SetDefault(old)

	post := time.Now()
	h := heartbeatTiming{post: post, ack: post.Add(40 * time.Millisecond), end: post.Add(98300 * time.Millisecond)}
	start := h.end.Add(1100 * time.Millisecond)
	next := start.Add(20615 * time.Millisecond)
	heartbeatTiming{}.logSpacing(start, next)
	fast := heartbeatTiming{post: post, ack: post.Add(time.Millisecond), end: post.Add(time.Second)}
	fast.logSpacing(post.Add(30*time.Second), post.Add(time.Minute-time.Nanosecond))
	if logs.Len() != 0 {
		t.Fatalf("unexpected spacing log: %s", logs.Bytes())
	}
	h.logSpacing(start, next)
	var got map[string]any
	if err := json.Unmarshal(logs.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]any{
		"msg": "heartbeat_spacing", "spacing_us": float64(120015000),
		"previous_post_us": float64(40000), "previous_after_ack_us": float64(98260000),
		"between_attempts_us": float64(1100000), "before_post_us": float64(20615000),
	} {
		if got[key] != want {
			t.Errorf("%s = %v, want %v", key, got[key], want)
		}
		delete(got, key)
	}
	delete(got, "level")
	delete(got, "time")
	if len(got) != 0 {
		t.Fatalf("unexpected log attributes: %v", got)
	}
}

func TestHeartbeatSpacingBreaksOnClosedClient(t *testing.T) {
	c := Client{lastHeartbeat: heartbeatTiming{post: time.Now()}}
	if err := c.Heartbeat(t.Context()); err == nil || c.lastHeartbeat != (heartbeatTiming{}) {
		t.Fatalf("failed attempt retained timing: %+v, err=%v", c.lastHeartbeat, err)
	}
}
