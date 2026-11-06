//go:build linux

package guestprotocol

import (
	"context"
	"errors"
	"testing"
)

func TestClockValidationNeverSetsInvalidTime(t *testing.T) {
	cases := []*ClockRequest{nil, {}, {UnixSeconds: 1577836799}, {UnixSeconds: 4102444800}, {UnixSeconds: 1700000000, Nanoseconds: -1}, {UnixSeconds: 1700000000, Nanoseconds: 1000000000}}
	for _, value := range cases {
		response := handleWithClock(context.Background(), Request{Version: 1, ID: "clock", Op: "clock_sync", Clock: value}, func(ClockRequest) error { t.Fatal("setter called for invalid timestamp"); return nil })
		if response.Error != "invalid_clock" || response.Clock != nil {
			t.Fatalf("unexpected response: %+v", response)
		}
	}
}
func TestClockBoundariesAndFailure(t *testing.T) {
	for _, value := range []ClockRequest{{UnixSeconds: 1577836800}, {UnixSeconds: 4102444799, Nanoseconds: 999999999}} {
		count := 0
		response := handleWithClock(context.Background(), Request{Version: 1, ID: "clock", Op: "clock_sync", Clock: &value}, func(got ClockRequest) error {
			count++
			if got != value {
				t.Fatal("timestamp changed")
			}
			return nil
		})
		if count != 1 || response.Error != "" || response.Clock == nil || *response.Clock != value {
			t.Fatalf("unexpected response: %+v", response)
		}
	}
	value := ClockRequest{UnixSeconds: 1700000000}
	request := Request{Version: 1, ID: "clock", Op: "clock_sync", Clock: &value}
	response := handleWithClock(context.Background(), request, func(ClockRequest) error { return errors.New("denied") })
	if response.Error != "clock_set_failed" || response.Clock != nil {
		t.Fatalf("unexpected failure: %+v", response)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	response = handleWithClock(ctx, request, func(ClockRequest) error { t.Fatal("setter called after cancellation"); return nil })
	if response.Error != "request_canceled" {
		t.Fatal(response)
	}
}
func TestClockRejectsMixedOperations(t *testing.T) {
	value := ClockRequest{UnixSeconds: 1700000000}
	for _, op := range []string{"ready", "exec", "clock_sync"} {
		response := handleWithClock(context.Background(), Request{Version: 1, ID: "mixed", Op: op, Clock: &value, Exec: &ExecRequest{}}, func(ClockRequest) error { t.Fatal("mixed operation changed time"); return nil })
		if response.Error != "invalid_request" {
			t.Fatal(response)
		}
	}
}
