package main

import (
	"bufio"
	"context"
	"strings"
	"testing"
)

func TestCrashRecoveryOnlyAcceptsExactPendingSequenceWindow(t *testing.T) {
	for _, tc := range []struct {
		value any
		want  bool
	}{{float64(4), true}, {float64(5), true}, {float64(3), false}, {float64(6), false}, {4.5, false}, {"4", false}, {nil, false}} {
		if recoverySequence(tc.value, 4) != tc.want {
			t.Fatal("unsafe recovery sequence")
		}
	}
	if recoverySequence(float64(0), 0) {
		t.Fatal("zero pending accepted")
	}
}
func TestCrashSignalIsExactAndContextBounded(t *testing.T) {
	waitSignal(context.Background(), bufio.NewScanner(strings.NewReader("gateway-restarted\n")), "gateway-restarted")
	for _, signal := range []string{"wrong\n", ""} {
		func() {
			defer func() {
				if recover() == nil {
					t.Fatal("unexpected signal accepted")
				}
			}()
			waitSignal(context.Background(), bufio.NewScanner(strings.NewReader(signal)), "gateway-restarted")
		}()
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("canceled wait accepted")
			}
		}()
		waitSignal(ctx, bufio.NewScanner(strings.NewReader("")), "gateway-restarted")
	}()
}

func TestCrashModesRemainExclusiveAndPreserveLegacyDefault(t *testing.T) {
	for _, tc := range []struct {
		cfg     config
		want    string
		invalid bool
	}{{config{}, "", false}, {config{GatewayCrash: true}, "gateway", false}, {config{NodeCrash: true}, "node", false}, {config{GatewayCrash: true, NodeCrash: true}, "", true}} {
		mode, e := crashMode(tc.cfg)
		if mode != tc.want || (e != nil) != tc.invalid {
			t.Fatal("crash mode selection", mode, e)
		}
	}
}
func TestNodeRestartSignalCannotBeSubstitutedForGateway(t *testing.T) {
	waitSignal(context.Background(), bufio.NewScanner(strings.NewReader("node-restarted\n")), "node-restarted")
	defer func() {
		if recover() == nil {
			t.Fatal("gateway signal accepted for node crash")
		}
	}()
	waitSignal(context.Background(), bufio.NewScanner(strings.NewReader("gateway-restarted\n")), "node-restarted")
}
