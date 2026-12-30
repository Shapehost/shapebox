//go:build linux && integration && ins01vm

package main

import (
	"os"
	"testing"

	"github.com/shapehost/shapebox/internal/serviceinstall"
)

// Keep the original test binary's narrowly scoped same-image dispatch.
func TestINS01VMSignedPair(t *testing.T) {
	ctx, p, path, agent, generation := ins01VMServicePins(t)
	pin := os.Getenv("SHAPEBOX_INS01_PAIR_SHA256")
	if len(pin) != 64 {
		t.Fatal("missing or inconsistent independent pins")
	}
	if step, err := serviceinstall.CheckINS01VMHelper(ctx, p, agent, generation); err != nil || step != "" {
		t.Fatalf("before comparison failed at %s", step)
	}
	wrong := "0" + pin[1:]
	if wrong == pin {
		wrong = "1" + pin[1:]
	}
	if step, err := serviceinstall.CheckINS01VMSignedPair(ctx, p, path, wrong); step != "pair-pin" || err != serviceinstall.ErrRecoveryRequired || ctx.Err() != nil {
		t.Fatalf("changed pair digest refused at %s", step)
	}
	if step, err := serviceinstall.CheckINS01VMSignedPair(ctx, p, path, pin); err != nil || step != "" {
		t.Fatalf("signed pair comparison failed at %s", step)
	}
	if step, err := serviceinstall.CheckINS01VMHelper(ctx, p, agent, generation); err != nil || step != "" {
		t.Fatalf("after comparison failed at %s", step)
	}
}
