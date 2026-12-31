//go:build linux && integration && ins01vm

package main

import (
	"encoding/hex"
	"os"
	"testing"

	"github.com/shapehost/shapebox/internal/serviceinstall"
)

// Only the extra ins01cycle test binary registers the approval flag.
var ins01CycleApproval string

func ins01VMEnrollment(t *testing.T, pin, generation string) serviceinstall.INS01VMEnrollment {
	t.Helper()
	fingerprint, ferr := hex.DecodeString(os.Getenv("SHAPEBOX_INS01_CERTIFICATE_SHA256"))
	leaf, lerr := hex.DecodeString(os.Getenv("SHAPEBOX_INS01_CERTIFICATE_DER"))
	if len(pin) != 64 || ferr != nil || len(fingerprint) != 32 || lerr != nil || len(leaf) == 0 {
		t.Fatal("missing or inconsistent independent pins")
	}
	return serviceinstall.INS01VMEnrollment{
		Node: os.Getenv("SHAPEBOX_INS01_ENROLLED_NODE"), Generation: generation,
		Fingerprint: [32]byte(fingerprint), LeafDER: leaf,
		CycleApproval: ins01CycleApproval,
	}
}

// Keep the original test binary's narrowly scoped same-image dispatch.
func TestINS01VMSignedPair(t *testing.T) {
	ctx, p, path, agent, generation := ins01VMServicePins(t)
	pin := os.Getenv("SHAPEBOX_INS01_PAIR_SHA256")
	enrollment := ins01VMEnrollment(t, pin, generation)
	if step, err := serviceinstall.CheckINS01VMHelper(ctx, p, agent, generation); err != nil || step != "" {
		t.Fatalf("before comparison failed at %s", step)
	}
	wrong := "0" + pin[1:]
	if wrong == pin {
		wrong = "1" + pin[1:]
	}
	if step, err := serviceinstall.CheckINS01VMSignedPair(ctx, p, path, wrong, enrollment); step != "pair-pin" || err != serviceinstall.ErrRecoveryRequired || ctx.Err() != nil {
		t.Fatalf("changed pair digest refused at %s", step)
	}
	if step, err := serviceinstall.CheckINS01VMSignedPair(ctx, p, path, pin, enrollment); err != nil || step != "" {
		t.Fatalf("signed pair comparison failed at %s", step)
	}
	if step, err := serviceinstall.CheckINS01VMHelper(ctx, p, agent, generation); err != nil || step != "" {
		t.Fatalf("after comparison failed at %s", step)
	}
}

// This invocation has a separate opt-in because it briefly locks DATA.
func TestINS01VMGenesisLease(t *testing.T) {
	ctx, p, path, agent, generation := ins01VMServicePins(t)
	pin := os.Getenv("SHAPEBOX_INS01_PAIR_SHA256")
	complete := os.Getenv("SHAPEBOX_INS01_COMPLETION_SHA256")
	if os.Getenv("SHAPEBOX_INS01_VM_GENESIS") != "disposable-empty-history-v1" || len(complete) != 64 {
		t.Fatal("requires independent completion pin and disposable genesis opt-in")
	}
	enrollment := ins01VMEnrollment(t, pin, generation)
	wrong := "0" + complete[1:]
	if wrong == complete {
		wrong = "1" + complete[1:]
	}
	if step := serviceinstall.CheckINS01VMGenesis(ctx, p, path, pin, wrong, enrollment); step != "genesis-receipt" || ctx.Err() != nil {
		t.Fatalf("changed completion refused at %s", step)
	}
	if step, err := serviceinstall.CheckINS01VMHelper(ctx, p, agent, generation); err != nil || step != "" {
		t.Fatalf("before observation failed at %s", step)
	}
	if ins01CycleApproval != "" {
		for _, invalid := range []string{"", ins01CycleApproval + ",extra"} {
			changed := enrollment
			changed.CycleApproval = invalid
			if step := serviceinstall.CheckINS01VMGenesis(ctx, p, path, pin, complete, changed); step != "cycle-approval" || ctx.Err() != nil {
				t.Fatalf("changed cycle approval refused at %s", step)
			}
		}
	}
	if step := serviceinstall.CheckINS01VMGenesis(ctx, p, path, pin, complete, enrollment); step != "" {
		t.Fatalf("genesis observation failed at %s", step)
	}
	if step, err := serviceinstall.CheckINS01VMHelper(ctx, p, agent, generation); err != nil || step != "" {
		t.Fatalf("after observation failed at %s", step)
	}
}
