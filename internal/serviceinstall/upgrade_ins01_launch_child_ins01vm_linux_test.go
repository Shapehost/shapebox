//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"bytes"
	"context"
	"testing"
	"time"
)

func TestINS01Instruction(t *testing.T) {
	r := ins01TestLaunchRequest(t)
	r.enrolled.LeafDER = []byte("fixture")
	digest := hash([]byte("test digest"))
	v := ins01Instruction{
		Domain: ins01InstallerDomain, Pair: ins01LaunchPair, Completion: r.completion, Reviewed: digest, Trust: digest,
		Enrollment: r.enrolled, Inventory: bytes.Repeat([]byte{1}, 32), Issuer: bytes.Repeat([]byte{2}, 32),
		Plan: "{}", Observation: "{}", Review: "{}", Issuance: "{}", Forward: time.Now().UTC().Add(time.Minute),
		Approval: upgradeProjectionApproval{DocumentSHA256: digest, Release: upgradeReleasePin{ins01LaunchTarget, ins01R2, digest}},
	}
	if !v.bounded() {
		t.Fatal("valid bounds refused")
	}
	if _, err := v.authority(); err == nil {
		t.Fatal("metadata granted authority to an invalid unsigned proposal")
	}
	for name, mutate := range map[string]func(*ins01Instruction){
		"pair":      func(x *ins01Instruction) { x.Pair = digest },
		"domain":    func(x *ins01Instruction) { x.Domain = ins01LaunchDomain },
		"reused":    func(x *ins01Instruction) { x.Inventory = x.Issuer },
		"target":    func(x *ins01Instruction) { x.Approval.Release.Version = ins01R1 },
		"expired":   func(x *ins01Instruction) { x.Forward = time.Now().UTC().Add(-time.Second) },
		"extension": func(x *ins01Instruction) { x.Forward = time.Now().UTC().Add(6 * time.Minute) },
		"writer":    func(x *ins01Instruction) { x.Approval.Acknowledgements.NoAutomaticRollback = true },
		"operator":  func(x *ins01Instruction) { x.Enrollment.CycleApproval = "inspect-v1" },
		"issuer":    func(x *ins01Instruction) { x.Issuance = "" },
		"trust":     func(x *ins01Instruction) { x.Trust = "" },
	} {
		t.Run(name, func(t *testing.T) {
			bad := v
			mutate(&bad)
			if bad.bounded() {
				t.Fatal("accepted incorrect bounds")
			}
		})
	}
	if root, err := openINS01LaunchRoots(context.Background(), Plan{}); err == nil || root.state.data != nil {
		t.Fatal("acquired arbitrary installation")
	}
}
