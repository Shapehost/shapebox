//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01fleet && ins01report && !ins01rollback && !ins01interrupt

package main

import (
	"encoding/base64"
	"encoding/hex"
	"testing"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestINS01PeerReportBound(t *testing.T) {
	pin, _, samples := ins01QualificationFixture(t)
	r := pin.reg
	pub := base64.RawURLEncoding.EncodeToString(r.Certificate[:])
	pin.head = machines.UpgradeIssuerHead{InstallSHA256: ins01Digest([]byte("install")), Sequence: 1, CanonicalBytes: 100,
		HeadSHA256: ins01Digest([]byte("entry")), PublicKey: pub, KeyID: executiongrant.KeyIDFor(pub)}
	first := samples[2]
	o := machines.UpgradeReportObservation{
		Node: r.Node, Generation: r.Generation, FirstSequence: r.Sequence,
		Fingerprint: hex.EncodeToString(r.Certificate[:]), Head: pin.head,
		Report: upgradegrant.Terminal{Plan: r.Pending.Plan, Authorization: r.Pending.Authorization,
			Receipt: ins01Digest([]byte("receipt")), Outcome: "completed"},
	}
	if !ins01ReportBound(o, pin, first) || ins01ReportBound(o, pin, samples[0]) || ins01ReportChallenges != 6+ins01RetireChallenges {
		t.Fatal("report must be bound to the first qualified target")
	}
	other := ins01Digest([]byte("different"))
	for name, change := range map[string]func(*machines.UpgradeReportObservation){
		"node":        func(v *machines.UpgradeReportObservation) { v.Node = other[:32] },
		"fingerprint": func(v *machines.UpgradeReportObservation) { v.Fingerprint = other },
		"generation":  func(v *machines.UpgradeReportObservation) { v.Generation = other },
		"head":        func(v *machines.UpgradeReportObservation) { v.Head.HeadSHA256 = other },
		"plan":        func(v *machines.UpgradeReportObservation) { v.Report.Plan = other },
		"grant":       func(v *machines.UpgradeReportObservation) { v.Report.Authorization = other },
		"heartbeat":   func(v *machines.UpgradeReportObservation) { v.FirstSequence++ },
	} {
		bad := o
		change(&bad)
		if ins01ReportBound(bad, pin, first) {
			t.Fatal("accepted", name)
		}
	}
}
