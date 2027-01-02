package machines

import (
	"encoding/base64"
	"math"
	"testing"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestUpgradeReportObservation(t *testing.T) {
	hash := func(s string) string { return upgradeHistoryHash([]byte(s)) }
	key := base64.RawURLEncoding.EncodeToString([]byte(hash("issuer")[:32]))
	o := UpgradeReportObservation{
		Node: hash("node")[:32], Fingerprint: hash("certificate"), Generation: hash("target"), FirstSequence: 7,
		Head: UpgradeIssuerHead{
			InstallSHA256: hash("install"), PublicKey: key, KeyID: executiongrant.KeyIDFor(key),
			HeadSHA256: hash("history"), Sequence: 1, CanonicalBytes: 1200,
		},
		Report: upgradegrant.Terminal{
			Authorization: hash("grant"), Plan: hash("plan"), Receipt: hash("receipt"), Outcome: "completed",
		},
	}
	if !o.Valid() || (UpgradeReportObservation{}).Valid() {
		t.Fatal("invalid observation boundary")
	}
	for name, change := range map[string]func(*UpgradeReportObservation){
		"node":              func(p *UpgradeReportObservation) { p.Node = "" },
		"fingerprint":       func(p *UpgradeReportObservation) { p.Fingerprint = "XX" + p.Fingerprint[2:] },
		"generation":        func(p *UpgradeReportObservation) { p.Generation = "" },
		"pending":           func(p *UpgradeReportObservation) { p.Report.Receipt = "" },
		"rollback":          func(p *UpgradeReportObservation) { p.Report.Outcome = "rolled_back" },
		"issuer":            func(p *UpgradeReportObservation) { p.Head.KeyID = hash("wrong key") },
		"empty history":     func(p *UpgradeReportObservation) { p.Head.Sequence = 0 },
		"oversized history": func(p *UpgradeReportObservation) { p.Head.CanonicalBytes = (16 << 20) + 1 },
		"no startup":        func(p *UpgradeReportObservation) { p.FirstSequence = 0 },
		"no successor":      func(p *UpgradeReportObservation) { p.FirstSequence = math.MaxInt64 },
	} {
		bad := o
		change(&bad)
		if bad.Valid() {
			t.Errorf("accepted %s", name)
		}
	}
}
