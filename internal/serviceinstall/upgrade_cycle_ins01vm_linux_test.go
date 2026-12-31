//go:build linux && integration && ins01vm && ins01cycle

package serviceinstall

import "testing"

func TestINS01CycleApproval(t *testing.T) {
	var first ins01VMFirst
	first.plan.Agent.SHA256 = ins01CycleAgent
	first.live.nodeProcess.digest = ins01CycleAgent
	first.live.process.digest = ins01CycleAgent
	first.enrolled.CycleApproval = "inspect-v1," + ins01CycleSource + "," + ins01CycleAgent
	first.review = ins01PairReview{
		PreviousRelease: ins01R1, CPRelease: ins01R2, CPSchemaVersion: 118,
		R1: ins01ReleasePins{Source: ins01CycleSource, Agent: ins01CycleAgent},
		R2: ins01ReleasePins{Source: "other", Agent: "different"},
	}
	if !first.cycleApproved() {
		t.Fatal("refused reviewed source")
	}
	for name, change := range map[string]func(*ins01VMFirst){
		"missing":     func(f *ins01VMFirst) { f.enrolled.CycleApproval = "" },
		"extra":       func(f *ins01VMFirst) { f.enrolled.CycleApproval += ",extra" },
		"prior":       func(f *ins01VMFirst) { f.review.PreviousRelease = "v0.0.0-ci" },
		"target":      func(f *ins01VMFirst) { f.review.CPRelease = "v0.0.0-ci.2" },
		"schema":      func(f *ins01VMFirst) { f.review.CPSchemaVersion++ },
		"epoch":       func(f *ins01VMFirst) { f.review.MinSecurityEpoch++ },
		"same-source": func(f *ins01VMFirst) { f.review.R2.Source = f.review.R1.Source },
		"same-agent":  func(f *ins01VMFirst) { f.review.R2.Agent = f.review.R1.Agent },
		"source":      func(f *ins01VMFirst) { f.review.R1.Source = f.review.R2.Source },
		"agent":       func(f *ins01VMFirst) { f.review.R1.Agent = f.review.R2.Agent },
		"plan":        func(f *ins01VMFirst) { f.plan.Agent.SHA256 = "" },
		"helper":      func(f *ins01VMFirst) { f.live.process.digest = "" },
		"node":        func(f *ins01VMFirst) { f.live.nodeProcess.digest = "" },
	} {
		bad := first
		change(&bad)
		if bad.cycleApproved() {
			t.Errorf("accepted changed %s", name)
		}
	}
}
