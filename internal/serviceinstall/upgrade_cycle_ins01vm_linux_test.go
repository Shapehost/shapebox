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
	if INS01RollbackPair {
		if first.cycleApproved() {
			t.Fatal("accepted a different target under rollback approval")
		}
		// The independently retained public review for the two test archives.
		first.review = ins01PairReview{
			PreviousRelease: "v0.0.0-ci.5", CPRelease: "v0.0.0-ci.6", CPSchemaVersion: 118,
			Publisher: "d00b82c90f0efe72e35d0f0859dba82f827bdfdb2098bf475d0d252af4d779e4",
			R1: ins01ReleasePins{
				Agent:     "1b726f8e7cb01f400ca61eaedb0ec66f90d940317d3f4bbb1e58bfc38ecf0ce9",
				Archive:   "e1612ab4deca0d3b206bced178d3cd92d9ffa55341189f665969ca38d7d3c567",
				Compat:    "b96e6c50c8ad61d40996fa3daa87c6b0d4ee2d5b360dbff331fc40d3f108b5fb",
				Manifest:  "edc4468d91b6d100e1db96a90ddca95bede6a7f9e2d00f89b38cc9077e3c0092",
				Signature: "92ae96ee4263c81ffd17f20f9e0606972f3ebf08dcfc242ce405a1690197e83e",
				Source:    "77584f4906fc1dbfe9c9e1eeee1e6cd01f98adf7",
			},
			R2: ins01ReleasePins{
				Agent:     "39e305f98593ad4cb4170cbf940f2a2db2ea4d25095d1b21b38a3c5aa0c1f583",
				Archive:   "7d9b91b11cb1f4d91da19a5bd06e01af1333030cc9d39a2264fb25a2065c89e0",
				Compat:    "3ae371755fd0c366cd56dadf408059cd3a97f3248d693ac1ca422b80a744a760",
				Manifest:  "54e8a6b291a6614221562ca455760b2961aec9209cfa050340b76c67d5436768",
				Signature: "b786e3f5274aa216eb6fafef29207bf2bbcfde02aa593bf4417a57945d4530af",
				Source:    "a7a317deaa4f16678542f3f1f9b9594decbfbb0c",
			},
		}
		for name, change := range map[string]func(*ins01PairReview){
			"source-manifest":    func(p *ins01PairReview) { p.R1.Manifest = p.R2.Manifest },
			"candidate-manifest": func(p *ins01PairReview) { p.R2.Manifest = p.R1.Manifest },
			"candidate-agent":    func(p *ins01PairReview) { p.R2.Agent = hash(nil) },
			"candidate-source":   func(p *ins01PairReview) { p.R2.Source = "0000000000000000000000000000000000000000" },
			"source-policy":      func(p *ins01PairReview) { p.R1.Compat = p.R2.Compat },
			"candidate-policy":   func(p *ins01PairReview) { p.R2.Compat = p.R1.Compat },
			"archive":            func(p *ins01PairReview) { p.R2.Archive = p.R1.Archive },
			"signature":          func(p *ins01PairReview) { p.R1.Signature = p.R2.Signature },
			"publisher":          func(p *ins01PairReview) { p.Publisher = hash(nil) },
		} {
			bad := first
			change(&bad.review)
			if bad.cycleApproved() {
				t.Errorf("accepted changed %s for the health-failure drill", name)
			}
		}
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
