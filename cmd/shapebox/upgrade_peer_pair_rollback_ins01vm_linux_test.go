//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01rollback

package main

// The rollback fixture starts with ci.5 installed and tests a ci.6 helper health failure.
const (
	ins01LaunchAction   = "peer-rollback-v1"
	ins01LaunchMessage  = "verified installed rollback and independent authenticated settlement"
	ins01EligibleReview = "6b18249c26608e0a581bc165d6572fa20679ca903d49209ff11abcd5d8c250e0"
	ins01SourceCycle    = "inspect-v1,77584f4906fc1dbfe9c9e1eeee1e6cd01f98adf7,1b726f8e7cb01f400ca61eaedb0ec66f90d940317d3f4bbb1e58bfc38ecf0ce9"
	ins01TargetManifest = "54e8a6b291a6614221562ca455760b2961aec9209cfa050340b76c67d5436768"
	ins01TargetHelper   = "39e305f98593ad4cb4170cbf940f2a2db2ea4d25095d1b21b38a3c5aa0c1f583"
	ins01PermitDomain   = "shapebox/ins01-rollback-launch-test/v1\x00"
)
