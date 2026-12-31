//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01rollback

package serviceinstall

// Only this build can request the health-failure drill. The installed
// source is the prior passing target. Both helpers require their existing
// workspace, and each signed record has a different rollback floor.
const (
	INS01EligiblePair = true
	ins01R1           = "v0.0.0-ci.5"
	ins01R2           = "v0.0.0-ci.6"
	ins01SourceFloor  = "v0.0.0-ci.4"

	ins01CycleSource   = "77584f4906fc1dbfe9c9e1eeee1e6cd01f98adf7"
	ins01CycleAgent    = "1b726f8e7cb01f400ca61eaedb0ec66f90d940317d3f4bbb1e58bfc38ecf0ce9"
	ins01CycleManifest = "edc4468d91b6d100e1db96a90ddca95bede6a7f9e2d00f89b38cc9077e3c0092"

	ins01RollbackReview = "6b18249c26608e0a581bc165d6572fa20679ca903d49209ff11abcd5d8c250e0"
	ins01LaunchPair     = ins01RollbackReview
	ins01LaunchSource   = "a7a317deaa4f16678542f3f1f9b9594decbfbb0c"
	ins01LaunchTarget   = "54e8a6b291a6614221562ca455760b2961aec9209cfa050340b76c67d5436768"
	ins01LaunchAgent    = "39e305f98593ad4cb4170cbf940f2a2db2ea4d25095d1b21b38a3c5aa0c1f583"
	ins01LaunchDomain   = "shapebox/ins01-rollback-launch-test/v1\x00"
)
