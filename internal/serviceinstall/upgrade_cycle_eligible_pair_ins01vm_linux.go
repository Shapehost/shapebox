//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && (!ins01launch || !ins01rollback)

package serviceinstall

const (
	// INS01EligiblePair selects a separate reviewed source and a target
	// which refuses to initialize missing workspace state at startup.
	INS01EligiblePair   = true
	ins01RollbackReview = ""
	ins01R1             = "v0.0.0-ci.4"
	ins01R2             = "v0.0.0-ci.5"
	ins01SourceFloor    = "v0.0.0-ci.3"

	// The active source is the previously signed candidate. Keep its
	// independently verified binary and commit fixed across the change.
	ins01CycleSource   = "40f7d005940b4f5af11bda1d2874cc4837237303"
	ins01CycleAgent    = "d7fc9616897ab15d486a918cf97613af65d29661fc5a65cfc688b80640ebfdad"
	ins01CycleManifest = "2f2b4a293b977e2567cf0e88a5a9ff42bbb584f4f84fae2b99958e16859ebf26"

	// No inspection, login rehearsal or writer slot can authorize a launch.
	ins01LaunchPair   = "099ca84127880aac59255fe06de4771c565e32c721a48314aef197e99f6e55d7"
	ins01LaunchSource = "77584f4906fc1dbfe9c9e1eeee1e6cd01f98adf7"
	ins01LaunchTarget = "edc4468d91b6d100e1db96a90ddca95bede6a7f9e2d00f89b38cc9077e3c0092"
	ins01LaunchAgent  = "1b726f8e7cb01f400ca61eaedb0ec66f90d940317d3f4bbb1e58bfc38ecf0ce9"
	ins01LaunchDomain = "shapebox/ins01-ordinary-launch-test/v1\x00"
)
