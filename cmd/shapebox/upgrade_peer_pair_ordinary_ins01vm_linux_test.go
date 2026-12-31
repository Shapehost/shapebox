//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && !ins01rollback

package main

// The ordinary fixture starts with ci.4 installed and targets ci.5.
const (
	ins01LaunchAction   = "peer-coordinate-v1"
	ins01LaunchMessage  = "verified installed upgrade and independent authenticated confirmation"
	ins01EligibleReview = "099ca84127880aac59255fe06de4771c565e32c721a48314aef197e99f6e55d7"
	ins01SourceCycle    = "inspect-v1,40f7d005940b4f5af11bda1d2874cc4837237303,d7fc9616897ab15d486a918cf97613af65d29661fc5a65cfc688b80640ebfdad"
	ins01TargetManifest = "edc4468d91b6d100e1db96a90ddca95bede6a7f9e2d00f89b38cc9077e3c0092"
	ins01TargetHelper   = "1b726f8e7cb01f400ca61eaedb0ec66f90d940317d3f4bbb1e58bfc38ecf0ce9"
	ins01PermitDomain   = "shapebox/ins01-ordinary-launch-test/v1\x00"
)
