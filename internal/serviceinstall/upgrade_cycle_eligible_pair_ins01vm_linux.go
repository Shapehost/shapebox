//go:build linux && integration && ins01vm && ins01cycle && ins01eligible

package serviceinstall

const (
	// INS01EligiblePair selects a separate reviewed source and a target
	// which refuses to initialize missing workspace state at startup.
	INS01EligiblePair = true
	ins01R1           = "v0.0.0-ci.4"
	ins01R2           = "v0.0.0-ci.5"
	ins01SourceFloor  = "v0.0.0-ci.3"

	// The active source is the previously signed candidate. Keep its
	// independently verified binary and commit fixed across the change.
	ins01CycleSource = "40f7d005940b4f5af11bda1d2874cc4837237303"
	ins01CycleAgent  = "d7fc9616897ab15d486a918cf97613af65d29661fc5a65cfc688b80640ebfdad"
)
