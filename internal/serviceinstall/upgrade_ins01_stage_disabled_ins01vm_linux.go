//go:build linux && integration && ins01vm && (!ins01cycle || !ins01writer || !ins01stage)

package serviceinstall

// Staging is unavailable in every earlier disposable test configuration.
const INS01StageEnabled = false

func newINS01StageRetention() ins01Retention { return nil }
