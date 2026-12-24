//go:build !linux

package nodeclient

func trustStageNamesMatch(*trustStageDirs) bool { return false }
