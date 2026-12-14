//go:build !linux

package hostruntime

// The portable CLI builds the qualification record reader, but only Linux
// can verify the live workspace backing a host qualification. A matching
// numeric device on another OS cannot authorize replay.
func workspaceMatchesFD(int, HostGeneration, uint64) bool { return false }
