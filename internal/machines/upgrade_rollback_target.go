//go:build !linux || !integration || !ins01vm || !ins01cycle || !ins01eligible || !ins01launch || !ins01interrupt || !ins01crash || ins01rollback || ins01fleet

package machines

// Ordinary registration never accepts rollback directly from swapped.
func ins01CrashTarget(_, _ string) bool { return false }
